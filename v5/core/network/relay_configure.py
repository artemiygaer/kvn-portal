"""Ограниченная транзакция сохранения правил и системных источников."""

from contextlib import contextmanager, nullcontext
import json
import os
from pathlib import Path
import subprocess
import sys

from .geodata import load_ips, load_sites
from .relay_control import RelayStore, enrollment, local_enrollment, settings
from .relay_nft import ClientNftables, compile_policy, tables
from .relay_pam import install
from .relay_runtime import command
from .relay_sources import ensure_module_ownership, installed_modules, prepare_slices, resolve, verify_xray_source

MAX_REQUEST = 8192
FIELDS = {"rules", "priority", "enabled", "revision", "source_edit"}


def _sshd_supported(names, *, run=command):
    status = run(("/usr/bin/systemctl", "show", "ssh.service", "--property=MainPID", "--value"))
    pid = int(status.stdout.strip())
    if pid <= 1:
        raise ValueError("Не подтверждён системный OpenSSH")
    with Path(f"/proc/{pid}/cmdline").open("rb") as stream:
        title = stream.read(4096).split(b"\0", 1)[0]
    if not title.startswith(b"sshd: /usr/sbin/sshd -D [listener]"):
        raise ValueError("OpenSSH запущен с нестандартными параметрами")
    for login in names:
        context = f"user={login},host=localhost,addr=127.0.0.1,laddr=127.0.0.1,lport=22"
        checks = run(("/usr/sbin/sshd", "-T", "-C", context)).stdout.splitlines()
        if b"usepam yes" not in checks or b"permituserenvironment no" not in checks:
            raise ValueError("Нужен безопасный штатный PAM OpenSSH")


def _selected(state):
    return state.get("clients", {}).get("ssh", ()) if state["enabled"] else ()


def prepare_scope(store, *, run=command, nft=None):
    @contextmanager
    def prepare(current, candidate):
        enrolled = enrollment(store.config) or local_enrollment()
        selected = _selected(candidate)
        if candidate.get("clients") is not None and candidate.get("clients") != current.get("clients"):
            chosen = candidate["clients"]
            if chosen["interfaces"] or chosen["xray"]:
                ensure_module_ownership(chosen, installed_modules())
        if candidate["enabled"] and candidate.get("clients") is not None:
            chosen = candidate["clients"]
            installed = installed_modules() if chosen["interfaces"] or chosen["xray"] else None
            effective = resolve(enrolled.scope, chosen, selected, installed=installed)
            if effective is not None:
                prepare_slices(effective, run)
                if effective.xray:
                    verify_xray_source(run)
                _, policy = settings(candidate["rules"], candidate["priority"], True, enrolled,
                                     clients=candidate["clients"], local=candidate.get("local", False), config=store.config)
                ips = store.data(enrolled, policy, "geoip", load_ips)
                sites = store.data(enrolled, policy, "geosite", load_sites)
                if (sites or any(rule.enabled and rule.suffixes for rule in policy.rules)) and enrolled.dns is None:
                    raise ValueError("Для доменных правил нужен управляемый DNS")
                blocked = tables(policy, {peer.id: peer.device for peer in enrolled.peers}, {})
                (nft if nft is not None else ClientNftables()).apply_compiled(
                    compile_policy(policy, effective, blocked, ips), check_only=True)
        previous = _selected(current)
        names = {identity["login"] for identity in (*previous, *selected)}
        if selected:
            _sshd_supported({identity["login"] for identity in selected}, run=run)
        # Прежние и новые имена перекрывают атомарную запись настроек.
        # Убранное имя в helper больше не проходит проверку текущего выбора.
        with install(names if selected else ()) if names else nullcontext():
            yield
    return prepare


def main():
    if os.geteuid() != 0:
        raise SystemExit(2)
    raw = sys.stdin.buffer.read(MAX_REQUEST + 1)
    if len(raw) > MAX_REQUEST:
        raise SystemExit(2)
    try:
        request = json.loads(raw)
        if type(request) is not dict or set(request) != FIELDS:
            raise ValueError
        store = RelayStore()
        result = store.save(**request, prepare=prepare_scope(store))
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit(2) from None
    sys.stdout.write(json.dumps(result) + "\n")


if __name__ == "__main__":
    main()
