"""Очередь мастера: отдельный ограниченный systemd worker, без ключей в RPC."""

from contextlib import contextmanager
import fcntl
import json
import os
import logging
from pathlib import Path
from secrets import token_hex
import subprocess
from threading import Thread
import time

from v5.core.private_files import private_directory, read_private, write_private

from .relay_pair_setup import LocalSetup, make_key
from .relay_pairing import (NONCE, PEER_ID, TTL, PairInputError, fingerprint, invitation, ipv4, parse_invitation,
                            parse_response, response, wire)
from .relay_shared_listener import ListenerError
from .ssh_tun import STANDARD_PORT, validate_port

_JOB = "portal-relay-pair"
_LOG = logging.getLogger(__name__)
PAIR_ROOT = Path("/var/lib/kvn-v5/relay-pairing")
_SCHEMAS = {"offer": {"peer", "source", "target", "port"}, "accept": {"ticket", "pin", "listen", "forward"},
            "connect": {"peer", "ticket", "pin", "scope"}, "withdraw": {"entry"}}


def validated(action, params):
    if not isinstance(action, str) or action not in _SCHEMAS or type(params) is not dict:
        raise ValueError("Некорректное действие мастера")
    fields = _SCHEMAS[action]
    optional = {"shared_ssh"} if action == "accept" else set()
    if not fields <= params.keys() or not params.keys() <= fields | optional:
        raise ValueError("Некорректное действие мастера")
    if any(not isinstance(value, str) or len(value) > (1400 if key == "ticket" else 96) for key, value in params.items()):
        raise ValueError("Параметры мастера превышают лимит")
    if "peer" in params and not PEER_ID.fullmatch(params["peer"]):
        raise ValueError("Неверное имя узла")
    if action == "offer":
        ipv4(params["source"])
        ipv4(params["target"])
        if not 1 <= len(params["port"]) <= 5 or not params["port"].isascii() or not params["port"].isdigit():
            raise ValueError("Неверный TCP-порт")
        validate_port(int(params["port"]))
    elif action == "accept":
        offer = parse_invitation(params["ticket"], params["pin"])
        if params["listen"]:
            ipv4(params["listen"])
        if params["forward"] not in ("yes", "no"):
            raise ValueError("Неверный режим пересылки")
        mode = params.get("shared_ssh", "no")
        if mode not in ("yes", "no") or mode == "yes" and offer["port"] != STANDARD_PORT:
            raise ValueError("Совместное использование SSH поддерживается только на TCP/22")
    elif action == "withdraw":
        if not NONCE.fullmatch(params["entry"]):
            raise ValueError("Некорректный идентификатор входа")
    elif params["scope"] not in ("", "wg0", "awg0", "wg0,awg0"):
        raise ValueError("Неверный клиентский интерфейс")
    return params


class PairJobs:
    def __init__(self, root=None, *, local=None, key=make_key, clock=time.time):
        self.root = root if root is not None else PAIR_ROOT
        self.local = local if local is not None else LocalSetup()
        self.key, self.clock = key, clock

    def _read(self, name, default=None, limit=32768):
        try:
            return json.loads(read_private(self.root / name, limit))
        except FileNotFoundError:
            return default

    def _write(self, name, row):
        write_private(self.root / name, wire(row).encode("ascii"))

    @contextmanager
    def locked(self, *, blocking=False):
        self.root.mkdir(mode=0o700, exist_ok=True)
        private_directory(self.root)
        fd = os.open(self.root / "lock", os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDWR, 0o600)
        with os.fdopen(fd, "rb") as guard:
            fcntl.flock(guard, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
            yield

    def status(self):
        job = self._read("request.json")
        result = self._read("last.json", {})
        if job and self.clock() - job["created"] < 200:
            return {"phase": "pending", "job": job.get("job", "")}
        if job:
            return {"phase": "failed", "error": "timeout", "job": job.get("job", "")}
        return result

    def enqueue(self, action, params, *, launch):
        validated(action, params)
        with self.locked():
            previous = self._read("request.json")
            if previous and self.clock() - previous["created"] < 200:
                raise ValueError("Другая операция уже выполняется")
            job_id = token_hex(16)
            self._write("request.json", {"action": action, "params": params, "created": int(self.clock()), "job": job_id})
            try:
                launch()
            except (OSError, ValueError, subprocess.SubprocessError):
                (self.root / "request.json").unlink(missing_ok=True)
                raise
        return {"queued": True, "job": job_id}

    def perform(self, action, params):
        validated(action, params)
        state = self._read("pairs.json", {"drafts": {}, "accepted": {}})
        drafts, accepted = state["drafts"], state["accepted"]
        if action == "offer":
            peer = params["peer"]
            item = drafts.get(peer)
            if (item is not None and item.get("connected") is True) or item is None and len(drafts) >= 8:
                raise ValueError("Имя занято или нет свободных выходов")
            offer = item["offer"] if item else None
            if (not offer or not 0 <= self.clock() - offer["created"] < TTL
                    or (offer["from"], offer["to"], offer["port"]) !=
                    (params["source"], params["target"], int(params["port"]))):
                public = self.key(self.root / ("client-" + peer))
                offer = invitation(public, params["source"], params["target"], int(params["port"]), clock=self.clock)
                drafts[peer] = {"offer": offer, "connected": False}
            result = {"kind": "offer", "peer": peer, "ticket": wire(offer), "pin": fingerprint(offer["key"])}
        elif action == "accept":
            offer = parse_invitation(params["ticket"], params["pin"], clock=self.clock)
            if offer["id"] in accepted:
                reply = accepted[offer["id"]]
                if reply != response(offer, reply["key"], reply["tun"]):
                    raise ValueError("Приглашение уже было принято")
            else:
                if len(accepted) >= 8:
                    raise ValueError("Нет свободных входов")
                shared = params.get("shared_ssh", "no") == "yes"
                public, tun = self.local.receive(offer, listen=params["listen"], forward=params["forward"] == "yes",
                                                 shared_ssh=shared)
                reply = response(offer, public, tun)
                accepted[offer["id"]] = reply
            result = {"kind": "answer", "ticket": wire(reply), "pin": fingerprint(reply["key"]), "entry": offer["id"]}
        elif action == "withdraw":
            ident = params["entry"]
            if not self.local.withdraw_shared(ident):
                raise ValueError("Общий вход SSH TUN не найден")
            accepted.pop(ident, None)
            result = {"kind": "withdrawn"}
        else:
            peer = params["peer"]
            item = drafts.get(peer)
            if item is None or item["connected"]:
                raise ValueError("Нет действующего приглашения")
            reply = parse_response(params["ticket"], params["pin"], item["offer"], clock=self.clock)
            connection = self.local.connect(peer, item["offer"], reply, self.root / ("client-" + peer), params["scope"])
            drafts[peer]["connected"] = True
            result = {"kind": "connected", **connection}
        self._write("pairs.json", state)
        return result

    def worker(self):
        with self.locked(blocking=True):
            job = self._read("request.json")
        if not job or self.clock() - job["created"] >= 200:
            return
        try:
            result = {"phase": "ready", **self.perform(job["action"], job["params"])}
        except FileNotFoundError as exc:
            _LOG.warning("Мастер %s: отсутствует необходимый локальный файл (%s)", job["action"], type(exc).__name__)
            result = {"phase": "failed", "error": "missing"}
        except subprocess.CalledProcessError as exc:
            _LOG.warning("Мастер %s: команда %s закончилась с кодом %s", job["action"], Path(exc.cmd[0]).name, exc.returncode)
            result = {"phase": "failed", "error": "system"}
        except ListenerError as exc:
            _LOG.warning("Мастер %s: вход отклонён (%s)", job["action"], exc.code)
            result = {"phase": "failed", "error": exc.code}
        except PairInputError as exc:
            result = {"phase": "failed", "error": exc.code}
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            _LOG.warning("Мастер %s: операция отклонена (%s)", job["action"], type(exc).__name__)
            result = {"phase": "failed", "error": "rejected"}
        with self.locked(blocking=True):
            current = self._read("request.json")
            if current == job:
                self._write("last.json", {**result, "job": job.get("job", "")})
                (self.root / "request.json").unlink(missing_ok=True)

    def enqueue_background(self, action, params, *, launch=None):
        validated(action, params)
        shared = action == "withdraw" or action == "accept" and params.get("shared_ssh") == "yes"
        start = launch if launch is not None else lambda: schedule(shared=shared)

        def run_job():
            try:
                start()
            except (OSError, ValueError, subprocess.SubprocessError):
                _LOG.warning("Мастер %s: не удалось поставить фоновую задачу", action)
                with self.locked(blocking=True):
                    current = self._read("request.json")
                    if current and current["job"] == queued["job"]:
                        self._write("last.json", {"phase": "failed", "error": "system", "job": queued["job"]})
                        (self.root / "request.json").unlink(missing_ok=True)

        # enqueue держит блокировку, пока сохраняет запрос и запускает поток.
        # Передаём ID до запуска: поток может получить ошибку сразу же.
        queued = {}

        def launch_thread():
            queued["job"] = self._read("request.json")["job"]
            Thread(target=run_job, daemon=True, name=_JOB).start()

        return self.enqueue(action, params, launch=launch_thread)


def schedule(*, shared=False):
    if Path("/usr/local/lib/.kvn-v5-core/pending").exists():
        raise ValueError("Сначала завершите обновление портала")
    writable = "/etc /var/lib" + (" /etc/ssh/sshd_config.d" if shared else "")
    options = ("UMask=0077", "ProtectSystem=strict", f"ReadWritePaths={writable}", "ReadOnlyPaths=/etc/ssh", "ProtectHome=yes",
               "ProtectKernelModules=yes", "ProtectControlGroups=yes", "NoNewPrivileges=yes", "PrivateTmp=yes",
               "InaccessiblePaths=-/run/docker.sock -/run/containerd/containerd.sock", "RuntimeMaxSec=180s",
               "MemoryMax=128M",
               "CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_FSETID CAP_SETUID CAP_SETGID CAP_AUDIT_WRITE",
               "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK")
    command = ("/usr/bin/systemd-run", "--quiet", "--no-block", "--collect", f"--unit={_JOB}",
               "--working-directory=/usr/local/lib/kvn-v5", *(part for item in options for part in ("-p", item)),
               "/usr/bin/python3", "-B", "-m", "v5.core.network.relay_pair_jobs")
    subprocess.run(command, check=True, timeout=7, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL)


if __name__ == "__main__":
    if os.geteuid() != 0:
        raise SystemExit(2)
    PairJobs().worker()
