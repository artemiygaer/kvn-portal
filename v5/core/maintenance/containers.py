"""Два контейнера под наблюдением systemd. Агент и секреты остаются на узле."""

import hashlib
import os
from pathlib import Path
import platform
import pwd
import re
import subprocess
import sys
import tempfile

from v5.core.release import LIVE

ROOT = Path("/etc/kvn-v5")
MODE = ROOT / "container-mode"
RUNTIME = Path("/usr/local/lib/portal-containers")
SYSTEMD = Path("/etc/systemd/system")
DOCKER = ("/usr/bin/docker", "--host=unix:///run/docker.sock")
WEB, GATEWAY = "kvn-v5-web.service", "kvn-v5-gateway.service"
PINS = {
    "web": ("python@sha256:399babc8b49529dabfd9c922f2b5eea81d611e4512e3ed250d75bd2e7683f4b0",
            "sha256:73491174d5ed520aa9b805aab90e9efba8ce113dfc72f409ee5ff24cd5a41cef"),
    "gateway": ("nginx@sha256:785835ea65db4bba6f021acc0f3be91b0fef76a53fe41f8588c6698d2aed0606",
                "sha256:3d6cab9c2941df2441024a2f02a65ebe1b8916c3cbe7b9527f62627accea8004"),
}
LOCK = Path(__file__).resolve().with_name("web-wheels.conf")
CHANNELS = ("core-update", "lifecycle", "migration", "package", "console-agent", "console-web")
ENTRY = "/usr/bin/python3 -B -m v5.core.maintenance.containers"
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/nonexistent", "DOCKER_CONFIG": "/nonexistent"}


def deps():
    return RUNTIME / hashlib.sha256(LOCK.read_bytes()).hexdigest()[:20]


def run(*args, timeout=180, **kw):
    return subprocess.run(args, check=True, timeout=timeout, env=ENV, stdin=subprocess.DEVNULL, **kw)


def bind(source, dest=None, *, write=False):
    return ["--mount", f"type=bind,src={source},dst={dest or source}" + ("" if write else ",readonly")]


def reference(role):
    pin, image = PINS[role]
    for ref, expected in ((pin, pin.split("@")[1]), (image, image)):
        try:
            result = run(*DOCKER, "image", "inspect", "--format", "{{.Id}}", ref, capture_output=True)
            if result.stdout.decode().strip() in (image, expected):
                return ref
        except subprocess.CalledProcessError:
            continue
    raise FileNotFoundError("Нет проверенного образа: " + role)


def prepare(*, offline=False):
    if platform.machine() != "x86_64":
        raise RuntimeError("Образы проверены только для amd64")
    run(*DOCKER, "info", stdout=subprocess.DEVNULL)
    for role, (pin, _) in PINS.items():
        try:
            reference(role)
        except FileNotFoundError:
            if offline:
                raise
            run(*DOCKER, "pull", pin, timeout=420)
            reference(role)
    RUNTIME.mkdir(mode=0o755, exist_ok=True)
    RUNTIME.chmod(0o755)
    if not deps().is_dir():
        with tempfile.TemporaryDirectory(dir=RUNTIME) as temp:
            target = Path(temp)
            wheels = Path("/var/cache/portal-wheels")
            extra = [*bind(wheels, "/wheels")] if offline else []
            run(*DOCKER, "run", "--rm", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
                "--network=none" if offline else "--network=bridge", "--tmpfs=/tmp:size=48m", *extra,
                *bind(LOCK, "/requirements.txt"), *bind(target, "/deps", write=True), reference("web"),
                "python", "-m", "pip", "install", "--no-compile", "--no-cache-dir", "--disable-pip-version-check",
                "--require-hashes", "--only-binary=:all:", "--no-deps", "--target=/deps",
                *(("--no-index", "--find-links=/wheels") if offline else ()), "-r", "/requirements.txt", timeout=420)
            target.chmod(0o755)
            target.rename(deps())


def directories():
    for role in ("web", "gateway"):
        root = Path("/run/portal-channel-" + role)
        root.mkdir(mode=0o755, exist_ok=True)
        root.chmod(0o755)
        for folder in ("kvn-v5-web", "kvn-v5-agent", "kvn-v5-gateway"):
            (root / folder).mkdir(mode=0o755, exist_ok=True)
    for suffix in CHANNELS:
        path = Path(f"/run/kvn-v5-{suffix}.sock")
        for role in (("web", "gateway") if suffix == "console-web" else ("web",)):
            dest = Path("/run/portal-channel-" + role) / path.name
            if path.is_socket() and not path.is_symlink() and path.stat().st_uid == 0:
                if not dest.exists() or not dest.samefile(path):
                    dest.unlink(missing_ok=True)
                    os.link(path, dest)


# Официальный nginx содержит статический stream. Оригинал на диске не меняем.
_RENDER = """set -eu
file=/run/kvn-v5-gateway/live.conf
candidate=$(mktemp /run/kvn-v5-gateway/check.XXXXXX)
trap 'rm -f "$candidate"' EXIT
sed '/^load_module \\/usr\\/lib\\/nginx\\/modules\\/ngx_stream_module.so;$/d' "/etc/kvn-v5/gateway/$1" > "$candidate"
nginx -e stderr -t -c "$candidate"
if [ "$2" = check ]; then exit 0; fi
mv "$candidate" "$file"
if [ "$2" = reload ]; then kill -HUP 1; exit 0; fi
exec nginx -e stderr -c "$file" -g 'daemon off;'
"""


def command(role, *, test=False):
    web = pwd.getpwnam("kvn-v5-web")
    uid, gid = web.pw_uid, web.pw_gid
    name = "portal-" + role
    args = [*DOCKER, "run", "--rm", "--pull=never", "--read-only", "--cap-drop=ALL",
            "--security-opt=no-new-privileges", "--pids-limit=32", "--log-driver=none",
            "--label=portal.core=" + role]
    if not test:
        args += ["--name", name]
    args += bind("/run/portal-channel-" + role, "/run")
    args += bind("/run/kvn-v5-web", write=role == "web")
    if role == "web":
        args += ["--network=none", "--memory=112m", "--user", f"{uid}:{gid}", *bind(ROOT / "web"),
                 *bind("/var/cache/portal-web", "/tmp", write=True),
                 *bind("/run/kvn-v5-agent"), *bind(LIVE), *bind(deps(), "/deps"),
                 f"--workdir={LIVE}", f"--env=PYTHONPATH={LIVE}:/deps", "--env=PYTHONDONTWRITEBYTECODE=1",
                 reference(role), "python", "-m", "gunicorn", "--no-control-socket", "--workers=1", "--threads=2", "--umask=7",
                 "--bind=unix:/run/kvn-v5-web/http.sock", "v5.portal.app:create_app()"]
    else:
        args += ["--network=host", "--memory=48m", "--tmpfs=/tmp:size=24m", "--cap-add=NET_BIND_SERVICE", "--cap-add=SETUID",
                 "--cap-add=SETGID", "--cap-add=CHOWN", "--tmpfs=/run/kvn-v5-gateway:size=12m",
                 *bind(ROOT / "gateway"), *bind("/var/lib/kvn-v5/acme/webroot"), *bind("/var/lib/kvn-v5/site"),
                 *bind(RUNTIME / "passwd", "/etc/passwd"), *bind(RUNTIME / "group", "/etc/group"),
                 "--entrypoint=/bin/sh", reference(role), "-c", _RENDER, "nginx", "nginx.conf", "check" if test else "run"]
    return args

def _unit(role):
    gateway = role == "gateway"
    pre = "ExecStartPre=\n" if gateway else ""
    reload = f"ExecReload=\nExecReload=+{ENTRY} reload\n" if gateway else ""
    return f"""[Unit]
After=docker.service
Wants=docker.service
[Service]
Type=simple
WorkingDirectory={LIVE}
RuntimeDirectoryPreserve=yes
{"CacheDirectory=portal-web" if not gateway else ""}
{"CacheDirectoryMode=0700" if not gateway else ""}
MemoryMax=96M
TasksMax=64
TimeoutStartSec=120
TimeoutStopSec=45
{pre}ExecStart=
ExecStart=+{ENTRY} {role}
ExecStop=+{ENTRY} stop {role}
{reload}"""


def overrides():
    return {
        SYSTEMD / (WEB + ".d/80-portal-containers.conf"): _unit("web"),
        SYSTEMD / (GATEWAY + ".d/80-portal-containers.conf"): _unit("gateway"),
        SYSTEMD / "portal-nginx-test@.service": f"""[Unit]
Description=Проверка конфигурации шлюза
[Service]
Type=oneshot
WorkingDirectory={LIVE}
ExecStart={ENTRY} check %i
TimeoutStartSec=60
""",
    }


def _validate():
    for path, body in overrides().items():
        if path.is_symlink() or path.parent.is_symlink() or (path.exists() and path.read_text() != body):
            raise RuntimeError(f"Есть сторонняя настройка {path}")


def _config(enable):
    _validate()
    if enable:
        for path, body in overrides().items():
            path.parent.mkdir(mode=0o755, exist_ok=True)
            if not path.exists():
                with path.open("x") as handle:
                    handle.write(body)
        MODE.touch(mode=0o600)
    else:
        MODE.unlink(missing_ok=True)
        for path in overrides():
            path.unlink(missing_ok=True)
    run("systemctl", "daemon-reload")


def initialize():
    web = pwd.getpwnam("kvn-v5-web")
    gateway = pwd.getpwnam("kvn-v5-gateway")
    for name, body in (("passwd", f"root:x:0:0::/:/bin/false\nkvn-v5-gateway:x:{gateway.pw_uid}:{web.pw_gid}::/:/bin/false\n"),
                       ("group", f"root:x:0:\nkvn-v5-web:x:{web.pw_gid}:\n")):
        path = RUNTIME / name
        path.write_text(body)
        path.chmod(0o644)
    directories()
    Path("/run/kvn-v5-web").mkdir(mode=0o770, exist_ok=True)
    run(*command("gateway", test=True))
    _config(True)


def switch(enable, *, offline=False):
    from . import gateway_guard
    previous = MODE.exists()
    if previous == enable:
        raise RuntimeError("Режим уже выбран")
    _validate()
    if enable:
        prepare(offline=offline)
        for name in ("portal-web", "portal-gateway"):
            if not subprocess.run([*DOCKER, "container", "inspect", name], env=ENV, capture_output=True).returncode:
                raise RuntimeError("Имя контейнера занято: " + name)
    else:
        if not Path("/usr/bin/gunicorn").is_file():
            raise RuntimeError("Для возврата нужны системные gunicorn, python3-flask и nginx")
        run(*gateway_guard.NGINX)
    try:
        _stop(previous)
        if enable:
            initialize()
        else:
            _config(False)
        run("systemctl", "start", WEB, GATEWAY)
        gateway_guard.check(recover=True)
    except Exception:
        _stop(MODE.exists())
        _config(previous)
        run("systemctl", "start", WEB, GATEWAY)
        gateway_guard.check(recover=True)
        raise


def _stop(container):
    run("systemctl", "stop", GATEWAY, WEB)
    if container:
        for role in ("gateway", "web"):
            try:
                name = own(role)
            except subprocess.CalledProcessError:
                continue
            run(*DOCKER, "stop", "--time=12", name, timeout=35)


def own(role):
    name = "portal-" + role
    label = run(*DOCKER, "inspect", "--type=container", "--format",
                '{{index .Config.Labels "portal.core"}}', name, capture_output=True)
    if label.stdout.decode().strip() != role:
        raise RuntimeError("Контейнер не принадлежит порталу")
    return name


def main(args):
    if args in (["web"], ["gateway"]):
        directories()
        cmd = command(args[0])
        os.execve(cmd[0], cmd, ENV)
    elif len(args) == 2 and args[0] == "stop" and args[1] in PINS:
        run(*DOCKER, "stop", "--time=12", own(args[1]), timeout=35)
    elif args == ["reload"] or (len(args) == 2 and args[0] == "check"
                                 and re.fullmatch(r"(?:live|[a-z0-9_]{8})", args[1])):
        file = "nginx.conf" if args == ["reload"] or args[1] == "live" else ".nginx-" + args[1]
        run(*DOCKER, "exec", own("gateway"), "/bin/sh", "-c", _RENDER, "nginx", file, args[0], timeout=40)
    else:
        raise SystemExit(2)


if __name__ == "__main__":
    main(sys.argv[1:])
