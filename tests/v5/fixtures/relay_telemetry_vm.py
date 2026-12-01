"""Байты реального SSH TUN в изолированных сетях Debian и причины обрыва."""

import json
from pathlib import Path
import sys
import time

from v5.core.network.relay_control import RelayStore
from v5.core.network.relay_history import Reading
from v5.core.network.relay_monitor import RelayMonitor
from v5.core.network.relay_pair_setup import run, SYSTEMCTL
from v5.core.private_files import write_private

_READER = """from dataclasses import asdict
import json
from pathlib import Path
from v5.core.network.relay_monitor import link
import sys
carrier, reading = link(Path('/sys/class/net'), sys.argv[1])
print(json.dumps([carrier, asdict(reading) if reading else None]))
"""


def verify(root, a, b, ingress, exit, accepted, ping, *, sent_target):
    source_id = "out:" + accepted["id"]
    out_control = RelayStore(root / "routing", ingress.local.config)
    in_control = RelayStore(root / "routing-b", exit.local.config)
    out_control.root.mkdir(mode=0o700)

    def kernel_read(ns, device):
        actual = run("ip", "netns", "exec", ns, sys.executable, "-B", "-c", _READER, device).stdout
        carrier, values = json.loads(actual)
        return carrier, Reading(**values) if values else None

    def monitor(namespace, jobs, store, **kw):
        return RelayMonitor(store=store, pair_root=jobs.root, relay_dir=jobs.local.base,
                            read_link=lambda _root, device: kernel_read(namespace, device), **kw)

    def observation(ready, active=None):
        current = out_control.status()
        write_private(out_control.root / "relay-observed.json", json.dumps({
            "checked": int(time.time()), "revision": current["revision"], "ready": ready, "active": active,
            "armed": bool(active),
        }).encode())

    now = [int(time.time())]
    outgoing, incoming = (monitor(a, ingress, out_control, clock=lambda: now[0]),
                          monitor(b, exit, in_control, clock=lambda: now[0]))
    observation({accepted["id"]: True}, active=accepted["id"])
    assert outgoing.sample() and incoming.sample()
    initial_a, initial_b = (worker.view(match="", hours=24)["rows"][0] for worker in (outgoing, incoming))
    assert [row["state"] for row in (initial_a, initial_b)] == ["ready", "ready"], (initial_a["state"], initial_b["state"])
    run("ip", "netns", "exec", a, "ping", "-c", "3", "-s", "512", "-W", "3", sent_target)
    now[0] += 5
    outgoing.sample()
    incoming.sample()
    for who, worker in (("A", outgoing), ("B", incoming)):
        live = worker.view(match="", hours=24)["rows"][0]
        assert live["rx"] >= 1536 and live["tx"] >= 1536 and live["rate_rx"] > 0 and live["rate_tx"] > 0, live["state"]
        print(f"TUN {who}: RX {live['rx']} / TX {live['tx']} Б; аптайм {live['uptime']} с.", flush=True)

    observation({accepted["id"]: False})
    now[0] += 5
    outgoing.sample()
    assert outgoing.view(match=source_id, hours=24)["history"][0]["reason"] == "probe"

    observation({accepted["id"]: True})
    now[0] += 5
    outgoing.sample()
    assert outgoing.view(match=source_id, hours=24)["rows"][0]["uptime"] == 0
    unit = "portal-relay-" + accepted["id"] + ".service"
    run(SYSTEMCTL, "stop", unit, timeout=40)

    for _ in range(20):
        if kernel_read(a, accepted["interface"])[0] is False and kernel_read(b, initial_b["device"])[0] is False:
            break
        time.sleep(.5)
    else:
        raise AssertionError("Ядро не сняло carrier после остановки SSH")
    now[0] += 5
    outgoing.sample()
    incoming.sample()
    for worker in (outgoing, incoming):
        assert worker.view(match="", hours=24)["history"][0]["reason"] == "transport"
    run(SYSTEMCTL, "start", unit, timeout=40)
    for _ in range(15):
        if run(*ping, check=False).returncode == 0:
            break
        time.sleep(.5)
    else:
        raise AssertionError("Туннель не переподключился")
    now[0] += 5
    observation({accepted["id"]: True})
    outgoing.sample()
    incoming.sample()
    assert outgoing.view(match=source_id, hours=24)["rows"][0]["uptime"] == 0
    assert incoming.view(match="", hours=24)["rows"][0]["uptime"] == 0
    current = out_control.status()
    out_control.save(rules=current["settings"]["rules"], priority="", enabled=False, revision=current["revision"])
    observation({})
    now[0] += 5
    outgoing.sample()
    history = outgoing.view(match=source_id, hours=24)["history"]
    assert [row["reason"] for row in history] == ["disabled", "transport", "probe"]
    print("Сеансы раздельны: отказ проверки → обрыв транспорта → штатное отключение.", flush=True)
    restarted = monitor(a, ingress, out_control, clock=lambda: now[0], boot_id="lab-next-boot")
    restarted.sample()
    assert restarted.view(match=source_id, hours=24)["history"] == history
    print("Хранилище перечитано с другим boot ID; прежние записи сохранены.", flush=True)
