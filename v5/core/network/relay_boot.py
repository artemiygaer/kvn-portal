"""Не запускать выбранные клиентские входы до готовности политики этого boot."""

from pathlib import Path
import sys

from .relay_control import RelayStore, enrollment

_INTERFACES = {"wireguard": "wg0", "amneziawg": "awg0"}
_BOOT_ID = Path("/proc/sys/kernel/random/boot_id")


def boot_id():
    return _BOOT_ID.read_text(encoding="ascii").strip()


def check(module, *, store=None, current_boot=boot_id):
    if module not in (*_INTERFACES, "xray"):
        raise ValueError("Неизвестный клиентский вход")
    store = store if store is not None else RelayStore()
    enrolled = enrollment(store.config)
    if enrolled is None:
        return
    state, _ = store.desired(enrolled)
    if not state["enabled"]:
        return
    chosen = state.get("clients")
    if module == "xray":
        need = chosen is not None and chosen["xray"]
    else:
        names = chosen["interfaces"] if chosen is not None else enrolled.scope.interfaces if enrolled.scope else ()
        need = _INTERFACES[module] in names
    if not need:
        return
    applied = store._read("relay-observed.json", {})
    if (applied.get("boot") != current_boot() or applied.get("revision") != store.revision(state)
            or applied.get("armed") is not True or applied.get("error")):
        raise ValueError("Не подтверждена безопасная клиентская маршрутизация")


def main():
    try:
        if len(sys.argv) != 2:
            raise ValueError
        check(sys.argv[1])
    except (OSError, ValueError):
        sys.stderr.write("Запуск отложен: клиентская маршрутизация не подтверждена для текущей загрузки.\n")
        raise SystemExit(2) from None


if __name__ == "__main__":
    main()
