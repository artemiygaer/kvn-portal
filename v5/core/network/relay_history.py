"""Ограниченная история сеансов TUN: только состояние и счётчики интерфейса."""

from dataclasses import dataclass
import json
import re
import time

from v5.core.private_files import read_private, write_private

RETENTION = 30 * 24 * 3600
MAX_RECORDS = 600
PAGE_SIZE = 60
WINDOWS = (1, 2, 6, 12, 24, 168, 720)
STALE_AFTER = 20
CHECKPOINT = 60
_LIMIT = 384 * 1024
PEER_FILTER = re.compile(r"(?:out:[a-z][a-z0-9-]{0,15}|in:[0-9a-f]{32})?", re.ASCII)
_REASONS = {"disabled", "probe", "transport", "unknown"}
_COMMON = {"id", "role", "started", "rx", "tx"}
_OPEN = {"checked", "boot", "device_id", "generation", "last_rx", "last_tx"}
_CLOSED = {"ended", "duration", "reason"}


def _record(row, opened):
    fields = _OPEN if opened else _CLOSED
    labels = {"id", "role"} | ({"boot", "device_id"} if opened else {"reason"})
    if (type(row) is not dict or set(row) != _COMMON | fields
            or any(type(row[key]) is not str for key in labels)
            or any(type(row[key]) is not int or row[key] < 0 for key in row.keys() - labels)
            or not row["id"] or not PEER_FILTER.fullmatch(row["id"]) or row["id"].partition(":")[0] != row["role"]):
        return False
    if opened:
        return 0 < len(row["boot"]) <= 64 and 0 < len(row["device_id"]) <= 16 and row["started"] <= row["checked"]
    return row["reason"] in _REASONS and row["ended"] - row["started"] == row["duration"]


@dataclass(frozen=True, slots=True)
class Reading:
    device_id: str
    generation: int
    rx: int
    tx: int


class Sessions:
    def __init__(self, path, *, boot_id, clock=time.time):
        self.path, self.boot_id, self.clock = path, boot_id, clock
        record = {"open": {}, "closed": []}
        try:
            record = json.loads(read_private(path, _LIMIT))
        except FileNotFoundError:
            pass
        if (type(record) is not dict or set(record) != {"open", "closed"}
                or type(record["open"]) is not dict or len(record["open"]) > 16
                or type(record["closed"]) is not list or len(record["closed"]) > MAX_RECORDS
                or any(not _record(item, False) for item in record["closed"])
                or any(not _record(item, True) or item["id"] != ident for ident, item in record["open"].items())):
            raise ValueError("Повреждена история SSH TUN")
        self.open = record["open"]
        self.closed = record["closed"]
        self.checkpoint = 0
        self.report = (0, (), tuple(self.closed))

    def _close(self, ident, ended, reason):
        item = self.open.pop(ident)
        ended = max(item["started"], ended)
        self.closed.append({key: item[key] for key in ("id", "role", "started", "rx", "tx")}
                           | {"ended": ended, "reason": reason, "duration": ended - item["started"]})

    def sample(self, targets, *, now=None):
        """Цель → (безопасная карточка, состояние, показатели, причина остановки)."""
        now = int(self.clock()) if now is None else now
        changed = False
        rows = []
        for ident in self.open.keys() - targets.keys():
            self._close(ident, now, "disabled")
            changed = True
        for ident, (meta, state, reading, reason) in targets.items():
            current = self.open.get(ident)
            if current is not None:
                was_reset = reading is not None and (
                    current["device_id"] != reading.device_id or current["last_rx"] > reading.rx
                    or current["last_tx"] > reading.tx)
                lost_link = reading is not None and current["generation"] != reading.generation
                unknown = current["boot"] != self.boot_id or was_reset
                if unknown or lost_link or reason:
                    same_counters = reading is not None and not unknown and (not lost_link or reason == "transport")
                    if same_counters:
                        self._accumulate(current, reading, now)
                    self._close(ident, current["checked"] if unknown or lost_link and not same_counters else now,
                                "unknown" if unknown else reason or "transport")
                    changed = True
                    current = None
            rate_rx = rate_tx = None
            if state == "ready" and reading is not None and current is None:
                self.open[ident] = current = {"id": ident, "role": meta["role"], "started": now, "checked": now,
                    "boot": self.boot_id, "device_id": reading.device_id, "generation": reading.generation,
                    "rx": 0, "tx": 0, "last_rx": reading.rx, "last_tx": reading.tx}
                changed = True
            elif reading is not None and current is not None:
                rate_rx, rate_tx = self._accumulate(current, reading, now)
            rows.append({**meta, "id": ident, "state": state,
                         "uptime": max(0, now - current["started"]) if current else None,
                         "rx": current["rx"] if current else None, "tx": current["tx"] if current else None,
                         "rate_rx": rate_rx, "rate_tx": rate_tx})
        retained = sorted((item for item in self.closed if 0 <= now - item["ended"] < RETENTION),
                          key=lambda item: item["ended"], reverse=True)[:MAX_RECORDS]
        changed = changed or len(retained) != len(self.closed)
        self.closed = retained
        due = self.open and (now < self.checkpoint or now - self.checkpoint >= CHECKPOINT)
        if changed or due:
            write_private(self.path, json.dumps({"open": self.open, "closed": retained}, separators=(",", ":")).encode())
            self.checkpoint = now
        self.report = (now, tuple(rows), tuple(retained))

    @staticmethod
    def _accumulate(item, reading, now):
        delta = (reading.rx - item["last_rx"], reading.tx - item["last_tx"])
        elapsed = now - item["checked"]
        if elapsed <= 0:
            return None, None
        item.update(rx=item["rx"] + delta[0], tx=item["tx"] + delta[1],
                    last_rx=reading.rx, last_tx=reading.tx, checked=now)
        return delta[0] // elapsed, delta[1] // elapsed

    def view(self, *, match="", hours=24):
        now = int(self.clock())
        checked, rows, history = self.report
        newer = 0 <= now - checked < STALE_AFTER
        visible = [item for item in history if 0 <= now - item["ended"] < hours * 3600]
        options = sorted({item["id"] for item in rows} | {item["id"] for item in visible})
        matched = [item for item in visible if not match or match == item["id"]]
        return {"checked": checked or None, "rows": [dict(row) if newer else {
                    **row, "state": "stale", "rate_rx": None, "rate_tx": None} for row in rows],
                "options": options, "history": matched[:PAGE_SIZE], "truncated": len(matched) > PAGE_SIZE}

    def expiry_timeout(self):
        return max(1, self.closed[-1]["ended"] + RETENTION - int(self.clock())) if self.closed else None
