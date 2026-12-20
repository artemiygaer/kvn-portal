"""Одна загрузка на процесс, без сохранения секретов и без фоновых задач в простое."""

from concurrent.futures import ThreadPoolExecutor, wait
from threading import Lock
from time import monotonic

from .rpc import AgentUnavailable


def background_reader():
    # Не удерживаем запрос до тайм-аута шлюза. В простое потоков нет.
    pending = {}
    lock = Lock()

    def read(key, callback, *args):
        with lock:
            for name, (task, started) in list(pending.items()):
                if task.done() and monotonic() - started > 35:
                    del pending[name]
            if key not in pending:
                if len(pending) >= 2:
                    raise AgentUnavailable
                executor = ThreadPoolExecutor(max_workers=1)
                pending[key] = (executor.submit(callback, *args), monotonic())
                executor.shutdown(wait=False)
            task = pending[key][0]
        if not wait((task,), timeout=3).done:
            return None
        with lock:
            if key in pending and pending[key][0] is task:
                del pending[key]
        return task.result()

    return read


class Downloads:
    def __init__(self):
        self.lock = Lock()
        self.pending = None
        self.catalog = []
        self.checked = 0

    def start(self, action, callback, *args):
        with self.lock:
            if self.pending and not self.pending[1].done():
                return False
            if action == "catalog" and monotonic() - self.checked < 60 and self.checked:
                return False
            executor = ThreadPoolExecutor(max_workers=1)
            future = executor.submit(callback, *args)
            executor.shutdown(wait=False)
            self.pending = (action, future, monotonic())
            return True

    def snapshot(self):
        with self.lock:
            if self.pending is None:
                return None
            name, task, started = self.pending
            if not task.done():
                return {"name": name, "phase": "running"}
            if monotonic() - started > 900:
                self.pending = None
                return None
            try:
                result = task.result()
                if name == "catalog" and self.checked < started:
                    self.catalog = result["items"]
                    self.checked = monotonic()
            except (AgentUnavailable, OSError, ValueError, KeyError, TypeError):
                return {"name": name, "phase": "failed"}
            return {"name": name, "phase": "done", "prepared": result if name == "module" else None,
                    "code": result.get("code") if name in ("names", "guard") else None}
