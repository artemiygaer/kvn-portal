"""Публикация смены выхода без сброса DNS и без промежуточного выхода через A."""

import subprocess

from .nft import NftPlan
from .relay_nft import ClientNftables, RouteTable, select_egress, tables
from .relay_policy import Policy


def _ip(command):
    subprocess.run(command, check=True, timeout=8, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, env={"LC_ALL": "C"})


class KernelSwitch:
    def __init__(self, policy: Policy, interfaces: dict[str, str], compiled: NftPlan, *,
                 nft=None, ip=_ip):
        self.policy, self.interfaces, self.compiled = policy, dict(interfaces), compiled
        self.nft = nft if nft is not None else ClientNftables()
        self.ip = ip
        self.active = None
        tables(policy, self.interfaces, {})  # Проверка полного списка до системных вызовов.

    def switch(self, ready: dict[str, bool]) -> tuple[RouteTable, ...]:
        desired = tables(self.policy, self.interfaces, ready)
        if desired == self.active:
            return desired
        self.nft.verify_compiled(self.compiled, required=True)
        # При сбое повторяем всю операцию, а не считаем состояние применённым.
        # Сначала запираем маркированный выход, затем меняем ядро и отпираем его.
        self.active = None
        self.nft.update_egress(select_egress(self.policy, tables(self.policy, self.interfaces, {})))
        for route in desired:
            for family in (4, 6):
                self.ip(route.select(family))
        self.nft.update_egress(select_egress(self.policy, desired))
        self.active = desired
        return desired
