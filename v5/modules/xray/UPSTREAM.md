# Xray на портале

Проверенная версия для сборки модуля — официальный [Xray-core v26.12.22](https://github.com/XTLS/Xray-core/releases/tag/v26.12.22). Манифест образа, полученный из GHCR в WSL:

- OCI index: `sha256:79bff179bca033e4ffd65b44ff194561330e1514ebf55a9da44aadd6a195afb7`;
- Linux amd64: `sha256:060c31d49ff5ab497a7c38021326afb63f7fc2754d3e9c4564cd4155c500ef48`;
- Linux arm64: `sha256:87fe8e4c1b38e833ae9fb09fc5b71ed68683795e793affa6bc6036e869fc1410`.

Core-установщик не включает образ или конфигурацию. Пакет модуля ссылается на фиксированный digest платформы либо содержит проверяемый офлайн-образ. Живые соединения на amd64 проверены отдельно в изолированной сети WSL.

Протоколы сверяются с [документацией XTLS](https://xtls.github.io/en/config/transport.html). Внешний Reality и self-steal — разные явные режимы. В self-steal цель ограничена loopback fallback сайта; Xray не обслуживает админский TCP/8443.

[Описание `listen` в Xray](https://github.com/XTLS/Xray-docs-next/blob/main/docs/en/config/inbound.md) подтверждает, что `0.0.0.0` открывает обе семьи IP. Поэтому сетевой план и проверка готовности учитывают обе; заданный явно IPv4 публикуется только на нём.

Клиентский экспорт: URI `vless://` и подписка V2Ray из этих URI, закодированных base64. [HAPP](https://www.happ.su/main/dev-docs/examples-of-links-and-parameters) документирует импорт VLESS и текстовых подписок, [Karing](https://github.com/KaringX/karing/tree/v1.2.25.2802#features) — совместимость с подписками V2Ray. [В известном случае Karing/xHTTP](https://github.com/KaringX/karing/issues/1804) разработчик рекомендовал User-Agent `v2ray`; рендер KVN не меняется от User-Agent. Проверка полей URI и соединения Xray не заменяют испытание импорта на каждой платформе клиентов.
