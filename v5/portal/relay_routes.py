"""Закрытая страница туннелей и системных правил."""

from datetime import datetime, timezone
import os

from flask import abort, flash, make_response, redirect, render_template, request, session, url_for

from v5.core.network.relay_control import DEFAULT_RULES, parse_rules
from v5.core.network.geodata import MAX_DATA
from v5.core.network.relay_lists import LIMIT as LIST_LIMIT
from v5.core.network.relay_history import PEER_FILTER, WINDOWS
from v5.core.network.relay_pairing import NONCE, PEER_ID

from .rpc import AgentRejected, AgentUnavailable

_ACTIONS = {"offer": ("peer", "source", "target", "port"),
            "accept": ("ticket", "pin", "listen", "forward", "shared_ssh"),
            "connect": ("peer", "ticket", "pin", "scope"),
            "withdraw": ("entry",)}
_KINDS = {"offer": "offer", "accept": "answer", "connect": "connected", "withdraw": "withdrawn"}
_INPUT_ERRORS = {
    "fingerprint": "Отпечаток не совпал. Сверьте его в панели второго узла и попробуйте снова.",
    "expired": "Час действия приглашения истёк. Создайте новое приглашение на A.",
}
_JOB_ERRORS = {
    **_INPUT_ERRORS,
    "port_busy": "Порт занят. Если TCP/22 обслуживает штатный OpenSSH, на B явно выберите общий режим.",
    "shared_configuration": "Не удалось подтвердить настройки OpenSSH для этого адреса. SSH не изменён.",
    "shared_reload": "Не удалось применить настройки OpenSSH. Предыдущая конфигурация восстановлена.",
    "shared_rollback": "Не удалось подтвердить откат. Проверьте журнал OpenSSH в текущем сеансе.",
    "missing": "На сервере не найден необходимый компонент. Проверьте журнал мастера.",
    "timeout": "Время ожидания истекло. Проверьте журнал мастера и повторите попытку.",
}
_WINDOW_LABELS = dict(zip(WINDOWS, ("1 час", "2 часа", "6 часов", "12 часов", "24 часа", "7 дней", "30 дней")))


def _when(stamp):
    return datetime.fromtimestamp(stamp, timezone.utc).strftime("%d.%m %H:%M:%S UTC") if stamp is not None else "—"


def _size(amount):
    from .units import byte_size
    return byte_size(amount)


def _duration(seconds):
    if seconds is None:
        return "—"
    hours, seconds = divmod(seconds, 3600)
    minutes, seconds = divmod(seconds, 60)
    return f"{hours} ч {minutes} мин" if hours else f"{minutes} мин {seconds} с"


def register_relay(app, client, csrf_token, require_csrf, verify_admin, *,
                   pairing_client, wizard_csp, wizard_integrity, rules_csp, rules_integrity, read_status=None):
    def snapshot():
        # Не запускать отдельный процесс обновления для каждого просмотра правил.
        if read_status is not None:
            try:
                return read_status()
            except AgentRejected as exc:
                if exc.code != "invalid_request":
                    raise
        return client.relay_status()

    @app.get("/network/relay/pair")
    def relay_pair_page():
        if session.get("admin") is not True:
            return redirect(url_for("login"), code=303)
        step = request.args.get("step", "choose")
        if step not in {"choose", *_ACTIONS}:
            abort(404)
        job = request.args.get("job", "")
        peer = request.args.get("peer", "")
        if not PEER_ID.fullmatch(peer):
            peer = ""
        status, message, refresh, automatic = {}, None, None, None
        if step in _ACTIONS and NONCE.fullmatch(job):
            refresh = url_for("relay_pair_page", step=step, job=job)
            try:
                status = pairing_client.relay_pair_status()
            except AgentUnavailable:
                status = {}
                message = "Служба настройки недоступна. Обновите состояние вручную."
            else:
                if status.get("job") != job:
                    status = {}
                    message = "Результат этой операции больше не хранится."
                elif status.get("phase") == "pending":
                    count = request.args.get("poll", "0")
                    if count.isascii() and count.isdigit() and len(count) <= 2 and int(count) < 40:
                        automatic = url_for("relay_pair_page", step=step, job=job, poll=int(count) + 1)
                elif status.get("phase") == "failed":
                    message = _JOB_ERRORS.get(status.get("error"), "Операция не завершена. Проверьте адреса и журнал мастера.")
                elif status.get("kind") != _KINDS[step]:
                    status = {}
                    message = "Результат относится к другому шагу."
        result = make_response(render_template(
            "relay_pair.html", step=step, pairing=status, message=message, peer=peer, refresh=refresh,
            automatic=automatic, wizard_integrity=wizard_integrity, csrf=csrf_token(),
        ))
        result.headers["Content-Security-Policy"] = wizard_csp
        return result

    @app.post("/network/relay/pair/<action>")
    def relay_pair_action(action):
        if session.get("admin") is not True:
            return redirect(url_for("login"), code=303)
        require_csrf()
        keys = _ACTIONS.get(action)
        if keys is None:
            abort(404)
        if request.form.get("confirm") != "yes":
            abort(400)
        job = None
        if not verify_admin(request.form.get("admin_password", "")):
            flash("Пароль администратора не принят.", "error")
        else:
            try:
                fields = {key: request.form.get(key, "no" if key in ("forward", "shared_ssh") else "").strip()
                          for key in keys}
                if action == "connect":
                    fields["scope"] = ""
                started = pairing_client.relay_pair_start(action, fields)
                identifier = started.get("job", "")
                if isinstance(identifier, str) and NONCE.fullmatch(identifier):
                    job = identifier
                else:
                    flash("Служба не подтвердила постановку задачи. Проверьте её версию или журнал.", "error")
            except AgentRejected as exc:
                flash(_INPUT_ERRORS.get(exc.code.removeprefix("relay_pair_"),
                      "Операция отклонена. Проверьте данные или дождитесь завершения предыдущей операции."), "error")
            except AgentUnavailable:
                flash("Служба настройки недоступна.", "error")
        peer = request.form.get("peer", "") if not job and action == "connect" else ""
        return redirect(url_for("relay_pair_page", step=action, job=job,
                                peer=peer if PEER_ID.fullmatch(peer) else None), code=303)

    @app.get("/network/relay")
    def relay_page():
        if session.get("admin") is not True:
            return redirect(url_for("login"), code=303)
        try:
            status = snapshot()
        except (AgentRejected, AgentUnavailable, AttributeError):
            status = None
        peer = request.args.get("peer", "")
        hours = request.args.get("hours", default=24, type=int)
        if not PEER_FILTER.fullmatch(peer) or hours not in WINDOWS:
            abort(400)
        try:
            telemetry = None if request.args.get("tab") == "rules" else pairing_client.relay_history(peer, hours)
        except (AgentUnavailable, AttributeError):
            telemetry = None
        if not isinstance(telemetry, dict):
            telemetry = None
        response = make_response(render_template(
            "relay.html", relay=status, telemetry=telemetry, hours=hours, peer_filter=peer,
            windows=_WINDOW_LABELS, when=_when, size=_size, duration=_duration, csrf=csrf_token(),
            rules_integrity=rules_integrity, ru_rule=DEFAULT_RULES))
        response.headers["Content-Security-Policy"] = rules_csp + "; connect-src 'self'"
        return response

    @app.post("/network/relay/preview")
    def relay_preview():
        if session.get("admin") is not True:
            return redirect(url_for("login"), code=303)
        require_csrf()
        draft = "rules" in request.form
        extra = {"rules": request.form["rules"], "priority": request.form.get("priority", "")} if draft else {}
        try:
            row = client.relay_preview(address=request.form.get("address", "").strip(),
                                       name=request.form.get("domain", "").strip(),
                                       revision=request.form.get("revision", ""), **extra)
            label = ("Правило " + str(row["match"])) if row["match"] else "Без совпадения"
            action = {"direct": "напрямую через этот сервер", "tunnel": "в туннель",
                      "block": "блок"}.get(row["target"], "не определено")
            suffix = ""
            if row["target"] == "tunnel":
                if row["ipv6_blocked"]:
                    suffix = " IPv6 сейчас блокируется на туннельном маршруте."
                elif row["peer"]:
                    suffix = f" По последнему замеру выход: {row['peer']}."
                else:
                    suffix = " Нет подтверждённого выхода: туннельный трафик блокируется."
            if draft:
                return {"message": f"Черновик: {label} → {action}.{suffix}"}
            flash(f"Предпросмотр: {label} → {action}.{suffix}")
        except AgentRejected:
            if draft:
                return {"message": "Проверьте правила, выходы, адрес и наличие геобаз."}, 400
            flash("Предпросмотр не получен. Проверьте адрес, геобазы и актуальность страницы.", "error")
        except AgentUnavailable:
            if draft:
                return {"message": "Служба маршрутизации недоступна."}, 503
            flash("Служба маршрутизации недоступна.", "error")
        return redirect(url_for("relay_page", _anchor="relay-preview"), code=303)

    @app.get("/network/relay/sources")
    def relay_sources_page():
        if session.get("admin") is not True:
            return redirect(url_for("login"), code=303)
        try:
            relay = snapshot()
            choices = client.relay_choices() if relay.get("settings") else {}
        except AgentUnavailable:
            relay, choices = None, {}
        return render_template("relay_sources.html", relay=relay, choices=choices, csrf=csrf_token())

    @app.post("/network/relay/sources")
    def relay_sources_save():
        if session.get("admin") is not True:
            return redirect(url_for("login"), code=303)
        require_csrf()
        if request.form.get("confirm") != "yes":
            abort(400)
        if not verify_admin(request.form.get("admin_password", "")):
            flash("Пароль администратора не принят.", "error")
        else:
            try:
                client.relay_sources(interfaces=request.form.getlist("interfaces"),
                                     xray=request.form.get("xray") == "yes", ssh=request.form.getlist("ssh"),
                                     revision=request.form.get("revision", ""))
                flash("Источники сохранены. Дождитесь подтверждения применения и переподключите выбранных пользователей.")
            except AgentUnavailable:
                flash("Источники не сохранены. Проверьте учётки, геобазы и поддержку выделения входов. Прежняя ревизия не заменена.", "error")
        return redirect(url_for("relay_sources_page"), code=303)

    @app.get("/network/relay/data")
    def relay_data_page():
        if session.get("admin") is not True:
            return redirect(url_for("login"), code=303)
        try:
            relay = snapshot()
        except AgentUnavailable:
            relay = None
        return render_template("relay_data.html", relay=relay, csrf=csrf_token(), when=_when)

    @app.post("/network/relay/data/<any(geo,dns):channel>")
    def relay_data_save(channel):
        if session.get("admin") is not True:
            return redirect(url_for("login"), code=303)
        # Уже установленный шлюз разрешает большие загрузки только по пути geo.
        action = request.args.get("action", channel)
        if action != channel and not (channel == "geo" and action in ("list", "auto")):
            abort(400)
        require_csrf()
        if request.form.get("confirm") != "yes":
            abort(400)
        if not verify_admin(request.form.get("admin_password", "")):
            flash("Пароль администратора не принят.", "error")
            return redirect(url_for("relay_data_page"), code=303)
        try:
            if action == "auto":
                client.relay_auto(request.form.get("enabled") == "yes")
                flash("Настройка автообновления сохранена. Результат проверки появится после обновления страницы.")
            elif action == "list":
                name = request.form.get("name", "").strip()
                file = request.files.get("list_file")
                url = request.form.get("url", "").strip()
                if request.form.get("delete") == "yes":
                    client.relay_list(name=name, source="delete", url="", size=0)
                    flash("Список удалён.")
                elif bool(file) == bool(url):
                    raise ValueError
                elif file:
                    size = file.stream.seek(0, os.SEEK_END)
                    file.stream.seek(0)
                    if not 0 < size <= LIST_LIMIT:
                        abort(413)
                    client.relay_list(file.stream, name=name, source="upload", url="", size=size)
                    flash("Список добавлен. Укажите list:" + name + " в условиях правила.")
                else:
                    client.relay_list(name=name, source="url", url=url, size=0)
                    flash("Список добавлен. Укажите list:" + name + " в условиях правила.")
            elif action == "geo":
                source, file = request.form.get("source"), request.files.get("base")
                if source == "upload" and file:
                    size = file.stream.seek(0, os.SEEK_END)
                    file.stream.seek(0)
                    if not 0 < size <= MAX_DATA:
                        abort(413)
                    upload = file.stream
                elif source == "loyalsoldier" and not file:
                    size, upload = 0, None
                else:
                    raise ValueError
                client.relay_geo(upload, kind=request.form.get("kind"), source=source, size=size,
                                 version=request.form.get("version", ""), digest=request.form.get("digest", "").strip())
                flash("Геобаза прошла проверку SHA-256 и категорий. Обновите сводку, чтобы подтвердить применение.")
            else:
                if request.form.get("dns_action") == "disable":
                    settings = None
                elif request.form.get("dns_action") == "save":
                    settings = {key: request.form.get(key, "").strip() for key in ("listen", "upstream", "sources")}
                    settings["port"] = int(request.form.get("port", ""))
                else:
                    raise ValueError
                client.relay_dns(settings)
                flash("Настройки DNS сохранены. Обновите сводку, чтобы подтвердить применение.")
        except (AgentRejected, ValueError):
            flash("Список не изменён. Проверьте имя, файл или публичный HTTPS-адрес. Имя должно быть новым; "
                  "для удаления сначала уберите ссылки из правил." if action == "list" else
                  "Изменение отклонено: проверьте параметры, SHA-256, категории и требования действующих правил.", "error")
        except AgentUnavailable:
            flash("Служба не подтвердила результат. Проверьте состояние перед повтором.", "error")
        return redirect(url_for("relay_data_page"), code=303)

    @app.post("/network/relay")
    def relay_save():
        if session.get("admin") is not True:
            return redirect(url_for("login"), code=303)
        require_csrf()
        if request.form.get("confirm") != "yes":
            abort(400)
        if not verify_admin(request.form.get("admin_password", "")):
            flash("Пароль администратора не принят.", "error")
            return redirect(url_for("relay_page"), code=303)
        rules = request.form.get("rules", "")
        try:
            if "list:" not in rules:
                parse_rules(rules)
            client.relay_save(rules=rules, priority=request.form.get("priority", ""),
                              enabled=request.form.get("enabled") == "yes", revision=request.form.get("revision", ""))
            flash("Настройки сохранены. Дождитесь подтверждения от службы маршрутизации.")
        except AgentRejected as exc:
            if exc.code == "relay_activation_pending":
                flash("Настройки сохранены, но запуск службы не подтверждён. Проверьте её журнал.", "error")
            else:
                flash("Проверьте правила, клиентские входы и список выходов, затем обновите страницу.", "error")
        except AgentUnavailable:
            flash("Локальная служба управления недоступна.", "error")
        except ValueError as exc:
            flash(str(exc), "error")
        return redirect(url_for("relay_page"), code=303)
