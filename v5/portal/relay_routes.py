"""Закрытая страница туннелей и системных правил."""

from flask import abort, flash, redirect, render_template, request, session, url_for

from v5.core.network.relay_control import parse_rules

from .rpc import AgentRejected, AgentUnavailable


def register_relay(app, client, csrf_token, require_csrf, verify_admin, *, pairing_client):
    @app.get("/network/relay/pair")
    def relay_pair_page():
        if session.get("admin") is not True:
            return redirect(url_for("login"), code=303)
        try:
            status = pairing_client.relay_pair_status()
        except (AgentRejected, AgentUnavailable, AttributeError):
            status = None
        return render_template("relay_pair.html", pairing=status, csrf=csrf_token())

    @app.post("/network/relay/pair/<action>")
    def relay_pair_action(action):
        if session.get("admin") is not True:
            return redirect(url_for("login"), code=303)
        require_csrf()
        keys = {"offer": ("peer", "source", "target", "port"),
                "accept": ("ticket", "pin", "listen", "forward", "shared_ssh"),
                "connect": ("peer", "ticket", "pin", "scope"),
                "withdraw": ("entry",)}.get(action)
        if keys is None:
            abort(404)
        if request.form.get("confirm") != "yes":
            abort(400)
        if not verify_admin(request.form.get("admin_password", "")):
            flash("Пароль администратора не принят.", "error")
        else:
            try:
                fields = {key: request.form.get(key, "no" if key in ("forward", "shared_ssh") else "").strip()
                          for key in keys}
                pairing_client.relay_pair_start(action, fields)
                flash("Операция поставлена в очередь. Обновите состояние через несколько секунд.")
            except AgentRejected:
                flash("Операция отклонена. Проверьте данные, отпечаток и состояние мастера.", "error")
            except AgentUnavailable:
                flash("Служба настройки недоступна.", "error")
        return redirect(url_for("relay_pair_page"), code=303)

    @app.get("/network/relay")
    def relay_page():
        if session.get("admin") is not True:
            return redirect(url_for("login"), code=303)
        try:
            status = client.relay_status()
        except (AgentRejected, AgentUnavailable, AttributeError):
            status = None
        return render_template("relay.html", relay=status, csrf=csrf_token())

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
            parse_rules(rules)
            client.relay_save(rules=rules, priority=request.form.get("priority", ""),
                              enabled=request.form.get("enabled") == "yes", revision=request.form.get("revision", ""))
            flash("Настройки сохранены. Дождитесь подтверждения от службы маршрутизации.")
        except AgentRejected:
            flash("Проверьте порядок выходов или обновите страницу: конфигурация могла измениться.", "error")
        except AgentUnavailable:
            flash("Локальная служба управления недоступна.", "error")
        except ValueError as exc:
            flash(str(exc), "error")
        return redirect(url_for("relay_page"), code=303)
