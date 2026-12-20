"""Настройка названия и доменов через ограниченную операцию узла."""

from flask import abort, flash, g, redirect, render_template, request, session, url_for
from v5.core.maintenance.names import revision, validate

MESSAGES = {
    "saved": "Изменения применены.",
    "busy": "Выполняется другая операция. Дождитесь её завершения.",
    "current": "Нельзя удалить текущий адрес. Войдите через новый адрес или IP.",
    "changed": "Список изменился. Обновите страницу и повторите действие.",
    "invalid": "Имя уже добавлено, не найдено или достигнут лимит в 16 доменов.",
    "check_https": "Проверьте сертификат и доступность HTTPS нового основного адреса.",
    "in_use": "Домен используется маршрутом. Сначала измените настройки модуля.",
    "failed": "Изменение не подтверждено. Проверьте диагностику шлюза.",
}


def register_names(app, client, jobs, csrf_token, require_csrf, verify_admin):
    @app.route("/settings/names", methods=["GET", "POST"])
    def names_page():
        if session.get("admin") is not True:
            return redirect(url_for("login"), code=303)
        token = revision(g.hosts, g.portal_title)
        if request.method == "POST":
            require_csrf()
            action = request.form.get("action", "")
            try:
                value = validate(action, request.form.get("value", ""))
            except ValueError:
                flash("Введите корректное название или домен без схемы, пути и порта.")
                return redirect(url_for("names_page"), code=303)
            if action == "remove" and request.form.get("confirm") != "yes":
                abort(400)
            if request.form.get("revision") != token:
                flash(MESSAGES["changed"])
            elif not verify_admin(request.form.get("admin_password", "")):
                flash("Пароль администратора не принят.")
            elif jobs.start("names", client.names, {"action": action, "value": value,
                                                     "revision": token, "origin": request.host.lower()}):
                return redirect(url_for("names_page", check=1), code=303)
            else:
                flash(MESSAGES["busy"])
            return redirect(url_for("names_page"), code=303)
        if request.args.get("check"):
            task = jobs.snapshot()
            if task and task["name"] == "names" and task["phase"] == "running":
                return render_template("pending.html", target=url_for("names_page", check=1), names=True)
            flash(MESSAGES.get(task.get("code") if task else None, MESSAGES["failed"]))
            return redirect(url_for("names_page"), code=303)
        public = [host for host in g.hosts if host not in ("127.0.0.1:8443", "localhost:8443")]
        return render_template("names.html", domains=public[1:], ip=public[0] if public else None,
                               csrf=csrf_token(), revision=token)
