"""Настройка названия и доменов через ограниченную операцию узла."""

from flask import abort, flash, g, redirect, render_template, request, session, url_for
from v5.core.maintenance.names import revision, validate

MESSAGES = {
    "saved": "Изменения применены.",
    "busy": "Выполняется другая операция. Дождитесь её завершения.",
    "current": "Нельзя удалить текущий адрес. Войдите через новый адрес или IP.",
    "changed": "Список изменился. Обновите страницу и повторите действие.",
    "invalid": "Проверьте имя и обновите список доменов.",
    "duplicate": "Этот домен уже в списке. Повторно добавлять его не нужно.",
    "limit": "Достигнут лимит в 16 доменов. Сначала удалите неиспользуемое имя.",
    "missing": "Этого домена уже нет в списке. Обновите страницу.",
    "no_certificate": "У нового основного адреса нет активного сертификата. Сначала выпустите его в разделе «Сертификаты HTTPS».",
    "check_https": "Не удалось подтвердить HTTPS нового основного адреса. Проверьте срок сертификата и вход в панель по этому адресу.",
    "in_use": "Домен занят маршрутом модуля. Сначала измените его SNI в настройках модуля.",
    "registry_mismatch": "Список адресов панели не совпадает с реестром шлюза. Проверьте настройки доступа по SSH.",
    "permission": "Не хватает прав для работы с настройками доменов. Проверьте владельца и права файлов по SSH.",
    "config_invalid": "nginx не принял новую конфигурацию. Прежняя не изменена. Проверьте события HTTPS-шлюза и журнал portal-names.",
    "apply_rolled_back": "Не удалось применить изменение. Шлюз вернулся к прежней конфигурации. Проверьте его журнал.",
    "rollback_unconfirmed": "Не удалось подтвердить откат шлюза. Не закрывайте SSH-сеанс. Выполните проверку из раздела «Диагностика».",
    "job_failed": "Служба изменения доменов не завершила операцию. Проверьте журнал portal-names по SSH.",
    "timeout": "Служба не ответила вовремя. Обновите список доменов и проверьте шлюз, прежде чем повторять.",
    "failed": "Изменение не подтверждено. Обновите список доменов и проверьте диагностику шлюза.",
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
            code = task.get("code") if task and task["name"] == "names" else None
            flash(MESSAGES.get(code, MESSAGES["failed"]), "success" if code == "saved" else "error")
            return redirect(url_for("names_page"), code=303)
        public = [host for host in g.hosts if host not in ("127.0.0.1:8443", "localhost:8443")]
        return render_template("names.html", domains=public[1:], ip=public[0] if public else None,
                               csrf=csrf_token(), revision=token)
