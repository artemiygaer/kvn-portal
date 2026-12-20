"""Входы и управление Fail2ban без доступа веб-процесса к журналу и firewall."""

from concurrent.futures import ThreadPoolExecutor, TimeoutError
from threading import Lock
from time import monotonic

from flask import abort, flash, redirect, render_template, request, session, url_for
from v5.core.maintenance.guard import JAILS, address, validate
from .rpc import AgentUnavailable


MESSAGES = {
    "installed": "Fail2ban установлен. Выберите входы для защиты и примените настройки.",
    "present": "Fail2ban уже установлен.",
    "manual": "Нужна ручная проверка пакетов и конфигурации Fail2ban по SSH.",
    "saved": "Настройки применены, состояние правил проверено.",
    "reverted": "Правила не прошли проверку. Восстановлены предыдущие файлы настроек.",
    "unbanned": "Адрес разблокирован в выбранном правиле.",
    "absent": "Блокировка уже снята.",
}


def register_security(app, client, jobs, csrf_token, require_csrf, verify_admin):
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
        try:
            data = task.result(timeout=3)
        except TimeoutError:
            return None
        finally:
            with lock:
                if task.done() and key in pending and pending[key][0] is task:
                    del pending[key]
        return data

    @app.get("/access/entries")
    def auth_log():
        if session.get("admin") is not True:
            return redirect(url_for("login"), code=303)
        source = request.args.get("source", "all")
        result = request.args.get("result", "all")
        if source not in ("all", "ssh", "web") or result not in ("all", "ok", "failed"):
            abort(400)
        try:
            log = read((source, result), client.auth_log, source, result)
            if log is None:
                return render_template("pending.html", target=url_for("auth_log", source=source, result=result), reading=True)
        except AgentUnavailable:
            log = None
        return render_template("auth_log.html", log=log, source=source, result=result)

    @app.route("/access/guard", methods=["GET", "POST"])
    def guard_page():
        if session.get("admin") is not True:
            return redirect(url_for("login"), code=303)
        if request.method == "POST":
            require_csrf()
            form = request.form
            action = form.get("action")
            try:
                if action == "save":
                    data = {field: int(form[field]) for field in ("attempts", "window", "duration", "ssh_port")}
                    params = validate(dict(data, trusted=form.get("trusted", ""), ssh=form.get("ssh") == "yes",
                                           web=form.get("web") == "yes"))
                elif action == "unban" and form.get("jail") in JAILS:
                    params = {"ip": address(form.get("ip")), "jail": form["jail"]}
                elif action == "install":
                    params = {}
                else:
                    abort(400)
            except ValueError:
                flash("Проверьте порт, диапазоны настроек и отдельные IP-адреса исключений.")
                return redirect(url_for("guard_page"), code=303)
            if not verify_admin(form.get("admin_password", "")):
                flash("Пароль администратора не принят.")
            elif jobs.start("guard", client.guard_action, action, params):
                return redirect(url_for("guard_page", check=1), code=303)
            else:
                flash("Дождитесь завершения предыдущей операции.")
            return redirect(url_for("guard_page"), code=303)
        if request.args.get("check"):
            task = jobs.snapshot()
            if task and task["name"] == "guard" and task["phase"] == "running":
                return render_template("pending.html", target=url_for("guard_page", check=1), guard=True)
            code = task.get("code") if task and task["name"] == "guard" else None
            flash(MESSAGES.get(code, "Операция не подтверждена. Проверьте состояние и журнал Fail2ban."))
            return redirect(url_for("guard_page"), code=303)
        try:
            state = read("guard", client.guard_status)
            if state is None:
                return render_template("pending.html", target=url_for("guard_page"), reading=True)
        except AgentUnavailable:
            state = None
        return render_template("guard.html", state=state, csrf=csrf_token(),
                               client_ip=request.headers.get("X-KVN-Client-IP", request.remote_addr))
