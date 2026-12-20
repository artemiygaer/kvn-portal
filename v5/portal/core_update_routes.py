"""Административный интерфейс подготовки и отдельного обновления ядра."""

from datetime import datetime, timezone
import os

from flask import abort, flash, make_response, redirect, render_template, request, session, url_for

from v5.core.maintenance.core_bundle import MAX_BUNDLE

from .rpc import AgentRejected, AgentUnavailable

MESSAGES = {
    "publisher_not_configured": "Не закреплён ключ издателя. Обновление отклонено.",
    "insecure_publisher_pin": "Небезопасный файл ключа издателя.",
    "invalid_package_signature": "Подпись обновления не совпадает с доверенным ключом.",
    "core_version_not_newer": "Установлена такая же или более новая версия ядра.",
    "core_github_tag": "Выберите стабильный выпуск v5 из списка.",
    "core_github_asset_missing": "В релизе нет пакета обновления ядра.",
    "core_github_metadata": "Не найден стабильный релиз v5 с корректным пакетом.",
    "core_github_digest": "SHA-256 файла GitHub не совпал.",
    "core_github_version": "Версия пакета не совпадает с тегом релиза.",
    "core_github_timeout": "GitHub не ответил вовремя.",
    "github_unavailable": "GitHub недоступен. Можно загрузить пакет вручную.",
    "github_rate_limited": "Сработал лимит запросов GitHub. Повторите позже или загрузите пакет вручную.",
    "github_redirect_refused": "GitHub вернул недопустимое перенаправление.",
    "core_prepared_limit": "Сначала удалите ненужные подготовленные пакеты.",
    "core_update_busy": "Другая операция с обновлением ещё выполняется.",
    "core_not_ready": "Пакет уже запущен, устарел или больше не готов.",
    "core_start_unavailable": "Не удалось передать обновление системной службе.",
}


def _when(value):
    return datetime.fromtimestamp(value, timezone.utc).strftime("%d.%m.%Y %H:%M UTC") if value is not None else ""


def register_core_update(app, client, csrf_token, require_csrf, csp):
    @app.get("/maintenance/update")
    def core_update_page():
        if session.get("admin") is not True:
            return redirect(url_for("login"), code=303)
        if request.args.get("download") == "1":
            job = app.extensions["downloads"].snapshot()
            if job and job["name"] == "core" and job["phase"] == "running":
                return render_template("pending.html", target=url_for("core_update_page", download=1))
            if not job or job["name"] != "core" or job["phase"] != "done":
                flash("Не удалось подтвердить загрузку. Проверьте подготовленные пакеты ниже.", "error")
            return redirect(url_for("core_update_page"), code=303)
        try:
            status = client.status()
            if not isinstance(status.get("records"), list):
                raise AgentUnavailable
        except AgentUnavailable:
            status = None
        catalog = status.get("release_catalog", {}) if status is not None else {}
        query = " ".join(request.args.get("q", "")[:100].split())
        key = query.casefold()
        releases = catalog.get("items", [])
        matching = [row for row in releases if key in (row["tag"] + " " + row["title"]).casefold()]
        response = make_response(render_template("core_update.html", status=status, csrf=csrf_token(), messages=MESSAGES,
                                                 catalog=catalog, releases=matching, total_releases=len(releases),
                                                 query=query, when=_when))
        response.headers["Content-Security-Policy"] = csp + "; script-src 'self'"
        return response

    @app.post("/maintenance/update/<any(upload,github,start,discard,reconcile):action>")
    def core_update_action(action):
        if session.get("admin") is not True:
            return redirect(url_for("login"), code=303)
        require_csrf()
        try:
            if action == "upload":
                uploaded = request.files.get("bundle")
                if not uploaded:
                    abort(400)
                size = uploaded.stream.seek(0, os.SEEK_END)
                uploaded.stream.seek(0)
                if not 0 < size <= MAX_BUNDLE:
                    abort(413)
                client.upload(uploaded.stream, size)
                flash("Пакет проверен и готов к отдельному запуску.")
            elif action == "github":
                intent = request.form.get("intent", "download")
                if intent == "check":
                    if client.check_releases().get("checked") is False:
                        flash("Недавняя проверка уже выполнена или ещё идёт. Ниже показан последний результат.")
                elif intent == "download":
                    tag = request.form.get("tag", "")
                    if not tag:
                        abort(400)
                    if request.form.get("background") == "yes":
                        if not app.extensions["downloads"].start("core", client.github, tag):
                            flash("Дождитесь текущей загрузки.")
                            return redirect(url_for("core_update_page"), code=303)
                        return redirect(url_for("core_update_page", download=1), code=303)
                    client.github(tag)
                    flash("Пакет с GitHub проверен и готов к отдельному запуску.")
                else:
                    abort(400)
            elif action == "start":
                if request.form.get("confirm") != "yes":
                    abort(400)
                client.start(request.form.get("ticket", ""))
                flash("Обновление передано системной службе. Портал может кратко отключиться.")
            elif action == "discard":
                if request.form.get("confirm") != "yes":
                    abort(400)
                client.discard(request.form.get("ticket", ""))
                flash("Запись подготовленного обновления удалена.")
            else:
                if request.form.get("confirm") != "yes":
                    abort(400)
                client.reconcile(request.form.get("ticket", ""))
                flash("Служба не работает. Проверьте восстановление по SSH перед повторной попыткой.", "error")
        except AgentRejected as exc:
            flash(MESSAGES.get(exc.code, "Обновление отклонено проверкой. Рабочее ядро не изменено."), "error")
        except AgentUnavailable:
            flash("Результат не подтверждён. Обновите страницу и проверьте состояние по SSH.", "error")
        return redirect(url_for("core_update_page"), code=303)
