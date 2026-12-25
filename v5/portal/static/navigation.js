// Панель сохраняет только предпочтения интерфейса в браузере.
(() => {
    const nav = document.querySelector(".portal-nav");
    if (!nav) return;
    const menu = document.querySelector("[data-nav-toggle]");
    const theme = document.querySelector("[data-theme-toggle]");
    const compact = matchMedia("(max-width: 62rem)");
    function pref(key, value) {
        try {
            if (value !== undefined) localStorage.setItem("portal." + key, value);
            return localStorage.getItem("portal." + key);
        } catch { return null; }
    }
    function show(open) {
        nav.hidden = !open;
        document.body.classList.toggle("collapsed", !open);
        menu.setAttribute("aria-expanded", String(open));
        window.dispatchEvent(new Event("resize"));
    }
    function palette(value) {
        const choices = {system: "Авто", light: "Светлая", dark: "Тёмная"};
        const key = Object.hasOwn(choices, value) ? value : "system";
        document.documentElement.dataset.theme = key;
        theme.textContent = "Тема: " + choices[key];
    }
    theme.hidden = menu.hidden = false;
    palette(pref("theme"));
    theme.addEventListener("click", () => {
        const next = {system:"light", light:"dark", dark:"system"}[document.documentElement.dataset.theme];
        palette(next);
        pref("theme", next);
    });
    const restore = () => show(!compact.matches && pref("nav") !== "closed");
    restore();
    compact.addEventListener("change", restore);
    menu.addEventListener("click", () => {
        show(nav.hidden);
        if (!compact.matches) pref("nav", nav.hidden ? "closed" : "open");
    });
    for (const group of nav.querySelectorAll(".nav-group")) {
        group.open = group.classList.contains("is-current");
    }
    document.addEventListener("keydown", event => {
        if (event.key !== "Escape" || nav.hidden) return;
        const group = event.target.closest(".nav-group");
        if (group && group.open) {
            group.open = false;
            group.querySelector("summary").focus();
        } else if (compact.matches) {
            show(false);
            menu.focus();
        }
    });
})();

// История в пределах вкладки; сервер не хранит образцы для мини-графиков.
(() => {
    const waiting = document.querySelector("[data-job-poll]");
    if (waiting) {
        const poll = () => {
            if (document.hidden || document.querySelector("input:focus, textarea:focus, select:focus"))
                setTimeout(poll, 4500);
            else location.reload();
        };
        setTimeout(poll, 4500);
    }
    const toggle = document.querySelector("[data-live-toggle]");
    if (!toggle) return;
    let active = true, busy = false;
    const series = new Map(), prev = new Map();
    const stamp = document.querySelector("[data-live-stamp]");
    const paint = () => {
        for (const cell of document.querySelectorAll("dt[data-stat]")) {
            if (!cell.dataset.value) continue;
            const key = cell.dataset.stat, now = performance.now();
            let y = Number(cell.dataset.value);
            if (key === "rx" || key === "tx") {
                const last = prev.get(key);
                prev.set(key, {y, now});
                if (!last || y < last.y || now <= last.now) continue;
                y = (y - last.y) * 1000 / (now - last.now);
                const rate = document.createElement("small");
                const units = ["Б", "КиБ", "МиБ", "ГиБ", "ТиБ", "ПиБ", "ЭиБ"];
                let speed = y, index = 0;
                while (Math.round(speed * 10) >= 10240 && index < units.length - 1) {
                    speed /= 1024;
                    index++;
                }
                rate.textContent = speed.toLocaleString("ru", {maximumFractionDigits: 1}) + " " + units[index] + "/с";
                cell.parentNode.append(rate);
            }
            const values = [...(series.get(key) || []).slice(-29), y];
            series.set(key, values);
            if (values.length < 2) continue;
            const hi = key === "cpu" ? 100 : Math.max(1, ...values);
            const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
            svg.classList.add("trend");
            svg.setAttribute("preserveAspectRatio", "none");
            const path = document.createElementNS(svg.namespaceURI, "polyline");
            svg.setAttribute("viewBox", "0 0 116 26");
            svg.setAttribute("aria-hidden", "true");
            path.setAttribute("points", values.map((value, i) =>
                [116 * i / (values.length - 1), 24 - value * 22 / hi].join(",")).join(" "));
            svg.append(path);
            cell.parentNode.append(svg);
        }
    };
    const refresh = async () => {
        const panel = document.querySelector("[data-live-panel]");
        if (!active || busy || document.hidden || panel.contains(document.activeElement)) return;
        busy = true;
        try {
            const response = await fetch("?live=1", {cache: "no-store", redirect: "error", signal: AbortSignal.timeout(12000)});
            if (!response.ok) throw Error();
            const fragment = new DOMParser().parseFromString(await response.text(), "text/html").querySelector("[data-live-panel]");
            if (!fragment) throw Error();
            if (active && !document.hidden && !panel.contains(document.activeElement)) {
                panel.replaceWith(fragment);
                paint();
                stamp.textContent = "Обновлено в " + new Date().toLocaleTimeString("ru") + " · каждые 10 с";
            }
        } catch {
            stamp.textContent = "Данные устарели. Проверьте соединение и вход в панель.";
        } finally { busy = false; }
    };
    toggle.hidden = false;
    stamp.textContent = "Автообновление показателей и SSH · каждые 10 с";
    toggle.addEventListener("click", () => {
        active = !active;
        toggle.setAttribute("aria-pressed", String(active));
        toggle.textContent = active ? "Пауза" : "Возобновить";
        if (active) refresh();
        else stamp.textContent = "Автообновление приостановлено";
    });
    paint();
    setInterval(refresh, 10000);
    document.addEventListener("visibilitychange", refresh);
})();
