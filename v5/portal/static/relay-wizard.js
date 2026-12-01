(() => {
  "use strict";
  const refresh = document.querySelector("[data-refresh]");
  if (refresh) {
    let timer;
    const schedule = () => {
      clearTimeout(timer);
      if (document.visibilityState === "visible") {
        timer = setTimeout(() => location.replace(refresh.dataset.refresh), 5000);
      }
    };
    document.addEventListener("visibilitychange", schedule);
    schedule();
  }

  const status = document.querySelector("[data-copy-status]");
  for (const button of document.querySelectorAll("[data-copy]")) {
    const field = button.closest("[data-transfer]").querySelector("textarea, input");
    button.hidden = false;
    button.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(field.value);
        status.textContent = "Скопировано.";
      } catch {
        field.focus();
        field.select();
        status.textContent = "Текст выделен. Нажмите Ctrl+C или выберите «Копировать».";
      }
    });
  }
})();
