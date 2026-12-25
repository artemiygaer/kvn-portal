(() => {
  "use strict";
  const editor = document.querySelector("[data-rule-editor]");
  if (!editor) return;
  const cards = editor.querySelector("[data-rule-cards]");
  const list = editor.querySelector("[data-rule-list]");
  const source = editor.querySelector("textarea[name=rules]");
  const raw = editor.querySelector("[data-rule-raw]");
  const template = editor.querySelector("[data-rule-template]");
  const status = editor.querySelector("[data-rule-status]");
  const add = editor.querySelector("[data-add-rule]");
  const preset = editor.querySelector("[data-ru-rule]");
  const fallback = editor.querySelector("[data-rule-fallback]");
  const tunnel = editor.dataset.tunnel === "yes";
  const pattern = /^(!?)(a|tunnel|block):\s*(.*)$/u;
  let notes = [];

  const by = (row, key) => row.querySelector("[data-rule-" + key + "]");
  function update() {
    const rows = [...list.children];
    rows.forEach((row, i) => {
      by(row, "title").textContent = "Правило " + (i + 1);
      by(row, "up").disabled = i === 0;
      by(row, "down").disabled = i + 1 === rows.length;
    });
    add.disabled = preset.disabled = rows.length >= 32;
  }
  function serialize() {
    source.value = [...notes, ...[...list.children].map(row => {
      const active = by(row, "enabled").checked ? "" : "!";
      const text = by(row, "values").value.trim().replace(/\s+/gu, " ");
      return active + by(row, "action").value + ": " + text;
    })].join("\n");
    if (fallback.value) source.value += (source.value ? "\n" : "") + "default: " + fallback.value;
  }
  function makeRule(match) {
    const row = template.content.firstElementChild.cloneNode(true);
    by(row, "enabled").checked = !match[1];
    by(row, "action").value = match[2];
    by(row, "values").value = match[3];
    list.append(row);
    return row;
  }
  function rebuild() {
    const lines = source.value.split(/\r?\n/u).map(line => line.trim()).filter(Boolean);
    const defaults = lines.filter(line => line.startsWith("default:"));
    const target = defaults[0]?.slice(8).trim() || "";
    const next = lines.filter(line => !line.startsWith("#") && !defaults.includes(line)).map(line => line.match(pattern));
    if (defaults.length > 1 || (defaults.length && !(["a", "block"].includes(target) || (tunnel && target === "tunnel")))
        || next.length > 32 || next.some(item => !item || (!tunnel && item[2] === "tunnel"))) {
      raw.open = true;
      cards.hidden = true;
      return false;
    }
    notes = lines.filter(line => line.startsWith("#"));
    fallback.value = target;
    list.replaceChildren();
    next.forEach(makeRule);
    update();
    cards.hidden = false;
    return true;
  }
  function addRule(match) {
    if (list.children.length >= 32) return;
    const row = makeRule(match);
    update();
    serialize();
    by(row, "values").focus();
    status.textContent = "Правило добавлено.";
  }
  add.addEventListener("click", () => addRule(["", "", tunnel ? "tunnel" : "a", ""]));
  preset.addEventListener("click", () => addRule(editor.dataset.ru.match(pattern)));
  list.addEventListener("input", serialize);
  fallback.addEventListener("change", serialize);
  list.addEventListener("click", event => {
    const button = event.target.closest("button");
    const row = button && button.closest("li");
    if (!row) return;
    if (button === by(row, "up") && row.previousElementSibling) {
      list.insertBefore(row, row.previousElementSibling);
    } else if (button === by(row, "down") && row.nextElementSibling) {
      list.insertBefore(row.nextElementSibling, row);
    } else if (button === by(row, "remove")) {
      const next = row.nextElementSibling || row.previousElementSibling;
      row.remove();
      (next ? by(next, "action") : add).focus();
    } else return;
    update();
    if (row.isConnected) (button.disabled ? by(row, "action") : button).focus();
    serialize();
    status.textContent = "Порядок правил обновлён.";
  });
  raw.addEventListener("toggle", () => {
    if (raw.open) cards.hidden = true;
    else rebuild();
  });
  if (rebuild()) raw.open = false;
  const preview = document.querySelector("[data-preview-draft]");
  const output = document.querySelector("[data-preview-output]");
  if (!preview) return;
  preview.hidden = false;
  let generation = 0;
  function invalidate() {
    generation++;
    output.textContent = "";
  }
  editor.closest("form").addEventListener("input", invalidate);
  cards.addEventListener("click", invalidate);
  preview.form.addEventListener("input", invalidate);
  preview.addEventListener("click", async () => {
    const form = preview.form, data = new FormData(form), current = ++generation;
    data.set("rules", source.value);
    data.set("priority", editor.closest("form").elements.priority?.value || "");
    preview.disabled = true;
    output.textContent = "Проверка без сохранения…";
    try {
      const response = await fetch(form.action, {method: "POST", body: data, redirect: "error"});
      const answer = await response.json();
      if (current === generation) output.textContent = answer.message;
    } catch {
      if (current === generation) output.textContent = "Нет ответа. Проверьте соединение и длину правил.";
    } finally { preview.disabled = false; }
  });
})();
