// Okienko szybkiego dostępu (Ctrl+Shift+Spacja / Ctrl+Shift+L): wyszukiwanie wpisu, kopiowanie albo Autotype,
// a w przeglądarce na obcej stronie – ostrzeżenie przed fałszywą stroną.
import { h, fill, debounce } from "./dom.js";
import { call, errorText } from "./api.js";
import { siteAvatar, loadIcons } from "./icons.js";
import { t, tn, tr } from "./i18n.js";

const root = document.getElementById("root");
let ctx = null;
let items = [];
let selected = 0;
let closing = false;

const close = () => { if (!closing) { closing = true; call("quick_close"); } };

function hint() {
  return ctx.mode === "autotype"
    ? t("Enter – wpisz w okno  ·  ↑↓ – wybór  ·  Esc – zamknij")
    : t("Enter – kopiuj hasło  ·  Shift+Enter – login  ·  Ctrl+Enter – kod 2FA  ·  Esc – zamknij");
}

async function pick(what) {
  const e = items[selected];
  if (!e) return;
  try {
    const r = await call("quick_pick", { id: e.id, what: ctx.mode === "autotype" ? "autotype" : what });
    if (r?.warn) { ctx = await call("quick_context"); render(); }
  } catch (err) { showError(errorText(err)); }
}

function showError(text) {
  const p = root.querySelector(".quick-error") || root.appendChild(h("p", { class: "quick-error" }));
  p.textContent = text;
}

function paintList(list) {
  fill(list, items.length ? items.map((e, i) => h("div", {
    class: "entry" + (i === selected ? " active" : ""), role: "option", "aria-selected": i === selected,
    onmousedown: (ev) => ev.preventDefault(), // fokus zostaje w polu wyszukiwania
    onclick: () => { selected = i; pick("password"); } },
    siteAvatar(e.title, e.domain),
    h("div", { class: "meta" }, h("div", { class: "t", text: (e.favorite ? "⭐ " : "") + e.title }), h("div", { class: "u", text: e.subtitle })),
  )) : h("p", { class: "empty-list", text: t("Brak pasujących wpisów.") }));
  list.querySelector(".entry.active")?.scrollIntoView({ block: "nearest" });
  loadIcons();
}

function renderSearch() {
  const input = h("input", { class: "input", type: "search", value: ctx.query || "", placeholder: t("Wpisz nazwę, login lub adres…"), autocomplete: "off", spellcheck: false, "aria-label": t("Szukaj") });
  const list = h("div", { class: "entries quick-list", role: "listbox" });
  const refresh = async () => {
    try { items = await call("quick_search", { query: input.value }); } catch (e) { items = []; showError(errorText(e)); }
    selected = 0;
    paintList(list);
  };
  input.addEventListener("input", debounce(refresh, 120));
  input.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      selected = Math.max(0, Math.min(items.length - 1, selected + (e.key === "ArrowDown" ? 1 : -1)));
      paintList(list);
    } else if (e.key === "Enter") {
      e.preventDefault();
      pick(e.ctrlKey ? "totp" : e.shiftKey ? "username" : "password");
    }
  });
  fill(root, h("div", { class: "quick" },
    h("h3", { text: ctx.mode === "autotype" ? t("⌨️ Autotype – wybierz wpis do wpisania") : t("🔍 Szybkie wyszukiwanie") }),
    ctx.note ? h("p", { class: "hint", text: ctx.note }) : null,
    input, list, h("p", { class: "hint center", text: hint() })));
  refresh();
  setTimeout(() => input.focus(), 0);
}

function renderWarning() {
  const keep = h("button", { class: "btn primary", text: t("Nie wpisuj"), onclick: close });
  fill(root, h("div", { class: "quick warn" },
    h("h3", { class: "danger-text", text: t("⚠️ To może być fałszywa strona") }),
    h("p", { class: "selectable", text: t("Jesteś na stronie:  {host}\nWpis „{title}” jest dla:  {allowed}", { host: ctx.host, title: ctx.warn?.title || "", allowed: ctx.warn?.allowed || "—" }) }),
    h("p", { class: "hint", text: t("Login i hasło NIE zostały wpisane. Wpisz je tylko wtedy, gdy masz pewność, że to prawdziwa strona logowania tej usługi – KeyStead ją wtedy zapamięta.") }),
    h("div", { class: "row-btns end" },
      h("button", { class: "btn ghost", text: t("To moja strona – wpisz"), onclick: async () => {
        try { await call("quick_confirm_warning"); } catch (e) { showError(errorText(e)); }
      } }),
      keep)));
  setTimeout(() => keep.focus(), 0); // Enter = bezpieczny wybór
}

function render() {
  if (ctx.mode === "warn") renderWarning(); else renderSearch();
}

document.addEventListener("keydown", (e) => { if (e.key === "Escape") { e.preventDefault(); close(); } });
// Kliknięcie poza okienko zamyka je (jak w wersji 2.x).
window.addEventListener("blur", () => setTimeout(() => { if (!document.hasFocus()) close(); }, 150));

(async () => {
  try { ctx = await call("quick_context"); } catch { return close(); }
  render();
})();
