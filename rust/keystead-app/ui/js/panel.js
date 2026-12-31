// Pływający panel: ulubione wpisy i wyszukiwarka, kopiowanie loginu, hasła i kodu 2FA jednym kliknięciem.
import { h, add, fill, debounce } from "./dom.js";
import { call, on, errorText } from "./api.js";
import { t, tn, tr } from "./i18n.js";

const MAX_ROWS = 30;
const search = h("input", { class: "input", type: "search", placeholder: t("🔍 Szukaj…"), "aria-label": t("Szukaj"), autocomplete: "off", spellcheck: false });
const info = h("p", { class: "panel-info" });
const list = h("div", { class: "panel-list" });
let infoTimer = null;
let restingInfo = "";

function setInfo(text, kind = "") {
  info.textContent = text;
  info.className = "panel-info" + (kind ? " " + kind : "");
}

async function refresh() {
  const query = search.value.trim();
  let entries;
  try {
    entries = await call("list_entries", { filter: query ? { query } : { favorites: true } });
  } catch (e) {
    fill(list);
    return setInfo(errorText(e), "bad");
  }
  restingInfo = query ? t("Wyniki wyszukiwania") : entries.length ? t("⭐ Ulubione") : t("Brak ulubionych – wpisz nazwę, aby wyszukać.");
  if (!infoTimer) setInfo(restingInfo);
  fill(list, entries.slice(0, MAX_ROWS).map(row));
}

function row(e) {
  const btn = (text, field, cls, label) => h("button", { class: "btn small " + cls, text, onclick: () => copy(e, field, label) });
  return h("div", { class: "panel-row" },
    h("button", { class: "panel-title", text: e.title, title: t("Pokaż w KeyStead"), onclick: () => call("panel_select", { id: e.id }) }),
    h("div", { class: "row-btns" },
      e.username ? btn(t("👤 Login"), "username", "", t("Login skopiowany")) : null,
      e.has_password ? btn(t("🔑 Hasło"), "password", "primary", t("Hasło skopiowane")) : null,
      e.has_totp ? btn("2FA", "totp", "success", t("Kod 2FA skopiowany")) : null));
}

async function copy(e, field, label) {
  clearTimeout(infoTimer);
  try {
    const seconds = await call("copy_field", { id: e.id, field });
    setInfo(`✓ ${label}: ${e.title}` + (seconds ? t(" (schowek wyczyści się za {seconds} s)", { seconds }) : ""), "ok");
  } catch (x) {
    setInfo(errorText(x), "bad");
    refresh(); // wpis mógł zniknąć w międzyczasie
  }
  infoTimer = setTimeout(() => { infoTimer = null; setInfo(restingInfo); }, 3000);
}

search.addEventListener("input", debounce(refresh, 150));
search.addEventListener("keydown", (e) => { if (e.key === "Escape") { search.value = ""; refresh(); } });
add(document.getElementById("root"), h("div", { class: "panel" }, search, info, list));
on("vault-changed", refresh);
window.addEventListener("focus", refresh);
refresh();
search.focus();
