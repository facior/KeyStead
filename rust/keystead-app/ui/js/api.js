// Most do backendu (komendy Tauri) i wspólne okna: komunikaty, pytania, wybór plików, oczekiwanie.
import { h, add, fill, clear } from "./dom.js";
import { t, tn, tr } from "./i18n.js";

const T = window.__TAURI__;

export function call(cmd, args = {}) {
  return T.core.invoke(cmd, args);
}

export function on(event, cb) {
  return T.event.listen(event, (e) => cb(e.payload));
}

export function toast(text, bad = false) {
  const el = h("div", { class: "toast" + (bad ? " bad" : ""), text });
  add(document.getElementById("toasts"), el);
  setTimeout(() => el.remove(), bad ? 5000 : 2400);
}

export function errorText(e) {
  return tr(typeof e === "string" ? e : (e && e.message) || String(e));
}

/** Okno z treścią i przyciskami; zwraca wartość wybranego przycisku (Escape = null). */
export function modal({ title, text, body, buttons }) {
  return new Promise((resolve) => {
    const prevFocus = document.activeElement;
    const close = (v) => { wrap.remove(); document.removeEventListener("keydown", onKey, true); prevFocus?.focus?.(); resolve(v); };
    const onKey = (e) => {
      // zamyka tylko najwyższe okno (np. kod QR otwarty nad oknem wysyłania)
      if (e.key === "Escape" && wrap === [...document.querySelectorAll(".modal-wrap")].pop()) { e.stopPropagation(); close(null); }
    };
    const row = h("div", { class: "row" },
      buttons.map((b) => h("button", { class: "btn " + (b.kind || ""), text: b.label, onclick: () => close(b.value) })));
    const wrap = h("div", { class: "modal-wrap", onclick: (e) => { if (e.target === wrap) close(null); } },
      h("div", { class: "modal", role: "dialog", "aria-modal": "true" },
        h("h3", { text: title }), text ? h("p", { class: "selectable", text }) : null, body || null, row));
    document.addEventListener("keydown", onKey, true);
    add(document.body, wrap);
    (wrap.querySelector("input") || row.lastChild)?.focus();
  });
}

export const alertBox = (title, text) => modal({ title, text, buttons: [{ label: t("OK"), value: true, kind: "primary" }] });

export const confirmBox = (title, text, yes = t("Tak"), danger = false) =>
  modal({ title, text, buttons: [{ label: t("Anuluj"), value: false }, { label: yes, value: true, kind: danger ? "danger" : "primary" }] })
    .then((v) => v === true);

export async function promptBox(title, text, { value = "", placeholder = "", type = "text", yes = "OK" } = {}) {
  const input = h("input", { class: "input", type, value, placeholder });
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); e.target.closest(".modal").querySelector(".btn.primary").click(); } });
  const v = await modal({ title, text, body: input, buttons: [{ label: t("Anuluj"), value: null }, { label: yes, value: "ok", kind: "primary" }] });
  return v === "ok" ? input.value : null;
}

async function dialog(kind, options) {
  if (T.dialog && T.dialog[kind]) return T.dialog[kind](options);
  return T.core.invoke(`plugin:dialog|${kind}`, { options });
}

export const pickFile = (title, filters) => dialog("open", { title, multiple: false, directory: false, filters });
export const pickFolder = (title) => dialog("open", { title, multiple: false, directory: true });
export const pickSave = (title, defaultPath, filters) => dialog("save", { title, defaultPath, filters });
export const VAULT_FILTER = [{ name: t("Sejf KeyStead"), extensions: ["vault"] }];

/** Pokazuje „pracuję…” na czas operacji (Argon2 trwa około sekundy). */
export async function busy(text, fn) {
  const el = h("div", { class: "busy" }, h("div", {}, h("div", { class: "spinner", style: { margin: "0 auto" } }), h("p", { text })));
  add(document.body, el);
  try {
    return await fn();
  } finally {
    el.remove();
  }
}

export function openUrl(url) {
  if (!/^https?:\/\//i.test(url)) url = "https://" + url;
  if (T.opener?.openUrl) return T.opener.openUrl(url);
  return T.core.invoke("plugin:opener|open_url", { url });
}

export { clear };
