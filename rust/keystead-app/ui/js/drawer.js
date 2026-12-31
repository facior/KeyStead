// Szuflada z prawej: formularz wpisu, generator, ustawienia. Escape zamyka (o ile formularz pozwala).
import { h, add, fill } from "./dom.js";
import { t, tn, tr } from "./i18n.js";

let current = null;

export function openDrawer({ title, body, footer, onClose, canClose }) {
  closeDrawer(true);
  const prevFocus = document.activeElement;
  const close = async (force = false) => {
    if (!force && canClose && !(await canClose())) return;
    scrim.remove(); drawer.remove(); document.removeEventListener("keydown", onKey, true);
    current = null;
    onClose?.();
    prevFocus?.focus?.();
  };
  const onKey = (e) => {
    if (e.key === "Escape" && !document.querySelector(".modal-wrap")) { e.preventDefault(); e.stopPropagation(); close(); }
  };
  const scrim = h("div", { class: "scrim", onclick: () => close() });
  const drawer = h("aside", { class: "drawer", role: "dialog", "aria-modal": "true", "aria-label": title },
    h("div", { class: "drawer-head" }, h("h3", { text: title }), h("button", { class: "icon-btn", title: t("Zamknij (Esc)"), text: "✕", onclick: () => close() })),
    h("div", { class: "drawer-body" }, body),
    footer ? h("div", { class: "drawer-foot" }, footer) : null);
  document.addEventListener("keydown", onKey, true);
  add(document.body, scrim, drawer);
  current = { close };
  setTimeout(() => drawer.querySelector("input:not([type=checkbox]):not([readonly]), textarea, button.btn")?.focus(), 30);
  return { close, drawer };
}

export function closeDrawer(force = false) {
  return current?.close(force);
}
