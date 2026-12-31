import { LOCALE } from "./i18n.js";
// Budowanie elementów bez innerHTML: tekst zawsze przez textContent (dane z sejfu, importu i serwera).
export function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === false || v === null || v === undefined) continue;
    if (k === "class") el.className = v;
    else if (k === "text") el.textContent = v;
    else if (k === "style" && typeof v === "object") for (const [p, val] of Object.entries(v)) p.startsWith("--") ? el.style.setProperty(p, val) : (el.style[p] = val);
    else if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2).toLowerCase(), v);
    else if (k in el && typeof v !== "string") el[k] = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  return add(el, ...children);
}

// Jak Element.append, ale spłaszcza tablice i pomija null/undefined/false (natywne append wstawiłoby "null").
export function add(el, ...children) {
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

export function fill(el, ...children) {
  return add(clear(el), ...children);
}

export function clear(el) {
  while (el.firstChild) el.removeChild(el.firstChild);
  return el;
}

const AVATAR_COLORS = ["#4f46e5", "#0ea5e9", "#10b981", "#f59e0b", "#ef4444", "#8b5cf6", "#ec4899", "#14b8a6", "#6366f1"];

export function avatar(title) {
  const t = (title || "?").trim();
  let hash = 0;
  for (const ch of t) hash = (hash * 31 + ch.codePointAt(0)) >>> 0;
  const letter = [...t][0]?.toUpperCase() || "?";
  const el = h("div", { class: "avatar", text: letter });
  el.style.setProperty("--av", AVATAR_COLORS[hash % AVATAR_COLORS.length]);
  return el;
}

export function formatDate(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  if (isNaN(d)) return iso;
  return d.toLocaleString(LOCALE, { dateStyle: "medium", timeStyle: "short" });
}

export function formatSize(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

export function debounce(fn, ms) {
  let t;
  return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); };
}

// Ikona pliku sejfu (emoji 🗄 w małym rozmiarze renderuje się nieczytelnie).
export function vaultIcon() {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("class", "vault-ico"); svg.setAttribute("viewBox", "0 0 24 24"); svg.setAttribute("aria-hidden", "true");
  for (const d of ["M5 3h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2z", "M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z", "M12 9V7M12 17v-2M9 12H7M17 12h-2"]) {
    const path = document.createElementNS(ns, "path"); path.setAttribute("d", d); svg.append(path);
  }
  return svg;
}
