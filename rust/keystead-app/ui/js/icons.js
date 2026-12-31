// Ikony stron przy wpisach: kafelek z literą od razu, ikona podmieniana, gdy jest w pamięci albo dojdzie z sieci.
import { h } from "./dom.js";
import { call, on } from "./api.js";

const COLORS = ["#4f46e5", "#0ea5e9", "#10b981", "#f59e0b", "#ef4444", "#8b5cf6", "#ec4899", "#14b8a6", "#6366f1"];
const known = new Map();   // domena → data URL albo null (brak ikony)
const asked = new Set();   // domeny, o które już pytaliśmy w tej sesji
let hooked = false;

function hash(text) {
  let n = 0;
  for (const ch of text) n = (n * 31 + ch.codePointAt(0)) >>> 0;
  return n;
}

function paint(el, data) {
  el.textContent = "";
  el.classList.add("site");
  el.append(h("img", { src: data, alt: "", draggable: "false" }));
}

/** Kafelek wpisu: litera domeny (albo tytułu) na kolorze, a jeśli jest – ikona strony. */
export function siteAvatar(title, domain) {
  const t = (title || "?").trim();
  const parts = domain ? domain.split(".") : [];
  const letter = (domain ? (parts.length > 1 ? parts[parts.length - 2] : domain)[0] : [...t][0])?.toUpperCase() || "?";
  const el = h("div", { class: "avatar", text: letter });
  el.style.setProperty("--av", COLORS[hash(domain || t) % COLORS.length]);
  if (domain) {
    el.dataset.domain = domain;
    if (known.get(domain)) paint(el, known.get(domain));
  }
  return el;
}

function apply(domain, data) {
  known.set(domain, data || null);
  if (!data) return;
  for (const el of document.querySelectorAll(`.avatar[data-domain="${CSS.escape(domain)}"]`)) {
    if (!el.classList.contains("site")) paint(el, data);
  }
}

/** Pobiera ikony dla kafelków na ekranie (z pamięci od razu, resztę w tle). */
export async function loadIcons() {
  if (!hooked) {
    hooked = true;
    on("site-icon", ({ domain, data }) => apply(domain, data));
  }
  const domains = [...new Set([...document.querySelectorAll(".avatar[data-domain]")].map((el) => el.dataset.domain))]
    .filter((d) => !asked.has(d));
  if (!domains.length) return;
  domains.forEach((d) => asked.add(d));
  try {
    const found = await call("site_icons", { domains });
    for (const [d, data] of Object.entries(found)) apply(d, data);
  } catch { /* sejf zablokowany – zostają litery */ }
}

/** Po zmianie ustawienia albo blokadzie: zapominamy ikony, następne odświeżenie zapyta od nowa. */
export function resetIcons() {
  known.clear();
  asked.clear();
}
