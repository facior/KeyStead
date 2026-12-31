// Tłumaczenia interfejsu (ten sam schemat co wersja 2.x): teksty w kodzie są po polsku i są kluczami katalogu.
//   t("Zapisz")                                  → "Save"
//   t("Login „{title}” skopiowany", { title })   → "Username for “GitHub” copied"
//   tn(n, "{n} wpis", "{n} wpisy", "{n} wpisów") → "1 entry" / "5 entries"
//   tr(tekst z Rusta)                            → tłumaczenie gotowego komunikatu (także z wstawionymi wartościami)
// Katalog wczytuje się raz, zanim wystartuje jakikolwiek widok (top-level await).

const data = await window.__TAURI__.core.invoke("i18n_catalog");
const catalog = data.catalog || {};

export const LANG = data.lang;
export const LANGUAGES = data.languages; // [[kod, nazwa w tym języku]]
export const LOCALE = LANG === "en" ? "en-GB" : "pl-PL";
document.documentElement.lang = LANG;

function format(text, kw) {
  if (!kw) return text.replace(/\{\{|\}\}/g, (m) => m[0]);
  let ok = true;
  const out = text.replace(/\{\{|\}\}|\{([^{}]+)\}/g, (m, name) => {
    if (!name) return m[0];
    if (!(name in kw)) { ok = false; return m; }
    return String(kw[name] ?? "");
  });
  return ok ? out : null;
}

export function t(text, kw) {
  const value = LANG === "pl" ? null : catalog[text];
  if (typeof value === "string") {
    const out = format(value, kw);
    if (out !== null) return out;
  }
  return format(text, kw) ?? text; // błędne tłumaczenie nie może zepsuć okna
}

export function polishPlural(n, one, few, many) {
  n = Math.abs(Math.trunc(n));
  if (n === 1) return one;
  if ([2, 3, 4].includes(n % 10) && ![12, 13, 14].includes(n % 100)) return few;
  return many;
}

/** Liczba mnoga: polski ma trzy formy, angielski dwie; kluczem jest forma `many`. */
export function tn(n, one, few, many, kw = {}) {
  const all = { n, ...kw };
  const forms = LANG === "pl" ? null : catalog[many];
  if (Array.isArray(forms) && forms.length === 2) {
    const out = format(n === 1 ? forms[0] : forms[1], all);
    if (out !== null) return out;
  }
  return format(polishPlural(n, one, few, many), all) ?? many;
}

// Wzorce do tłumaczenia gotowych komunikatów: "Nie udało się: {error}" → /^Nie udało się: (.+)$/
let patterns = null;
function buildPatterns() {
  patterns = [];
  for (const [key, value] of Object.entries(catalog)) {
    if (typeof value !== "string" || !/\{[A-Za-z_]\w*\}/.test(key)) continue;
    const names = [];
    const src = key.split(/(\{[A-Za-z_]\w*\})/).map((part) => {
      const m = /^\{([A-Za-z_]\w*)\}$/.exec(part);
      if (m) { names.push(m[1]); return "([\\s\\S]+?)"; }
      return part.replace(/\{\{/g, "{").replace(/\}\}/g, "}").replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    }).join("");
    patterns.push({ re: new RegExp(`^${src}$`), names, value, fixed: key.replace(/\{[A-Za-z_]\w*\}/g, "").length });
  }
  patterns.sort((a, b) => b.fixed - a.fixed); // najpierw najbardziej szczegółowe
}

/** Tłumaczy gotowy tekst (komunikat backendu): dokładnie albo według wzorca z wartościami. */
export function tr(text, depth = 0) {
  if (LANG === "pl" || typeof text !== "string" || !text) return text;
  const exact = catalog[text];
  if (typeof exact === "string") return exact;
  if (depth > 1) return text;
  if (!patterns) buildPatterns();
  for (const p of patterns) {
    const m = p.re.exec(text);
    if (!m) continue;
    const kw = {};
    p.names.forEach((name, i) => { kw[name] = tr(m[i + 1], depth + 1); });
    const out = format(p.value, kw);
    if (out !== null) return out;
  }
  return text;
}

const DEFAULT_CATEGORIES = new Set(["Wszystkie", "Loginy", "Karty płatnicze", "Bezpieczne notatki", "Serwery / Wi-Fi", "Tożsamości"]);

/** Nazwa kategorii do wyświetlenia: domyślne tłumaczone, własne bez zmian. */
export function categoryLabel(name) {
  return DEFAULT_CATEGORIES.has(name) ? t(name) : name;
}

/** Zmienia język i przeładowuje okna (stan sejfu jest w Ruście, więc nic się nie gubi). */
export async function setLanguage(lang) {
  await window.__TAURI__.core.invoke("set_ui_language", { lang });
}

window.__TAURI__.event.listen("language-changed", () => location.reload());
