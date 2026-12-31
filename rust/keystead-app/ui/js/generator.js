// Generator haseł (opcje jak w KeePassie, tryb fraz). Używany samodzielnie i wewnątrz formularza wpisu.
import { h, add, fill, clear, debounce } from "./dom.js";
import { call, toast, errorText } from "./api.js";
import { openDrawer } from "./drawer.js";
import { t, tn, tr } from "./i18n.js";

const GROUPS = [
  ["upper", t("Wielkie litery (A–Z)")], ["lower", t("Małe litery (a–z)")], ["digits", t("Cyfry (0–9)")], ["minus", t("Minus (-)")],
  ["underline", t("Podkreślenie (_)")], ["space", t("Spacja")], ["special", t("Znaki specjalne (!, $, %…)")],
  ["brackets", t("Nawiasy ([, ], {, }, (, ), <, >)")], ["latin1", t("Litery spoza ASCII (ä, ß, ¿…)")],
];

/** Panel generatora. `onUse(password)` – przycisk „Użyj”, gdy wywołany z formularza wpisu. */
export function generatorPanel({ onUse } = {}) {
  let opts = null;
  const preview = h("div", { class: "gen-preview selectable", "aria-live": "polite" });
  const strength = h("p", { class: "hint" });
  const error = h("div", { class: "error" });
  const options = h("div");
  const root = h("div", {}, preview, strength, error,
    h("div", { class: "input-row", style: { marginBottom: "18px" } },
      h("button", { class: "btn", text: t("↻ Nowe"), onclick: () => regenerate() }),
      h("button", { class: "btn", text: t("Kopiuj"), onclick: async () => {
        if (!preview.textContent) return;
        const s = await call("copy_text", { text: preview.textContent, secret: true });
        toast(t("Skopiowano – schowek wyczyści się za {s} s", { s }));
      } }),
      onUse ? h("button", { class: "btn primary", style: { marginLeft: "auto" }, text: t("Użyj tego hasła"), onclick: () => preview.textContent && onUse(preview.textContent) }) : null),
    options);

  const save = debounce(async () => {
    try { opts = await call("save_generator_options", { options: opts }); } catch (e) { toast(errorText(e), true); }
  }, 300);

  async function regenerate() {
    try {
      const r = await call("generate_password", { options: opts });
      preview.textContent = r.password;
      strength.textContent = t("{label} · ~{entropy} bitów", { label: r.label, entropy: r.entropy });
      strength.style.color = r.color;
      error.textContent = "";
    } catch (e) {
      error.textContent = errorText(e);
    }
  }

  const changed = () => { save(); regenerate(); };

  function check(key, label) {
    return h("label", { class: "check" }, h("input", { type: "checkbox", checked: !!opts[key], onchange: (e) => { opts[key] = e.target.checked; changed(); } }), label);
  }

  function slider(key, min, max, label) {
    const num = h("input", { class: "input val", type: "number", min, max, value: opts[key] });
    const range = h("input", { type: "range", min, max, value: opts[key], "aria-label": label });
    range.addEventListener("input", () => { num.value = range.value; opts[key] = +range.value; changed(); });
    num.addEventListener("change", () => {
      const v = Math.max(min, Math.min(max, parseInt(num.value, 10) || min));
      num.value = range.value = v; opts[key] = v; changed();
    });
    return h("label", { class: "field" }, h("span", { text: label }), h("div", { class: "slider-row" }, range, num));
  }

  function text(key, label, placeholder, max) {
    const input = h("input", { class: "input mono", value: opts[key], placeholder, maxLength: max || 200 });
    input.addEventListener("input", debounce(() => { opts[key] = input.value; changed(); }, 250));
    return h("label", { class: "field" }, h("span", { text: label }), input);
  }

  function renderOptions() {
    const seg = h("div", { class: "seg", role: "radiogroup" },
      [["random", t("Losowe znaki")], ["passphrase", t("Hasło ze słów")]].map(([m, l]) =>
        h("button", { class: opts.mode === m ? "active" : "", role: "radio", "aria-checked": opts.mode === m, text: l,
          onclick: () => { opts.mode = m; renderOptions(); changed(); } })));
    fill(options, seg);
    if (opts.mode === "random") {
      add(options, slider("length", 4, 128, t("Długość")),
        h("div", { class: "gen-groups" }, GROUPS.map(([k, l]) => check(k, l))),
        check("avoid_ambiguous", t("Bez mylących znaków (0 O o l 1 I |)")),
        h("div", { style: { height: "12px" } }),
        text("include", t("Dodaj też te znaki"), t("np. €§")),
        text("exclude", t("Nigdy nie używaj tych znaków"), "np. \"'`"));
    } else {
      add(options, slider("words", 3, 10, t("Liczba słów")),
        text("separator", t("Separator"), "-", 5),
        check("capitalize", t("Wielka pierwsza litera słów")),
        check("add_number", t("Dodaj liczbę")),
        h("p", { class: "hint", text: t("Słowa z listy EFF (7776 słów). 5 słów to ok. 65 bitów – łatwe do zapamiętania i silne.") }));
    }
  }

  (async () => {
    opts = await call("generator_options");
    renderOptions();
    regenerate();
  })();
  return root;
}

export function openGenerator() {
  openDrawer({ title: t("Generator haseł"), body: generatorPanel() });
}
