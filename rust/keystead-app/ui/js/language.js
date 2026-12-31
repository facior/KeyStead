// Wybór języka interfejsu: nazwy w ich własnym języku (Polski / English), czytelne niezależnie od bieżącego.
import { h } from "./dom.js";
import { toast, errorText } from "./api.js";
import { LANG, LANGUAGES, setLanguage } from "./i18n.js";

export function languagePicker(cls = "input") {
  const sel = h("select", { class: cls, "aria-label": "Język / Language" },
    LANGUAGES.map(([code, name]) => h("option", { value: code, text: name, selected: code === LANG })));
  sel.addEventListener("change", () => setLanguage(sel.value).catch((e) => { sel.value = LANG; toast(errorText(e), true); }));
  return sel;
}
