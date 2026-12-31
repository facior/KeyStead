// Karta awaryjna (PDF do wydruku) – opcje, zapis i pokazanie nowego kodu odzyskiwania.
import { h } from "./dom.js";
import { call, toast, errorText, modal, alertBox, busy, pickSave, promptBox } from "./api.js";
import { t, tn, tr } from "./i18n.js";

/** Okno z nowym kodem odzyskiwania (pokazywany tylko raz). */
export function showRecoveryCode(code) {
  return modal({ title: t("Zapisz kod odzyskiwania"), text: t("Zapisz go na papierze albo w bezpiecznym miejscu poza tym komputerem. Pokażemy go tylko teraz."),
    body: h("div", { class: "code-box", text: code }),
    buttons: [{ label: t("Kopiuj"), value: "copy" }, { label: t("Zapisałem kod"), value: true, kind: "primary" }] })
    .then(async (v) => { if (v === "copy") { await call("copy_text", { text: code, secret: true }); toast(t("Kod skopiowany")); } });
}

function option(label, hint, checked) {
  const box = h("input", { type: "checkbox" });
  box.checked = checked;
  return { box, row: h("div", { class: "card-option" }, h("label", { class: "check" }, box, h("span", { text: label })), h("p", { class: "hint", text: hint })) };
}

/** Pyta o opcje, zapisuje PDF i otwiera go. `onCode` – gdy powstał nowy kod (np. odświeżenie Ustawień). */
export async function emergencyCard({ onCode } = {}) {
  let o;
  try { o = await call("vault_overview"); } catch (e) { return alertBox(t("Karta awaryjna"), errorText(e)); }
  const has = o.has_recovery_code;
  const newCode = option(t("Utwórz nowy kod odzyskiwania i umieść go na karcie"),
    has ? t("Dotychczasowy kod przestanie działać – zostanie ten z karty.") : t("Sejf nie ma jeszcze kodu odzyskiwania – zalecamy go utworzyć."), !has);
  const box = option(t("Dodaj pole na ręczne wpisanie hasła głównego"),
    t("KeyStead nigdy nie drukuje hasła głównego – możesz je dopisać długopisem."), true);
  const go = await modal({ title: t("🖨 Karta awaryjna"),
    text: t("Jedna kartka A4 z tym, czego Ty lub bliscy potrzebujecie, żeby dostać się do sejfu: gdzie jest sejf, co jest potrzebne do otwarcia i co zrobić po zapomnieniu hasła. Wydrukuj ją i schowaj w bezpiecznym miejscu."),
    body: h("div", { class: "card-options" }, newCode.row, box.row),
    buttons: [{ label: t("Anuluj"), value: false }, { label: t("Zapisz PDF…"), value: true, kind: "primary" }] });
  if (go !== true) return;
  const path = await pickSave(t("Zapisz kartę awaryjną"), t("KeyStead - karta awaryjna.pdf"), [{ name: "PDF", extensions: ["pdf"] }]);
  if (!path) return;
  let password = null;
  if (newCode.box.checked) {
    password = await promptBox(t("Potwierdź hasło główne"), t("Aby utworzyć nowy kod odzyskiwania, wpisz hasło główne:"), { type: "password" });
    if (password === null) return;
  }
  let r;
  try {
    r = await busy(t("Tworzenie karty…"), () => call("emergency_card_save", { path, newCode: newCode.box.checked, passwordBox: box.box.checked, password }));
  } catch (e) { return alertBox(t("Karta awaryjna"), errorText(e)); }
  if (r.code) onCode?.();
  if (r.error) {
    await alertBox(t("Karta awaryjna"), t("Nie udało się zapisać karty: {error}", { error: r.error }));
    if (r.code) await showRecoveryCode(r.code); // nowy kod musi trafić do użytkownika
    return;
  }
  toast(t("🖨 Karta awaryjna zapisana – wydrukuj ją i schowaj w bezpiecznym miejscu"));
}
