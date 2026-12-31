// Wtyczka „Udostępnianie domownikom”: wizytówka, domownicy, odbieranie i wysyłanie paczek z hasłami.
import { h, add, fill } from "./dom.js";
import { call, toast, errorText, modal, alertBox, confirmBox, pickFile, pickSave } from "./api.js";
import { openDrawer } from "./drawer.js";
import { drawMatrix } from "./plugins.js";
import { t, tn, tr } from "./i18n.js";

const CARD_EXT = "kscard", PACKAGE_EXT = "ksshare";
const safeName = (s) => [...s].filter((c) => !'<>:"/\\|?*'.includes(c)).join("").slice(0, 80);

/** Tekst ze schowka, pliku albo kodu QR (zrzut w schowku); "" = anulowano lub błąd (już pokazany). */
async function textFrom(source, ext, title) {
  try {
    if (source === "clipboard") return await call("family_read_clipboard", { qrImage: false });
    if (source === "qr") return await call("family_read_clipboard", { qrImage: true });
    const path = await pickFile(t("Wybierz plik"), [{ name: "Pliki KeyStead", extensions: [ext] }, { name: "Wszystkie pliki", extensions: ["*"] }]);
    return path ? await call("family_read_file", { path }) : "";
  } catch (e) { alertBox(title, errorText(e)); return ""; }
}

async function saveText(title, text, name, ext) {
  const path = await pickSave(title, `${safeName(name)}.${ext}`, [{ name: "Pliki KeyStead", extensions: [ext] }]);
  if (!path) return false;
  try { await call("family_save_file", { path, text }); return true; } catch (e) { alertBox(title, errorText(e)); return false; }
}

function showTextQr(title, matrix, hint) {
  return modal({ title, body: h("div", { class: "qr-body" }, h("div", { class: "qr-holder" }, drawMatrix(matrix, 340)), h("p", { class: "hint", text: hint })),
    buttons: [{ label: t("Zamknij"), value: true, kind: "primary" }] });
}

const sourceButtons = (onPick, primaryFirst) => [[t("📋 Wklej"), "clipboard"], [t("📂 Z pliku…"), "file"], [t("📷 Z kodu QR"), "qr"]]
  .map(([label, s], i) => h("button", { class: "btn small" + (primaryFirst && i === 0 ? " primary" : ""), type: "button", text: label, onclick: () => onPick(s) }));

export async function openFamily(onReceived) {
  let info;
  try { info = await call("family_info"); } catch (e) { return void alertBox(t("Domownicy"), errorText(e)); }
  const body = h("div");
  const drawer = openDrawer({ title: t("Domownicy"), body });

  const render = () => {
    const name = h("input", { class: "input", value: info.name, style: { width: "220px" } });
    const card = async () => {
      if (name.value.trim() !== info.name) {
        try { info.card = await call("family_set_name", { name: name.value }); info.name = name.value.trim() || info.name; } catch (e) { toast(errorText(e), true); }
      }
      return info.card;
    };
    fill(body,
      h("div", { class: "card" }, h("h4", { text: t("📥 Odbierz wpis od domownika") }),
        h("p", { text: t("Wklej paczkę, którą dostałeś (tekst zaczynający się od „ksshare1:”), wczytaj plik albo zrób zrzut kodu QR.") }),
        h("div", { class: "row-btns" }, sourceButtons(receive, true))),
      h("div", { class: "card" }, h("h4", { text: t("📇 Moja wizytówka") }),
        h("p", { text: t("Daj ją domownikom – dzięki niej mogą wysyłać Ci hasła, które otworzy tylko Twój sejf. Wizytówka nie zawiera żadnych haseł.") }),
        h("label", { class: "field" }, h("span", { text: t("Twoje imię") }), name),
        h("p", { class: "fp", text: t("Odcisk: {fingerprint}", { fingerprint: info.fingerprint }) }),
        h("div", { class: "row-btns" },
          h("button", { class: "btn small primary", type: "button", text: t("📋 Kopiuj wizytówkę"), onclick: async () => { await call("family_copy", { text: await card() }); toast(t("Skopiowano – wklej w wiadomości")); } }),
          h("button", { class: "btn small", type: "button", text: t("💾 Zapisz plik…"), onclick: async () => saveText(t("Zapisz wizytówkę"), await card(), t("Wizytówka KeyStead"), CARD_EXT) }),
          h("button", { class: "btn small", type: "button", text: t("🔳 Kod QR"), onclick: async () => {
            await card();
            showTextQr(t("Moja wizytówka"), await call("family_card_qr"), t("Domownik robi zdjęcie / zrzut tego kodu i wczytuje go w swoim KeyStead (Domownicy → Dodaj → Z kodu QR)."));
          } }))),
      h("div", { class: "card" }, h("h4", { text: t("👪 Domownicy ({contactsCount})", { contactsCount: info.contacts.length }) }),
        h("p", { text: t("Dodaj wizytówkę domownika. Porównajcie odciski (np. przez telefon) – wtedy masz pewność, że to naprawdę jego klucz.") }),
        info.contacts.map((c) => h("div", { class: "person" }, h("b", { text: `👤 ${c.name}` }), h("span", { class: "hint", text: c.fingerprint }),
          h("button", { class: "btn small", type: "button", text: t("Usuń"), onclick: () => remove(c) }))),
        h("div", { class: "row-btns", style: { marginTop: "8px" } }, h("span", { class: "hint", text: t("Dodaj:") }), sourceButtons(addContact, false))));
  };

  const reload = async () => { info = await call("family_info"); render(); };

  async function addContact(source) {
    const text = await textFrom(source, CARD_EXT, t("Wizytówka"));
    if (!text) return;
    let c;
    try { c = await call("family_parse_card", { text }); } catch (e) { return void alertBox(t("Wizytówka"), errorText(e)); }
    if (c.own) return void alertBox(t("Wizytówka"), t("To Twoja własna wizytówka."));
    if (!(await confirmBox(t("Nowy domownik"), t("Dodać „{name}”?\n\nOdcisk klucza: {fingerprint}\nPorównaj go z odciskiem widocznym w KeyStead tej osoby.", { name: c.name, fingerprint: c.fingerprint }), t("Dodaj")))) return;
    try { await call("family_add_contact", { text }); toast(t("Dodano: {name}", { name: c.name })); reload(); } catch (e) { alertBox(t("Wizytówka"), errorText(e)); }
  }

  async function remove(c) {
    if (!(await confirmBox(t("Domownicy"), t("Usunąć „{name}” z domowników? Hasła już wysłane zostają u tej osoby.", { name: c.name }), t("Usuń"), true))) return;
    await call("family_remove_contact", { public: c.public });
    reload();
  }

  async function receive(source) {
    const text = await textFrom(source, PACKAGE_EXT, t("Odbierz wpis"));
    if (!text) return;
    let p;
    try { p = await call("family_open_package", { text }); } catch (e) { return void alertBox(t("Odbierz wpis"), errorText(e)); }
    const question = p.known
      ? t("Od: {known} ✓ (domownik)\nWpis: {title}", { known: p.known, title: p.title }) + "\n\n" + (p.update ? t("Zaktualizować wpis w sejfie?") : t("Dodać ten wpis do sejfu?"))
      : t("⚠️ Nadawca NIE jest na liście domowników.\nPodaje się za: „{from}” · odcisk {fingerprint}\nWpis: {title}\n\nDodaj wpis tylko, jeśli wiesz, kto go wysłał.", { from: p.from || "?", fingerprint: p.fingerprint, title: p.title });
    if (!(await confirmBox(t("Odbierz wpis"), question, p.update ? t("Zaktualizuj") : t("Dodaj"), !p.known))) return;
    try {
      const id = await call("family_accept_package", { text });
      drawer.close(true);
      toast(p.update ? t("👪 Zaktualizowano wpis „{title}”", { title: p.title }) : t("👪 Dodano wpis „{title}”", { title: p.title }));
      onReceived?.(id);
    } catch (e) { alertBox(t("Odbierz wpis"), errorText(e)); }
  }

  render();
}

export async function sendToFamily(entry) {
  let people;
  try { people = await call("family_recipients", { id: entry.id }); } catch (e) { return void alertBox(t("Udostępnij"), errorText(e)); }
  if (!people.length) return void alertBox(t("Udostępnij – {title}", { title: entry.title }), t("Nie masz jeszcze domowników. Otwórz „👪 Domownicy” i dodaj wizytówkę osoby, której chcesz wysłać hasło."));
  const person = h("select", { class: "input" }, people.map((p, i) => h("option", { value: i, text: p.name })));
  const hint = h("p", { class: "hint" });
  const notes = h("input", { type: "checkbox" });
  const status = h("p", { class: "ok-text" });
  const paintHint = () => {
    const p = people[+person.value];
    hint.textContent = p.sent_before ? t("Wysłano już wcześniej – nowa paczka zaktualizuje wpis u tej osoby.") : t("Odcisk klucza: {fingerprint}", { fingerprint: p.fingerprint });
  };
  person.addEventListener("change", paintHint);
  paintHint();
  const send = async (how) => {
    const p = people[+person.value];
    try {
      const r = await call("family_seal", { id: entry.id, public: p.public, includeNotes: notes.checked, qr: how === "qr" });
      if (how === "copy") { await call("family_copy", { text: r.package }); status.textContent = t("Skopiowano – wklej paczkę w wiadomości do: {name}.", { name: p.name }); }
      else if (how === "file") {
        if (!(await saveText(t("Zapisz paczkę"), r.package, t("Hasło dla {name} – {title}", { name: p.name, title: entry.title }), PACKAGE_EXT))) return;
        status.textContent = t("Zapisano plik – wyślij go do: {name}.", { name: p.name });
      } else {
        await showTextQr(t("Paczka dla: {name}", { name: p.name }), r.matrix, t("Domownik robi zrzut tego kodu i wczytuje go: Domownicy → Odbierz → Z kodu QR."));
        status.textContent = t("Pokazano kod QR dla: {name}.", { name: p.name });
      }
      p.sent_before = true; paintHint();
    } catch (e) { alertBox(t("Udostępnij"), errorText(e)); }
  };
  const body = h("div", {},
    h("label", { class: "field" }, h("span", { text: t("Komu wysłać „{title}”?", { title: entry.title }) }), person), hint,
    h("label", { class: "check" }, notes, t("Dołącz notatki wpisu")),
    h("p", { class: "hint", text: t("Paczkę wyślij czymkolwiek (Messenger, e-mail, SMS, pendrive) – otworzy ją tylko KeyStead tej osoby.") }),
    h("div", { class: "row-btns" },
      h("button", { class: "btn small primary", type: "button", text: t("📋 Kopiuj paczkę"), onclick: () => send("copy") }),
      h("button", { class: "btn small", type: "button", text: t("💾 Plik…"), onclick: () => send("file") }),
      h("button", { class: "btn small", type: "button", text: t("🔳 Kod QR"), onclick: () => send("qr") })),
    status);
  await modal({ title: t("Udostępnij – {title}", { title: entry.title }), body, buttons: [{ label: t("Zamknij"), value: true }] });
}
