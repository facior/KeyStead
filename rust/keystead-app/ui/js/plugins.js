// Wtyczki: wybór w ustawieniach oraz to, co dokładają do widoku wpisu (kolorowe hasło, znaki, QR, data ważności).
import { h, add, fill, clear } from "./dom.js";
import { call, on, toast, errorText, modal, alertBox, pickFile } from "./api.js";
import { openDrawer } from "./drawer.js";
import { agentOptions } from "./ssh.js";
import { t, tn, tr, LOCALE } from "./i18n.js";

// Wtyczki, które ta wersja już obsługuje. Pozostałe można zaznaczyć (wybór zostaje w sejfie dla wersji 2.x),
// ale tutaj jeszcze nic nie robią.
/** Sama forma słowa dla liczby n (bez liczby). */

const WORKING = new Set(["phone_handoff", "family_share", "secure_send", "connect", "qr_import", "expiry", "templates", "colored_password", "pick_chars", "qr_show", "yubikey", "ssh_agent", "floating_panel"]);

export function pluginsCard(o, onChanged) {
  const on = (o.plugins || []).length;
  return h("div", { class: "card" }, h("h4", { text: t("Wtyczki") }),
    h("p", { text: on
      ? tn(on, "Włączona jest {n} wtyczka. Każda dokłada jedną funkcję – resztę programu zostawia bez zmian.", "Włączone są {n} wtyczki. Każda dokłada jedną funkcję – resztę programu zostawia bez zmian.", "Włączonych jest {n} wtyczek. Każda dokłada jedną funkcję – resztę programu zostawia bez zmian.")
      : t("Dodatkowe funkcje, np. przypomnienia o wygasających hasłach, szablony wpisów czy kod QR dla Wi-Fi. Włączasz tylko te, których potrzebujesz.") }),
    h("button", { class: "btn", text: t("Wybierz wtyczki…"), onclick: () => openPlugins(onChanged) }));
}

export async function openPlugins(onChanged) {
  let list;
  try { list = await call("plugins_catalog"); } catch (e) { return void toast(errorText(e), true); }
  const choices = Object.fromEntries(list.map((p) => [p.id, p.chosen]));
  const initial = JSON.stringify(choices);
  const rows = list.map((p) => {
    const box = h("input", { type: "checkbox", checked: p.chosen, disabled: p.blocked || !p.ready, onchange: (e) => { choices[p.id] = e.target.checked; } });
    let note = null;
    if (p.blocked) note = t("Wyłączona przez politykę firmy.");
    else if (!p.ready) note = "W przygotowaniu.";
    else if (!WORKING.has(p.id)) note = t("Ta wersja jeszcze jej nie obsługuje – wybór zostaje zapisany w sejfie.");
    let extra = null;
    if (p.id === "connect" && !p.blocked)
      extra = h("button", { class: "link", type: "button", text: t("Programy na tym komputerze…"), onclick: (e) => { e.preventDefault(); connectPrograms(); } });
    if (p.id === "ssh_agent" && !p.blocked && p.chosen) extra = agentOptions();
    return h("label", { class: "plugin" + (p.blocked || !p.ready ? " off" : "") }, box,
      h("span", { class: "ico", text: p.icon }),
      h("span", { class: "txt" }, h("b", { text: p.name }), h("span", { text: p.description }), note ? h("em", { text: note }) : null, extra));
  });
  const save = async () => {
    try {
      await call("set_plugins", { choices });
      drawer.close(true);
      toast(t("Wtyczki zapisane"));
      onChanged?.();
    } catch (e) { toast(errorText(e), true); }
  };
  const drawer = openDrawer({
    title: t("Wtyczki"),
    body: h("div", { class: "plugins" }, h("p", { class: "hint", text: t("Wybór zapisuje się w sejfie, więc obowiązuje na każdym komputerze z tym sejfem.") }), rows),
    footer: [h("button", { class: "btn", text: t("Anuluj"), onclick: () => drawer.close(true) }), h("button", { class: "btn primary", text: t("Zapisz"), onclick: save })],
    canClose: async () => JSON.stringify(choices) === initial,
  });
}

// ------------------------------------------------------------ kolorowe hasło
const kind = (ch) => (/\p{Nd}/u.test(ch) ? "digit" : /\p{L}/u.test(ch) ? "letter" : "symbol");

/** Hasło jako ciąg znaków w kolorach: cyfry niebieskie, znaki specjalne pomarańczowe. */
export function coloredPassword(el, password) {
  clear(el);
  let run = "", runKind = null;
  const flush = () => { if (run) add(el, runKind === "letter" ? run : h("span", { class: "ch-" + runKind, text: run })); run = ""; };
  for (const ch of password) {
    const k = kind(ch);
    if (k !== runKind) { flush(); runKind = k; }
    run += ch === " " ? "␣" : ch;
  }
  flush();
}

// ------------------------------------------------------------ kod QR
export function drawMatrix(matrix, size = 260) {
  const quiet = 4, n = matrix.length + quiet * 2;
  const scale = Math.max(2, Math.floor(size / n));
  const canvas = h("canvas", { class: "qr", width: n * scale, height: n * scale, "aria-label": t("Kod QR") });
  const g = canvas.getContext("2d");
  g.fillStyle = "#fff"; g.fillRect(0, 0, canvas.width, canvas.height);
  g.fillStyle = "#000";
  matrix.forEach((row, y) => row.forEach((on, x) => { if (on) g.fillRect((x + quiet) * scale, (y + quiet) * scale, scale, scale); }));
  return canvas;
}

export async function showQr(entry) {
  let codes;
  try { codes = await call("password_qr", { id: entry.id }); } catch (e) { return void alertBox(t("Kod QR"), errorText(e)); }
  if (codes.some((c) => !c.matrix)) return void alertBox(t("Kod QR"), t("Hasło jest za długie, żeby zmieściło się w kodzie QR."));
  const holder = h("div", { class: "qr-holder" });
  const hint = h("p", { class: "hint" });
  const timer = h("p", { class: "qr-timer" });
  const show = (c) => {
    fill(holder, drawMatrix(c.matrix));
    hint.textContent = c.wifi ? t("Zeskanuj aparatem telefonu – telefon połączy się z siecią.") : t("Zeskanuj aparatem telefonu lub aplikacją do kodów QR, żeby przenieść hasło.");
    tabs.querySelectorAll("button").forEach((b) => b.classList.toggle("on", b.textContent === c.label));
  };
  const tabs = h("div", { class: "seg" }, codes.length > 1 ? codes.map((c) => h("button", { type: "button", text: c.label, onclick: () => show(c) })) : null);
  show(codes[0]);
  let left = 60;
  const tick = () => { timer.textContent = t("Okno zamknie się za {left} s", { left }); };
  tick();
  const timerId = setInterval(() => {
    left -= 1; tick();
    if (left <= 0) document.querySelector(".modal.qr-modal .row .btn")?.click();
  }, 1000);
  await call("capture_guard", { on: true }).catch(() => {});
  const body = h("div", { class: "qr-body" }, tabs, holder, hint, timer);
  const p = modal({ title: t("Kod QR – {title}", { title: entry.title }), body, buttons: [{ label: t("Zamknij"), value: true, kind: "primary" }] });
  document.querySelector(".modal-wrap:last-child .modal")?.classList.add("qr-modal");
  await p;
  clearInterval(timerId);
  call("capture_guard", { on: false }).catch(() => {});
}

// ------------------------------------------------------------ wybrane znaki hasła
export async function pickChars(entry) {
  const pw = [...entry.password];
  const shown = (ch) => (ch === " " ? "␣" : ch);
  let selected = [];
  const grid = h("div", { class: "pick-grid" });
  const buttons = pw.map((_, i) => h("button", { type: "button", class: "pick", text: String(i + 1), onclick: () => toggle(i) }));
  add(grid, buttons);
  const typed = h("input", { class: "input", placeholder: "3, 5, 8", style: { width: "140px" } });
  const result = h("div", { class: "pick-result mono", text: "—" });
  const detail = h("p", { class: "hint", style: { whiteSpace: "pre-line" } });
  const render = () => {
    buttons.forEach((b, i) => {
      const on = selected.includes(i);
      b.classList.toggle("on", on);
      fill(b, String(i + 1), on ? h("span", { class: "ch", text: shown(pw[i]) }) : null);
    });
    result.textContent = selected.length ? selected.map((i) => shown(pw[i])).join("  ") : "—";
    detail.textContent = selected.map((i) => t("{n}. znak: {char}", { n: i + 1, char: shown(pw[i]) })).join("\n");
  };
  const setSel = (s) => { selected = [...new Set(s)].sort((a, b) => a - b); render(); };
  const toggle = (i) => { setSel(selected.includes(i) ? selected.filter((x) => x !== i) : [...selected, i]); typed.value = selected.map((x) => x + 1).join(", "); };
  typed.addEventListener("input", () => setSel(typed.value.split(/[,;\s]+/).filter((x) => /^\d+$/.test(x)).map((x) => +x - 1).filter((n) => n >= 0 && n < pw.length)));
  const copy = h("button", { class: "btn primary", type: "button", text: t("Kopiuj wybrane znaki"), onclick: async () => {
    if (!selected.length) return;
    try { await call("copy_text", { text: selected.map((i) => pw[i]).join(""), secret: true }); toast(t("Skopiowano wybrane znaki")); } catch (e) { toast(errorText(e), true); }
  } });
  const body = h("div", { class: "pick-body" },
    h("p", { text: t("Kliknij numery znaków, o które prosi strona (np. 3, 5 i 8).") + "\n" + tn(pw.length, "Hasło ma {n} znak. Pozostałe znaki nie są pokazywane.", "Hasło ma {n} znaki. Pozostałe znaki nie są pokazywane.", "Hasło ma {n} znaków. Pozostałe znaki nie są pokazywane."), style: { whiteSpace: "pre-line" } }),
    grid,
    h("div", { class: "input-row", style: { marginTop: "10px" } }, h("span", { class: "hint", text: t("albo wpisz numery:") }), typed),
    result, detail,
    h("div", { class: "input-row" }, copy, h("button", { class: "btn", type: "button", text: t("Wyczyść"), onclick: () => { typed.value = ""; setSel([]); } })));
  await call("capture_guard", { on: true }).catch(() => {});
  await modal({ title: t("Wybrane znaki – {title}", { title: entry.title }), body, buttons: [{ label: t("Zamknij"), value: true }] });
  call("capture_guard", { on: false }).catch(() => {});
}

// ------------------------------------------------------------ data ważności hasła
export const EXPIRY_FIELD = "Hasło ważne do";
const EXPIRY_NAMES = [EXPIRY_FIELD, "Password expires"];
const SOON_DAYS = 14;

/** Data z pola wpisu (RRRR-MM-DD, DD.MM.RRRR, DD-MM-RRRR) jako "RRRR-MM-DD" albo null. */
export function parseExpiry(text) {
  const t = String(text || "").trim();
  let m = /^(\d{4})-(\d{1,2})-(\d{1,2})$/.exec(t);
  let y, mo, d;
  if (m) [, y, mo, d] = m;
  else if ((m = /^(\d{1,2})[.\-/](\d{1,2})[.\-/](\d{4})$/.exec(t))) [, d, mo, y] = m;
  else return null;
  const date = new Date(Date.UTC(+y, +mo - 1, +d));
  if (date.getUTCFullYear() !== +y || date.getUTCMonth() !== +mo - 1 || date.getUTCDate() !== +d) return null;
  return date.toISOString().slice(0, 10);
}

export function expiryOf(fields) {
  for (const [k, v] of fields) if (EXPIRY_NAMES.includes(k)) return { name: k, iso: parseExpiry(v) };
  return null;
}

export const isExpiryField = (name) => EXPIRY_NAMES.includes(name);

const todayIso = () => { const n = new Date(); return new Date(Date.UTC(n.getFullYear(), n.getMonth(), n.getDate())).toISOString().slice(0, 10); };

export function inDays(days) {
  const d = new Date(todayIso() + "T00:00:00Z");
  d.setUTCDate(d.getUTCDate() + days);
  return d.toISOString().slice(0, 10);
}

/** Opis terminu do szczegółów wpisu: {text, kind: "expired" | "soon" | "ok"}. */
export function expiryLabel(iso) {
  const days = Math.round((Date.parse(iso) - Date.parse(todayIso())) / 86400000);
  const date = iso.split("-").reverse().join(".");
  if (days < 0) return { kind: "expired", text: tn(-days, "⏰ Hasło wygasło {n} dzień temu ({date}) – zmień je.", "⏰ Hasło wygasło {n} dni temu ({date}) – zmień je.", "⏰ Hasło wygasło {n} dni temu ({date}) – zmień je.", { date }) };
  if (days === 0) return { kind: "soon", text: t("⏰ Hasło wygasa dzisiaj ({date}).", { date }) };
  if (days <= SOON_DAYS) return { kind: "soon", text: tn(days, "⏰ Hasło wygasa za {n} dzień ({date}).", "⏰ Hasło wygasa za {n} dni ({date}).", "⏰ Hasło wygasa za {n} dni ({date}).", { date }) };
  return { kind: "ok", text: t("⏰ Hasło ważne do {date}", { date }) };
}

// ------------------------------------------------------------ „Połącz”
export const CONNECT_RE = /^\s*(rdp|ssh|winbox|anydesk|teamviewer):\/\//i;

export async function connectEntry(entry) {
  try {
    const r = await call("connect_entry", { id: entry.id });
    toast(r.notes.length ? r.notes.join(" ") : t("🖥️ Łączenie: {address} ({label})", { address: r.address, label: r.label }));
  } catch (e) { alertBox(t("Połącz"), errorText(e)); }
}

/** Ścieżki programów (zapisywane na tym komputerze, nie w sejfie). */
async function connectPrograms() {
  const { prefs, found } = await call("connect_prefs");
  const ssh = h("select", { class: "input" },
    h("option", { value: "openssh", text: t("OpenSSH (okno konsoli)"), selected: prefs.ssh_client !== "putty" }),
    h("option", { value: "putty", text: "PuTTY", selected: prefs.ssh_client === "putty" }));
  const fields = {};
  const row = (key, label) => {
    const inp = h("input", { class: "input", value: prefs[key], placeholder: found[key] ? t("znaleziono: {path}", { path: found[key] }) : t("nie znaleziono – wskaż plik .exe"), spellcheck: false });
    fields[key] = inp;
    return h("label", { class: "field" }, h("span", { text: label }),
      h("div", { class: "input-row" }, inp, h("button", { class: "btn small", type: "button", text: t("Wybierz…"), onclick: async () => {
        const p = await pickFile(t("Program: {label}", { label }), [{ name: "Program", extensions: ["exe"] }]);
        if (p) inp.value = p;
      } })));
  };
  const error = h("div", { class: "error" });
  const body = h("div", {},
    h("p", { class: "hint", text: t("Puste pole = program znaleziony automatycznie (ścieżka w podpowiedzi).") }),
    h("label", { class: "field" }, h("span", { text: t("Program do SSH") }), ssh),
    row("putty", "PuTTY"), row("winbox", t("WinBox")), row("anydesk", t("AnyDesk")), row("teamviewer", t("TeamViewer")), error);
  for (;;) {
    const v = await modal({ title: t("Programy do połączeń"), body, buttons: [{ label: t("Anuluj"), value: null }, { label: t("Zapisz"), value: "save", kind: "primary" }] });
    if (v !== "save") return;
    try {
      await call("connect_prefs_save", { prefs: { ssh_client: ssh.value, ...Object.fromEntries(Object.entries(fields).map(([k, i]) => [k, i.value])) } });
      return void toast(t("Programy zapisane"));
    } catch (e) { error.textContent = errorText(e); }
  }
}

// ------------------------------------------------------------ kod 2FA z obrazka
/** Odczyt kodu QR 2FA: "clipboard" albo "file". Zwraca {secret, account, issuer} albo null. */
export async function readTotpQr(source) {
  try {
    if (source === "clipboard") return await call("qr_read_clipboard");
    const path = await pickFile(t("Obrazek z kodem QR"), [{ name: "Obrazy", extensions: ["png", "jpg", "jpeg", "bmp", "gif", "webp"] }]);
    return path ? await call("qr_read_file", { path }) : null;
  } catch (e) { alertBox(t("Kod QR"), errorText(e)); return null; }
}

// ------------------------------------------------------------ bezpieczny link do hasła
const SHARE_STATES = { active: t("czeka na otwarcie"), opened: t("✓ otwarty"), revoked: t("odwołany"), burned: t("zablokowany (błędne hasła)"), expired: t("wygasł"), unknown: "…" };
const SHARE_EXPIRY = [[1, "1 godzina"], [24, t("1 dzień")], [72, "3 dni"], [168, "7 dni"]];

export async function secureSend(entry) {
  let sent;
  try { sent = await call("share_list"); } catch (e) { return void alertBox(t("Bezpieczny link"), errorText(e)); }
  const include = {};
  const checks = [["title", t("Nazwa"), true], ["username", t("Login"), true], ["password", t("Hasło"), true], ["url", t("Adres"), true], ["notes", t("Notatka"), false]].map(([k, label, def]) => {
    const has = !!entry[k];
    include[k] = def && has;
    return h("label", { class: "check" }, h("input", { type: "checkbox", checked: include[k], disabled: !has, onchange: (e) => { include[k] = e.target.checked; } }), label);
  });
  let hours = 24;
  const seg = h("div", { class: "seg" }, SHARE_EXPIRY.map(([n, label]) => h("button", { type: "button", class: n === hours ? "on" : "", text: label, onclick: (e) => {
    hours = n; seg.querySelectorAll("button").forEach((b) => b.classList.toggle("on", b === e.target));
  } })));
  const pw = h("input", { class: "input", type: "password", placeholder: t("przekaż je osobno, np. SMS-em"), autocomplete: "off", style: { width: "260px" } });
  const result = h("div");
  const status = h("p", { class: "hint", style: { whiteSpace: "pre-line" } });
  const list = h("div", { class: "share-list" });
  const renderSent = (items) => {
    fill(list, items.length ? items.map((s) => h("div", { class: "share-row" + (s.state === "opened" ? " ok" : "") },
      h("span", { text: `${s.created ? new Date(s.created * 1000).toLocaleString(LOCALE, { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" }) : ""}  ${s.title}` }),
      h("span", { class: "st", text: SHARE_STATES[s.state] || s.state }),
      s.state === "active" ? h("button", { class: "btn small", type: "button", text: t("Odwołaj"), onclick: async () => {
        try { await call("share_revoke", { id: s.id }); renderSent(await call("share_list")); } catch (e) { toast(errorText(e), true); }
      } }) : null)) : h("p", { class: "hint", text: t("Brak") }));
  };
  renderSent(sent);
  const create = h("button", { class: "btn primary", type: "button", text: t("✉ Utwórz link"), onclick: async () => {
    create.disabled = true; create.textContent = t("Tworzenie linku…");
    try {
      const r = await call("share_create", { id: entry.id, include, hours, password: pw.value });
      const copy = h("button", { class: "btn small", type: "button", text: t("Kopiuj link"), onclick: async () => {
        try { await call("share_copy_link", { url: r.url }); copy.textContent = t("✓ Skopiowano"); } catch (e) { toast(errorText(e), true); }
      } });
      fill(result, h("div", { class: "input-row" }, h("input", { class: "input mono", readOnly: true, value: r.url }), copy));
      let hint = t("Wyślij link odbiorcy. Działa jeden raz i wygasa za: {find}.", { find: SHARE_EXPIRY.find(([n]) => n === hours)[1] });
      if (pw.value) hint += t(" Hasło do linku przekaż innym kanałem (SMS, telefon) – nie w tej samej wiadomości.");
      if (!r.public) hint += t(" Uwaga: link zadziała tylko tam, gdzie widać serwer {server}.", { server: r.server });
      status.textContent = hint; status.style.color = "";
      renderSent(await call("share_list"));
    } catch (e) { status.textContent = errorText(e); status.style.color = "var(--warning)"; }
    create.disabled = false; create.textContent = t("✉ Utwórz link");
  } });
  const body = h("div", { class: "share-body" },
    h("p", { class: "hint", text: t("Link otworzy się tylko raz, potem znika z serwera. Treść jest zaszyfrowana – serwer jej nie zna.") }),
    h("div", { class: "sub-h", text: t("Co wysłać") }), h("div", { class: "row-btns" }, checks),
    h("div", { class: "sub-h", text: t("Link ważny przez") }), seg,
    h("div", { class: "sub-h", text: t("Hasło do linku (opcjonalne)") }), pw,
    h("div", { style: { margin: "12px 0 6px" } }, create), result, status,
    h("div", { class: "sub-h", text: t("Wysłane linki") }), list);
  await modal({ title: t("Bezpieczny link – {title}", { title: entry.title }), body, buttons: [{ label: t("Zamknij"), value: true }] });
}

// ------------------------------------------------------------ hasło na telefon
export async function phoneHandoff(entry) {
  let r;
  try { r = await call("handoff_start", { id: entry.id }); } catch (e) { return void alertBox(t("Hasło na telefon"), errorText(e)); }
  const status = h("p", { class: "handoff-status" });
  let left = r.seconds, done = false;
  const tick = () => { if (!done) status.textContent = left > 0 ? t("Czekam na telefon… {left} s", { left }) : t("Czas minął – kod przestał działać."); };
  tick();
  const timer = setInterval(() => { left -= 1; tick(); if (left <= 0) clearInterval(timer); }, 1000);
  const unlisten = await on("phone-handoff", (p) => {
    if (p.state === "fetched") {
      done = true; status.textContent = t("✓ Telefon odebrał hasło"); status.classList.add("ok");
      setTimeout(() => document.querySelector(".modal.handoff-modal .row .btn")?.click(), 2500);
    } else if (p.state === "timeout") { done = true; status.textContent = t("Czas minął – kod przestał działać."); }
    else if (p.state === "attack") { done = true; status.textContent = t("Wykryto podejrzane próby w sieci – udostępnianie przerwane."); }
  });
  await call("capture_guard", { on: true }).catch(() => {});
  const body = h("div", { class: "qr-body" },
    h("div", { class: "qr-holder" }, drawMatrix(r.matrix, 280)),
    h("p", { class: "hint", text: t("Telefon musi być w tej samej sieci Wi-Fi. Zeskanuj kod aparatem – hasło pojawi się na chwilę w przeglądarce telefonu, zaszyfrowane, bez aplikacji i bez chmury.") }),
    status);
  const p = modal({ title: t("📱 Zeskanuj kod aparatem telefonu"), body, buttons: [{ label: t("Zamknij"), value: true, kind: "primary" }] });
  document.querySelector(".modal-wrap:last-child .modal")?.classList.add("handoff-modal");
  await p;
  clearInterval(timer); unlisten();
  call("handoff_stop").catch(() => {});
  call("capture_guard", { on: false }).catch(() => {});
}
