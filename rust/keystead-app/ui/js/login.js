// Ekran logowania: sejf z pliku, sejf z serwera firmy, nowy sejf, kod odzyskiwania, dołączenie urządzenia.
import { h, add, fill, clear, vaultIcon } from "./dom.js";
import { call, busy, errorText, pickFile, pickSave, VAULT_FILTER, modal, alertBox, confirmBox, promptBox, toast } from "./api.js";
import { t, tn, tr } from "./i18n.js";
import { languagePicker } from "./language.js";
import { openAbout } from "./about.js";

let info = null;
let tab = null;
let selectedPath = null;
let keyfilePath = null;

const fileName = (p) => p.split(/[\\/]/).pop().replace(/\.vault$/i, "");

export async function showLogin(root, onUnlocked) {
  info = await call("app_info");
  if (!tab) tab = info.server ? "server" : "local";
  selectedPath = selectedPath || info.recent[0] || null;
  render(root, onUnlocked);
}

function side() {
  return h("aside", { class: "login-side" },
    h("div", { class: "brand" }, h("img", { src: "logo.png", alt: "" }), t("KeyStead Manager")),
    h("div", {},
      h("h1", { text: t("Twoje hasła, zaszyfrowane na Twoim komputerze.") }),
      h("p", { text: t("Sejf otwiera tylko hasło główne. Argon2id i AES-256-GCM – bez hasła plik jest bezużyteczny, także dla serwera firmy.") })),
    h("div", { class: "foot" }, t("Wersja {version}", { version: info.version }), " · ",
      h("button", { class: "link", type: "button", text: t("O programie"), onclick: openAbout })));
}

function render(root, onUnlocked) {
  const main = h("section", { class: "login-main" });
  fill(root, h("div", { class: "login" }, side(), main, h("div", { class: "login-lang" }, languagePicker("input small"))));
  const tabs = h("div", { class: "tabs", role: "tablist" },
    [["local", t("Plik sejfu")], ["server", t("Serwer firmy")]].map(([id, label]) =>
      h("button", { class: tab === id ? "active" : "", role: "tab", text: label, onclick: () => { tab = id; render(root, onUnlocked); } })));
  add(main, tabs);
  if (tab === "local") localForm(main, root, onUnlocked);
  else if (info.server) serverForm(main, root, onUnlocked);
  else enrollForm(main, root, onUnlocked);
}

function passwordField(label = t("Hasło główne"), autofocus = true) {
  const input = h("input", { class: "input", type: "password", autocomplete: "off", autofocus });
  const eye = h("button", { class: "icon-btn", type: "button", title: t("Pokaż / ukryj"), text: "👁",
    onclick: () => { input.type = input.type === "password" ? "text" : "password"; input.focus(); } });
  return { input, el: h("label", { class: "field" }, h("span", { text: label }), h("div", { class: "input-row" }, input, eye)) };
}

function keyfileRow(onChange) {
  const label = h("span", { class: "hint", text: keyfilePath ? t("Plik-klucz: {fileName}", { fileName: fileName(keyfilePath) }) : "" });
  const btn = h("button", { class: "link", type: "button", text: keyfilePath ? t("Usuń plik-klucz") : t("Użyj pliku-klucza"),
    onclick: async () => {
      if (keyfilePath) keyfilePath = null;
      else keyfilePath = await pickFile(t("Wybierz plik-klucz"));
      onChange();
    } });
  return h("div", { style: { margin: "-4px 0 14px" } }, btn, " ", label);
}

// ------------------------------------------------------------------ plik sejfu
function localForm(main, root, onUnlocked) {
  add(main, h("h2", { text: t("Otwórz sejf") }), h("p", { class: "sub", text: t("Wybierz plik sejfu i wpisz hasło główne.") }));
  const list = h("div", { class: "recent" });
  const paths = [...new Set([selectedPath, ...info.recent].filter(Boolean))];
  for (const p of paths) {
    add(list, h("button", { class: "recent-item" + (p === selectedPath ? " active" : ""), type: "button",
      onclick: () => { selectedPath = p; render(root, onUnlocked); },
      oncontextmenu: async (e) => {
        e.preventDefault();
        if (await confirmBox(t("Usuń z listy"), t("Usunąć „{fileName}” z listy ostatnich? Plik zostanie na dysku.", { fileName: fileName(p) }), t("Usuń z listy"))) {
          await call("forget_recent", { path: p });
          if (selectedPath === p) selectedPath = null;
          showLogin(root, onUnlocked);
        }
      } },
      vaultIcon(), h("div", {}, h("div", { class: "name", text: fileName(p) }), h("div", { class: "path", text: p }))));
  }
  if (!paths.length) add(list, h("p", { class: "hint", text: t("Nie ma jeszcze ostatnio otwieranych sejfów.") }));
  add(main, list);

  const pw = passwordField();
  const error = h("div", { class: "error", role: "alert" });
  const open = async () => {
    if (!selectedPath) return void (error.textContent = t("Wybierz plik sejfu."));
    if (!pw.input.value) return void (error.textContent = t("Wpisz hasło główne."));
    error.textContent = "";
    try {
      await busy(t("Odszyfrowywanie sejfu…"), () => call("open_vault", { path: selectedPath, password: pw.input.value, keyfile: keyfilePath }));
      pw.input.value = "";
      onUnlocked({ method: "password" });
    } catch (e) {
      error.textContent = errorText(e);
      pw.input.select();
    }
  };
  pw.input.addEventListener("keydown", (e) => { if (e.key === "Enter") open(); });
  add(main, pw.el, keyfileRow(() => render(root, onUnlocked)), error,
    h("button", { class: "btn primary block", text: t("Odblokuj sejf"), onclick: open }),
    selectedPath ? quickRow(selectedPath, root, onUnlocked, error) : null,
    h("div", { class: "links" },
      h("button", { class: "link", text: t("Otwórz inny plik…"), onclick: async () => {
        const p = await pickFile(t("Otwórz sejf"), VAULT_FILTER);
        if (p) { selectedPath = p; render(root, onUnlocked); }
      } }),
      h("button", { class: "link", text: t("Utwórz nowy sejf"), onclick: () => createForm(main, root, onUnlocked) }),
      h("button", { class: "link", text: t("Nie pamiętam hasła"), onclick: () => recoveryFlow(root, onUnlocked) })));
  pw.input.focus();
}

// Windows Hello (jeśli zapisane dla tego sejfu) i podpowiedź YubiKey – dobudowywane w tle.
function quickRow(path, root, onUnlocked, error) {
  const box = h("div", { class: "quick-row" });
  (async () => {
    if (path && await call("vault_needs_yubikey", { path })) {
      add(box, h("p", { class: "hint yk-hint", text: t("🔑 Ten sejf wymaga YubiKey – podłącz klucz. Gdy zacznie migać, dotknij go.") }));
    }
    const st = await call("hello_login_state", { path });
    if (!st.enrolled || st.available === false) return;
    add(box, h("button", { class: "btn block hello-btn", type: "button", text: t("🔐 Odblokuj przez Windows Hello"), onclick: async () => {
      error.textContent = "";
      try {
        const r = await busy(t("Potwierdź w oknie Windows Hello…"), () => call("hello_unlock", { path }));
        if (r.expired) return void alertBox(t("Wpisz hasło główne"), r.message);
        if (r.empty) return void (error.textContent = t("Na serwerze nie ma jeszcze sejfu – odblokuj hasłem."));
        onUnlocked({ method: "hello", sync: path ? undefined : r });
      } catch (e) { error.textContent = errorText(e); }
    } }));
  })().catch(() => {});
  return box;
}

function strengthMeter(input, out) {
  const bar = h("i");
  const text = h("p", { class: "hint" });
  let seq = 0;
  input.addEventListener("input", async () => {
    const mine = ++seq;
    const r = await call("check_master_password", { password: input.value });
    if (mine !== seq) return;
    bar.style.width = input.value ? `${(r.score + 1) * 20}%` : "0";
    bar.style.background = r.color;
    text.textContent = input.value ? t("{label} (~{entropy} bitów).", { label: tr(r.label), entropy: r.entropy }) + (r.ok ? "" : " " + tr(r.error || "")) : t("Co najmniej 12 znaków i ocena „silne”. Najlepiej 5–6 losowych słów.");
    out.ok = r.ok;
  });
  text.textContent = t("Co najmniej 12 znaków i ocena „silne”. Najlepiej 5–6 losowych słów.");
  return h("div", { style: { margin: "-8px 0 14px" } }, h("div", { class: "strength" }, bar), text);
}

export function newPasswordFields(container) {
  const p1 = passwordField(t("Hasło główne"));
  const p2 = passwordField(t("Powtórz hasło"), false);
  const state = { ok: false };
  add(container, p1.el, strengthMeter(p1.input, state), p2.el);
  return {
    focus: () => p1.input.focus(),
    validate() {
      if (!state.ok) return t("Hasło główne jest za słabe – wydłuż je (najlepiej kilka losowych słów).");
      if (p1.input.value !== p2.input.value) return t("Hasła się różnią.");
      return null;
    },
    value: () => p1.input.value,
    /** Wstawia podpowiedziane hasło do obu pól i pokazuje je (żeby dało się je przepisać). */
    set(value) {
      for (const f of [p1, p2]) { f.input.value = value; f.input.type = "text"; }
      p1.input.dispatchEvent(new Event("input"));
    },
    onEnter(fn) { p2.input.addEventListener("keydown", (e) => { if (e.key === "Enter") fn(); }); },
  };
}

function createForm(main, root, onUnlocked) {
  clear(main);
  add(main, h("h2", { text: t("Nowy sejf") }),
    h("p", { class: "sub", text: t("Hasła głównego nie da się odzyskać. Po utworzeniu sejfu zapisz kod odzyskiwania (Ustawienia → Bezpieczeństwo).") }));
  const name = h("input", { class: "input", value: t("Mój sejf") });
  let path = null;
  const pathLbl = h("input", { class: "input", readOnly: true, placeholder: t("Wybierz, gdzie zapisać plik") });
  const choose = async () => {
    const p = await pickSave(t("Zapisz nowy sejf"), `${name.value || "Sejf"}.vault`, VAULT_FILTER);
    if (p) { path = p.toLowerCase().endsWith(".vault") ? p : p + ".vault"; pathLbl.value = path; }
  };
  add(main, h("label", { class: "field" }, h("span", { text: t("Nazwa sejfu") }), name),
    h("label", { class: "field" }, h("span", { text: t("Plik") }), h("div", { class: "input-row" }, pathLbl, h("button", { class: "btn", text: t("Wybierz…"), onclick: choose }))));
  const fields = newPasswordFields(main);
  const error = h("div", { class: "error", role: "alert" });
  const create = async () => {
    const problem = !path ? t("Wybierz, gdzie zapisać plik sejfu.") : fields.validate();
    if (problem) return void (error.textContent = problem);
    try {
      await busy(t("Tworzenie sejfu…"), () => call("create_vault", { path, password: fields.value(), keyfile: keyfilePath, name: name.value }));
      onUnlocked({ firstRun: true });
    } catch (e) { error.textContent = errorText(e); }
  };
  fields.onEnter(create);
  add(main, keyfileRow(() => {}), error, h("div", { class: "input-row" },
    h("button", { class: "btn", text: t("Wróć"), onclick: () => render(root, onUnlocked) }),
    h("button", { class: "btn primary", style: { flex: 1 }, text: t("Utwórz sejf"), onclick: create })));
  name.focus();
}

async function recoveryFlow(root, onUnlocked) {
  if (!selectedPath) return alertBox(t("Kod odzyskiwania"), t("Najpierw wybierz plik sejfu."));
  const code = await promptBox(t("Kod odzyskiwania"), t("Sejf: {fileName}\nWpisz kod odzyskiwania (30 znaków, np. ABCDE-FGHJK-…).", { fileName: fileName(selectedPath) }), { yes: t("Otwórz sejf"), placeholder: "XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX" });
  if (!code) return;
  try {
    await busy(t("Sprawdzanie kodu…"), () => call("open_with_recovery_code", { path: selectedPath, code }));
    onUnlocked({ needsNewPassword: true });
  } catch (e) { alertBox(t("Nie udało się otworzyć sejfu"), errorText(e)); }
}

// ------------------------------------------------------------------ serwer firmy
function serverForm(main, root, onUnlocked) {
  const s = info.server;
  const company = s.branding?.company_name || s.branding?.name || t("Serwer firmy");
  add(main, h("h2", { text: t("Sejf firmowy") }), h("p", { class: "sub", text: t("Sejf jest synchronizowany z serwerem. Bez sieci otworzysz ostatnią kopię.") }),
    h("div", { class: "server-card", style: { "--company": s.branding?.color || s.branding?.accent_color || "" } },
      h("div", { class: "company" }, h("span", { class: "dot" }), company),
      h("div", { class: "hint", text: [s.account_name && t("Konto: {account_name}", { account_name: s.account_name }), s.device_name && t("Urządzenie: {device_name}", { device_name: s.device_name }), s.url].filter(Boolean).join("\n") , style: { whiteSpace: "pre-line" } })));
  const pw = passwordField();
  const error = h("div", { class: "error", role: "alert" });
  const open = async () => {
    if (!pw.input.value) return void (error.textContent = t("Wpisz hasło główne."));
    error.textContent = "";
    try {
      const r = await busy(t("Łączenie z serwerem…"), () => call("server_open", { password: pw.input.value, keyfile: keyfilePath }));
      if (r.empty) return emptyServer(pw.input.value, root, onUnlocked);
      pw.input.value = "";
      onUnlocked({ sync: r, method: "password" });
    } catch (e) {
      error.textContent = errorText(e);
      pw.input.select();
    }
  };
  pw.input.addEventListener("keydown", (e) => { if (e.key === "Enter") open(); });
  add(main, pw.el, keyfileRow(() => render(root, onUnlocked)), error,
    h("button", { class: "btn primary block", text: t("Odblokuj sejf"), onclick: open }),
    quickRow(null, root, onUnlocked, error),
    h("div", { class: "links" },
      h("button", { class: "link", text: t("Połącz z innym serwerem"), onclick: () => { clear(main); enrollForm(main, root, onUnlocked, true); } }),
      h("button", { class: "link", text: t("Odłącz ten komputer od serwera"), onclick: async () => {
        if (!(await confirmBox(t("Odłącz od serwera"), t("Ten komputer zapomni serwer i token urządzenia. Sejf na serwerze zostaje. Aby wrócić, potrzebny będzie nowy kod aktywacyjny."), t("Odłącz"), true))) return;
        try { await call("server_forget"); showLogin(root, onUnlocked); } catch (e) { toast(errorText(e), true); }
      } })));
  pw.input.focus();
}

async function emptyServer(password, root, onUnlocked) {
  const choice = await modal({ title: t("Na serwerze nie ma jeszcze sejfu"),
    text: t("Możesz zacząć od pustego sejfu albo wysłać na serwer sejf z pliku na tym komputerze. Wpisane hasło zostanie hasłem głównym sejfu firmowego."),
    buttons: [{ label: t("Anuluj"), value: null }, { label: t("Wyślij sejf z pliku"), value: "file" }, { label: t("Nowy pusty sejf"), value: "new", kind: "primary" }] });
  if (!choice) return;
  let from_file = null, file_password = null;
  if (choice === "file") {
    from_file = await pickFile(t("Wybierz sejf do wysłania"), VAULT_FILTER);
    if (!from_file) return;
    file_password = await promptBox(t("Hasło tego pliku"), t("Wpisz obecne hasło wybranego sejfu."), { type: "password" });
    if (file_password === null) return;
  }
  try {
    await busy(t("Wysyłanie sejfu na serwer…"), () => call("server_create", { password, fromFile: from_file, filePassword: file_password }));
    onUnlocked({ firstRun: choice === "new" });
  } catch (e) { alertBox(t("Nie udało się utworzyć sejfu na serwerze"), errorText(e)); }
}

function enrollForm(main, root, onUnlocked, canGoBack = false) {
  add(main, h("h2", { text: t("Połącz z serwerem firmy") }),
    h("p", { class: "sub", text: t("Adres serwera i jednorazowy kod aktywacyjny dostaniesz od administratora (panel KeyStead Server).") }));
  const url = h("input", { class: "input", placeholder: "https://serwer.twoja-siec.ts.net" });
  const code = h("input", { class: "input mono", placeholder: t("Kod aktywacyjny") });
  const device = h("input", { class: "input", value: "Komputer" });
  const error = h("div", { class: "error", role: "alert" });
  const found = h("div", { class: "recent" });
  let caFile = "";
  const discover = async () => {
    try {
      const list = await busy(t("Szukanie serwerów w Tailscale…"), () => call("server_discover"));
      clear(found);
      if (!list.length) add(found, h("p", { class: "hint", text: t("Nie znaleziono serwera KeyStead w Twojej sieci Tailscale.") }));
      for (const s of list) add(found, h("button", { class: "recent-item", onclick: () => { url.value = s.url; } },
        h("span", { text: "🖥" }), h("div", {}, h("div", { class: "name", text: s.name }), h("div", { class: "path", text: t("{url} · v{version}", { url: s.url, version: s.version }) }))));
    } catch (e) { error.textContent = errorText(e); }
  };
  const enroll = async (totp = null) => {
    error.textContent = "";
    if (!url.value.trim() || !code.value.trim()) return void (error.textContent = t("Podaj adres serwera i kod aktywacyjny."));
    try {
      const r = await busy(t("Łączenie z serwerem…"), () => call("server_enroll",
        { url: url.value.trim(), code: code.value.trim(), deviceName: device.value, totpCode: totp, caFile }));
      if (r.totp_required) {
        const code = await promptBox(t("Kod 2FA"), r.message ? tr(r.message) : t("Wpisz 6-cyfrowy kod z aplikacji uwierzytelniającej."), { yes: t("Połącz") });
        if (code) return enroll(code);
        return;
      }
      if (r.certificate) return trustCertificate(url.value.trim(), (path) => { caFile = path; enroll(totp); });
      if (r.totp_setup) await totpSetup(r.totp_setup);
      toast(t("Komputer połączony z serwerem"));
      tab = "server";
      showLogin(root, onUnlocked);
    } catch (e) { error.textContent = errorText(e); }
  };
  add(main, 
    h("label", { class: "field" }, h("span", { text: t("Adres serwera") }), h("div", { class: "input-row" }, url, h("button", { class: "btn", text: t("Znajdź w Tailscale"), onclick: discover }))),
    found,
    h("label", { class: "field" }, h("span", { text: t("Kod aktywacyjny") }), code),
    h("label", { class: "field" }, h("span", { text: t("Nazwa tego komputera") }), device),
    error,
    h("div", { class: "input-row" },
      canGoBack ? h("button", { class: "btn", text: t("Wróć"), onclick: () => render(root, onUnlocked) }) : null,
      h("button", { class: "btn primary", style: { flex: 1 }, text: t("Połącz"), onclick: () => enroll() })));
  url.focus();
}

async function trustCertificate(url, onTrusted) {
  try {
    const c = await busy(t("Pobieranie certyfikatu…"), () => call("server_fetch_certificate", { url }));
    const ok = await confirmBox(t("Nieznany certyfikat serwera"),
      t("System nie zna certyfikatu tego serwera (samopodpisany albo firmowe CA).\n\nOdcisk SHA-256:\n{fingerprint}\n\nPorównaj go z odciskiem od administratora. Zaufaj tylko, jeśli jest identyczny.", { fingerprint: c.fingerprint }),
      t("Odcisk się zgadza – zaufaj"));
    if (ok) onTrusted(await call("server_trust_certificate", { url, pem: c.pem }));
  } catch (e) { alertBox(t("Nie udało się pobrać certyfikatu"), errorText(e)); }
}

async function totpSetup(setup) {
  const body = h("div", {},
    h("p", { text: t("Firma wymaga logowania dwuskładnikowego. Dodaj ten klucz w aplikacji uwierzytelniającej (np. Microsoft Authenticator), a potem wpisz wygenerowany kod.") }),
    h("div", { class: "code-box", text: setup.secret }));
  const input = h("input", { class: "input mono", placeholder: "123456", inputMode: "numeric" });
  add(body, input);
  for (;;) {
    const v = await modal({ title: t("Włącz 2FA konta"), body, buttons: [{ label: t("Później"), value: null }, { label: t("Potwierdź"), value: "ok", kind: "primary" }] });
    if (v !== "ok") return;
    try { await call("server_confirm_totp", { code: input.value }); toast(t("2FA włączone")); return; }
    catch (e) { await alertBox(t("Kod nieprawidłowy"), errorText(e)); }
  }
}
