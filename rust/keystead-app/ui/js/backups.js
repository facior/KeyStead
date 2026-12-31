// Kopie zapasowe zaszyfrowanego sejfu: dysk lokalny / USB, chmury (logowanie w przeglądarce albo folder
// synchronizacji) i WebDAV. Automatycznie po każdym zapisie albo ręcznie.
import { h, add, fill } from "./dom.js";
import { call, toast, errorText, alertBox, confirmBox, pickFolder } from "./api.js";
import { openDrawer } from "./drawer.js";
import { t, tn, tr } from "./i18n.js";

const LOGIN_LABEL = { onedrive: t("Zaloguj przez Microsoft"), google_drive: t("Zaloguj przez Google"), dropbox: t("Zaloguj przez Dropbox") };
const FOLDER_HINT = { onedrive: t("np. C:\\Users\\…\\OneDrive"), google_drive: t("np. G:\\Mój dysk"), dropbox: t("np. C:\\Users\\…\\Dropbox") };

export async function openBackups() {
  const s = await call("backup_settings");
  const body = h("div", { class: "backups" });
  const footer = h("div", { class: "foot-actions" });
  openDrawer({ title: t("Kopie zapasowe"), body, footer: s.allowed ? footer : null });
  if (!s.allowed) {
    add(body, h("div", { class: "card" }, h("p", { text: t("Firma wyłączyła własne kopie zapasowe. Sejf jest przechowywany na serwerze firmy razem z historią wersji.") })));
    return;
  }

  const busyButtons = [];
  const action = (text, onclick, kind = "") => {
    const b = h("button", { class: `btn small ${kind}`, text, onclick: async () => {
      busyButtons.forEach((x) => (x.disabled = true));
      try { await onclick(); } finally { busyButtons.forEach((x) => (x.disabled = false)); }
    } });
    busyButtons.push(b);
    return b;
  };
  const folderInput = (value, placeholder, title) => {
    const input = h("input", { class: "input grow", value, placeholder });
    return [input, h("div", { class: "input-row" }, input,
      h("button", { class: "btn small", text: t("Wybierz…"), onclick: async () => { const p = await pickFolder(title); if (p) input.value = p; } }))];
  };

  const auto = h("input", { type: "checkbox", checked: s.auto });
  const [localDir, localRow] = folderInput(s.local.folder_path, t("Folder na kopie, np. pendrive"), t("Folder kopii"));
  const webUrl = h("input", { class: "input", value: s.webdav.url, placeholder: "https://cloud.example.com/remote.php/dav/files/jan/" });
  const webUser = h("input", { class: "input", value: s.webdav.username, placeholder: t("Login") });
  const webPass = h("input", { class: "input", type: "password", placeholder: s.webdav.password_set ? t("Hasło zapisane – wpisz, aby zmienić") : t("Hasło lub token aplikacji"), autocomplete: "off" });
  const folders = {};

  const form = () => ({
    auto: auto.checked, local_folder: localDir.value, webdav_url: webUrl.value, webdav_user: webUser.value,
    webdav_password: webPass.value ? webPass.value : null,
    folders: Object.fromEntries(Object.entries(folders).map(([k, el]) => [k, el.value])),
  });
  const save = async () => { await call("backup_save", { form: form() }); webPass.value = ""; };

  const report = (results) => {
    if (!results.length) return alertBox(t("Kopie zapasowe"), t("Nie skonfigurowano żadnego miejsca na kopie."));
    const lines = results.map((r) => `${r.success ? "✅" : "❌"} ${r.provider_name}: ${r.success ? r.destination_path : r.error_message}`);
    const ok = results.filter((r) => r.success).length;
    return alertBox(ok === results.length ? t("Kopia utworzona") : t("Nie wszystkie kopie się udały"), lines.join("\n"));
  };
  const runBackup = (key) => async () => {
    try { await save(); report(await call("backup_run", { key })); renderLast(); }
    catch (e) { alertBox(t("Nie udało się utworzyć kopii"), errorText(e)); }
  };
  const runTest = (key) => async () => {
    try {
      await save();
      const r = await call("backup_test", { key });
      alertBox(r.ok ? t("Połączenie działa") : t("Test nieudany"), r.message);
    } catch (e) { alertBox(t("Test nieudany"), errorText(e)); }
  };

  const last = h("p", { class: "hint" });
  const renderLast = async () => {
    const l = (await call("backup_settings").catch(() => null))?.last;
    last.textContent = l ? t("Ostatnia kopia: {time} – {filter} z {resultsCount} udanych", { time: l.time, filter: l.results.filter((r) => r.success).length, resultsCount: l.results.length }) : "";
  };

  // chmury
  const oauthCard = h("details", { class: "card fold" });
  const cloudCards = s.clouds.map((c) => {
    const [folder, folderRow] = folderInput(c.folder_path, FOLDER_HINT[c.key], c.title);
    folders[c.key] = folder;
    const status = h("span", { class: "status" });
    const loginBtn = h("button", { class: "btn small" });
    let connected = c.connected, account = c.account, pending = false;
    const paint = () => {
      status.textContent = pending ? t("Dokończ logowanie w przeglądarce…") : connected ? t("Połączono: {account}", { account: account || t("konto") }) : t("Nie połączono");
      status.className = "status" + (connected && !pending ? " ok" : "");
      loginBtn.textContent = pending ? t("Anuluj logowanie") : connected ? t("Wyloguj") : LOGIN_LABEL[c.key];
      loginBtn.className = "btn small" + (pending ? " danger" : connected ? "" : " primary");
    };
    loginBtn.onclick = async () => {
      if (pending) return call("cloud_login_cancel");
      if (connected) {
        const note = c.key === "onedrive" ? t("\n\nMicrosoft nie pozwala aplikacjom samodzielnie cofnąć dostępu – zrobisz to na account.microsoft.com → Prywatność → Aplikacje i usługi.") : "";
        if (!(await confirmBox(t("Wylogować?"), t("Automatyczne kopie do {title} zostaną wstrzymane.{note}", { title: c.title, note }), t("Wyloguj")))) return;
        try { await call("cloud_logout", { key: c.key }); connected = false; account = ""; paint(); }
        catch (e) { toast(errorText(e), true); }
        return;
      }
      try {
        await save();
        pending = true; paint();
        account = await call("cloud_login", { key: c.key });
        connected = true;
        toast(t("Połączono z {title}", { title: c.title }));
      } catch (e) {
        const msg = errorText(e);
        if (msg === "no_client") {
          oauthCard.open = true;
          oauthCard.scrollIntoView({ behavior: "smooth" });
          alertBox(t("Brak identyfikatora aplikacji"), t("Logowanie w przeglądarce wymaga jednorazowo identyfikatora aplikacji (Client ID). Wpisz go w karcie „Konfiguracja logowania do chmury” na dole i zapisz."));
        } else if (msg !== "Logowanie anulowane.") {
          alertBox(t("Logowanie nieudane"), msg);
        }
      } finally { pending = false; paint(); }
    };
    paint();
    return h("div", { class: "card" },
      h("div", { class: "card-head" }, h("h4", { text: c.title }), status),
      h("div", { class: "row" }, loginBtn, action(t("Testuj"), runTest(c.key)), action(t("Wyślij kopię"), runBackup(c.key))),
      h("p", { class: "hint", text: t("…albo zamiast logowania: folder synchronizacji tej chmury na tym komputerze") }),
      folderRow);
  });

  renderOauthCard(oauthCard);

  add(body,
    h("div", { class: "card" },
      h("label", { class: "check" }, auto, h("span", { text: t("Rób kopię automatycznie po każdym zapisie sejfu") })),
      h("p", { class: "hint", text: t("Kopiowany jest zaszyfrowany plik sejfu – ani chmura, ani serwer WebDAV nie widzą haseł.") }),
      last),
    h("div", { class: "card" }, h("h4", { text: t("Dysk lokalny / USB / udział sieciowy") }),
      h("p", { text: t("Kopie z datą w nazwie; najstarsze są usuwane, gdy jest ich więcej niż 15.") }),
      localRow, h("div", { class: "row" }, action(t("Utwórz kopię teraz"), runBackup("local")))),
    cloudCards,
    h("div", { class: "card" }, h("h4", { text: t("WebDAV (Nextcloud, ownCloud, Synology, QNAP)") }),
      h("label", { class: "field" }, h("span", { text: t("Adres") }), webUrl),
      h("div", { class: "two" }, h("label", { class: "field" }, h("span", { text: t("Login") }), webUser), h("label", { class: "field" }, h("span", { text: t("Hasło") }), webPass)),
      h("div", { class: "row" }, action(t("Testuj"), runTest("webdav")), action(t("Wyślij kopię"), runBackup("webdav")))),
    oauthCard);
  add(footer,
    action(t("Kopia wszędzie teraz"), runBackup(null)),
    h("button", { class: "btn primary", text: t("Zapisz ustawienia"), onclick: async () => {
      try { await save(); toast(t("Ustawienia kopii zapisane")); } catch (e) { toast(errorText(e), true); }
    } }));
  renderLast();
}

async function renderOauthCard(card) {
  const c = await call("oauth_clients");
  const fields = [
    ["onedrive", t("Microsoft – identyfikator aplikacji (klienta)")],
    ["google_drive", t("Google – Client ID")],
    ["dropbox", t("Dropbox – App key")],
  ];
  const inputs = {};
  fill(card,
    h("summary", {}, h("h4", { text: t("Konfiguracja logowania do chmury") }), h("span", { class: "hint", text: t("jednorazowo: identyfikatory aplikacji u dostawców") })),
    fields.map(([key, label]) => {
      const id = h("input", { class: "input", value: c[key].client_id, placeholder: t("Client ID"), spellcheck: false });
      const secret = c[key].needs_secret ? h("input", { class: "input", type: "password", placeholder: c[key].secret_set ? t("Client Secret zapisany – wpisz, aby zmienić") : t("Client Secret (Google wymaga go także dla aplikacji desktopowych)") }) : null;
      inputs[key] = { id, secret };
      return h("label", { class: "field" }, h("span", { text: label }), id, secret);
    }),
    h("div", { class: "row" },
      h("button", { class: "btn primary small", text: t("Zapisz identyfikatory"), onclick: async () => {
        const clients = Object.fromEntries(Object.entries(inputs).map(([k, v]) => [k, { client_id: v.id.value.trim(), client_secret: v.secret && v.secret.value ? v.secret.value : null }]));
        try { await call("oauth_clients_save", { clients }); toast(t("Identyfikatory zapisane – możesz się zalogować")); }
        catch (e) { toast(errorText(e), true); }
      } }),
      h("button", { class: "btn small", text: t("Jak je uzyskać?"), onclick: () => alertBox(t("Jak uzyskać identyfikator aplikacji"),
        t("Każdy dostawca wymaga jednorazowej, bezpłatnej rejestracji aplikacji.\n\n")
        + t("Microsoft (OneDrive): portal.azure.com → Rejestracje aplikacji → Nowa rejestracja. Konta: dowolny katalog organizacyjny i osobiste konta Microsoft. ")
        + t("Przekierowanie: „Klient publiczny/natywny”, adres http://localhost. Skopiuj identyfikator aplikacji (klienta).\n\n")
        + t("Google (Dysk Google): console.cloud.google.com → nowy projekt → włącz Google Drive API. Ekran zgody OAuth: Zewnętrzny, dodaj swój e-mail jako testowy. ")
        + t("Dane logowania → identyfikator klienta OAuth typu „Aplikacja komputerowa”. Skopiuj Client ID i Client Secret.\n\n")
        + t("Dropbox: dropbox.com/developers/apps → Create app → Scoped access → App folder. Uprawnienia: files.content.write, files.content.read, account_info.read. Redirect URI: {dropbox_redirect}. Skopiuj App key.", { dropbox_redirect: c.dropbox_redirect })) })));
}
