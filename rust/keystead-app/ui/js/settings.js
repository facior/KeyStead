// Ustawienia sejfu (ogólne, bezpieczeństwo, kopia) i panel synchronizacji z serwerem.
import { h, add, fill, clear, formatDate } from "./dom.js";
import { call, toast, errorText, confirmBox, alertBox, busy, pickSave, pickFile, VAULT_FILTER, modal, promptBox } from "./api.js";
import { openDrawer } from "./drawer.js";
import { openImport } from "./importer.js";
import { openBackups } from "./backups.js";
import { pluginsCard } from "./plugins.js";
import { emergencyCard, showRecoveryCode } from "./card.js";
import { resetIcons } from "./icons.js";
import { t, tn, tr } from "./i18n.js";
import { languagePicker } from "./language.js";
import { aboutView } from "./about.js";

export async function openSettings(onChanged, { section = "general", forced = false } = {}) {
  const o = await call("vault_overview");
  const info = await call("app_info");
  const sec = await call("security_info");
  const body = h("div");
  const drawer = openDrawer({
    title: forced ? t("Ustaw nowe hasło główne") : t("Ustawienia"),
    body,
    canClose: async () => !forced || (await call("vault_overview")).needs_new_password === false
      || (await alertBox(t("Najpierw nowe hasło"), t("Sejf otwarto kodem odzyskiwania – ustaw nowe hasło główne, zanim zaczniesz pracę.")), false),
    onClose: onChanged,
  });

  if (forced) {
    add(body, passwordCard(o, true, () => { drawer.close(true); toast(t("Nowe hasło główne ustawione")); }));
    return;
  }

  // ogólne
  const name = h("input", { class: "input", value: o.name });
  const choice = (values, current, label) => {
    const sel = h("select", { class: "input" }, values.map((v) => h("option", { value: v, text: label(v), selected: v === current })));
    if (!values.includes(current)) sel.value = String(values[0]);
    return sel;
  };
  const lock = choice(sec.lock_choices, sec.auto_lock, (m) => (m ? t("{m} min", { m }) : t("Nigdy")));
  const clip = choice(sec.clipboard_choices, sec.clipboard, (x) => (x ? `${x} s` : t("Nigdy")));
  const sessionLock = h("input", { type: "checkbox", checked: sec.lock_on_session_lock });
  const iconInfo = await call("site_icons_setting").catch(() => ({ enabled: true, blocked: false }));
  const icons = h("input", { type: "checkbox", checked: iconInfo.enabled && !iconInfo.blocked, disabled: iconInfo.blocked });
  const general = h("div", { class: "card" }, h("h4", { text: t("Ogólne") }), h("p", { text: t("Ustawienia zapisywane w sejfie – obowiązują na każdym komputerze.") }),
    h("label", { class: "field" }, h("span", { text: t("Nazwa sejfu") }), name),
    h("label", { class: "field" }, h("span", { text: t("Język interfejsu (ten komputer)") }), languagePicker()),
    h("div", { class: "two" },
      h("label", { class: "field" }, h("span", { text: t("Blokada po bezczynności") }), lock),
      h("label", { class: "field" }, h("span", { text: t("Czyszczenie schowka") }), clip)),
    h("label", { class: "check" }, sessionLock, h("span", { text: t("Blokuj sejf razem z komputerem (Win+L, uśpienie)") })),
    h("label", { class: "check" }, icons, h("span", { text: t("Pokazuj ikony stron przy wpisach") })),
    h("p", { class: "hint", text: iconInfo.blocked ? t("Wyłączone przez politykę firmy.")
      : t("Ikony są pobierane bezpośrednio ze stron (jak w przeglądarce) – bez pośredników, którzy poznaliby listę Twoich kont. Adresy z sieci lokalnej są pomijane.") }),
    sec.server && (sec.lock_choices.length < 6 || sec.clipboard_choices.length < 4)
      ? h("p", { class: "hint", text: t("Część wartości ogranicza polityka bezpieczeństwa firmy.") }) : null,
    h("button", { class: "btn primary", text: t("Zapisz"), onclick: async () => {
      try {
        if (name.value.trim() !== o.name) await call("rename_vault", { name: name.value });
        await call("update_settings", { autoLockMinutes: +lock.value || 0, clipboardClearSeconds: +clip.value || 0 });
        if (sessionLock.checked !== sec.lock_on_session_lock) await call("set_lock_on_session_lock", { enabled: sessionLock.checked });
        if (!iconInfo.blocked && icons.checked !== iconInfo.enabled) { await call("set_site_icons", { enabled: icons.checked }); iconInfo.enabled = icons.checked; resetIcons(); }
        toast(t("Ustawienia zapisane"));
        onChanged?.();
        window.dispatchEvent(new Event("keystead-settings"));
      } catch (e) { toast(errorText(e), true); }
    } }));

  // kod odzyskiwania
  const recovery = h("div", { class: "card" }, h("h4", { text: t("Kod odzyskiwania") }));
  const paintRecovery = (has) => {
    fill(recovery, h("h4", { text: t("Kod odzyskiwania") }),
      h("p", { text: has
        ? t("Kod jest ustawiony. Pozwala otworzyć sejf, gdy zapomnisz hasła głównego. Nowy kod unieważnia poprzedni.")
        : t("Kod pozwala otworzyć sejf, gdy zapomnisz hasła głównego. Bez niego zapomniane hasło oznacza utratę danych.") }),
      h("div", { class: "input-row" },
        h("button", { class: "btn primary", text: has ? t("Utwórz nowy kod") : t("Utwórz kod odzyskiwania"), onclick: async () => {
          if (has && !(await confirmBox(t("Nowy kod odzyskiwania"), t("Poprzedni kod przestanie działać. Kontynuować?"), t("Utwórz nowy kod")))) return;
          try {
            const code = await busy(t("Tworzenie kodu…"), () => call("add_recovery_code"));
            await showRecoveryCode(code);
            paintRecovery(true);
          } catch (e) { alertBox(t("Nie udało się utworzyć kodu"), errorText(e)); }
        } }),
        has ? h("button", { class: "btn danger", text: t("Usuń kod"), onclick: async () => {
          if (await confirmBox(t("Usuń kod odzyskiwania"), t("Bez kodu zapomniane hasło główne oznacza utratę danych. Usunąć?"), t("Usuń kod"), true)) {
            await call("remove_recovery_code"); paintRecovery(false);
          }
        } }) : null),
      h("p", { class: "hint", text: t("Karta awaryjna to kartka A4 dla Ciebie i bliskich: gdzie jest sejf, co jest potrzebne do otwarcia i co zrobić po zapomnieniu hasła.") }),
      h("div", { class: "input-row" }, h("button", { class: "btn", text: t("🖨 Karta awaryjna (PDF)…"), onclick: () => emergencyCard({ onCode: () => paintRecovery(true) }) })));
  };
  paintRecovery(o.has_recovery_code);

  const security = h("div", {}, passwordCard(o, false, () => toast(t("Hasło główne zmienione"))), recovery, unlockCard(sec, o.plugins || [], () => openSettings(onChanged, { section: "security" })), await hotkeysCard(),
    o.org_key_id ? h("div", { class: "card" }, h("h4", { text: t("Odzyskiwanie przez firmę") }),
      h("p", { text: t("Administrator może otworzyć ten sejf kluczem firmy o odcisku {org_key_id}. Porównaj go z odciskiem w panelu administratora.", { org_key_id: o.org_key_id }) })) : null);

  const backup = h("div", { class: "card" }, h("h4", { text: t("Kopie zapasowe") }),
    h("p", { text: t("Zaszyfrowana kopia sejfu (to samo hasło główne) – automatycznie po każdej zmianie na pendrive, dysk sieciowy, do chmury albo na WebDAV.") }),
    h("div", { class: "row-btns" },
    h("button", { class: "btn", text: t("Ustaw kopie…"), onclick: () => { drawer.close(true); openBackups(); } }),
    h("button", { class: "btn", text: t("Zapisz kopię jednorazowo…"), onclick: async () => {
      const stamp = new Date().toISOString().slice(0, 10);
      const target = await pickSave(t("Zapisz kopię sejfu"), `${o.name} ${stamp}.vault`, VAULT_FILTER);
      if (!target) return;
      try { await busy(t("Zapisywanie kopii…"), () => call("export_encrypted_copy", { target })); toast(t("Kopia zapisana")); }
      catch (e) { alertBox(t("Nie udało się zapisać kopii"), errorText(e)); }
    } })));

  const importCard = h("div", { class: "card" }, h("h4", { text: t("Przenieś hasła z innego programu") }),
    h("p", { text: t("Bitwarden, 1Password, LastPass, Chrome, Edge, Firefox i KeePass.") }),
    h("button", { class: "btn", text: t("Importuj…"), onclick: () => { drawer.close(true); openImport(onChanged); } }));

  const about = h("div", {}, h("h4", { class: "section-title", text: t("O programie") }), await aboutView(),
    h("p", { class: "hint selectable", text: o.path ? t("Plik: {path}", { path: o.path }) : t("Sejf na serwerze firmy."), style: { overflowWrap: "anywhere" } }));

  add(body, general, security, pluginsCard(o, onChanged), backup, importCard, about);
  if (section === "security") security.scrollIntoView();
  if (section === "password") security.querySelector("input")?.focus();
}

// Windows Hello i YubiKey
// Globalne skróty klawiszowe (plik ~/.keystead/hotkeys.json, wspólny z wersją 2.x).
async function hotkeysCard() {
  let hk;
  try { hk = await call("hotkeys_get"); } catch { return null; } // nie-Windows
  const enabled = h("input", { type: "checkbox", checked: hk.prefs.enabled !== false });
  const status = h("p", { class: "hint" });
  const showStatus = (reg) => {
    const busy = [["search", "wyszukiwania"], ["autotype", t("Autotype")]].filter(([k]) => reg[k] === false).map(([, n]) => n);
    status.textContent = !enabled.checked ? t("Skróty są wyłączone.")
      : busy.length ? t("⚠️ Skrót {keys} jest zajęty przez inny program – wybierz inny.", { keys: busy.join(t(" i ")) }) : t("✓ Skróty działają.");
    status.className = "hint" + (busy.length && enabled.checked ? " warn-text" : "");
  };
  const field = (key, label, help) => {
    const input = h("input", { class: "input", value: hk.prefs[key] || "", spellcheck: false });
    return { input, el: h("label", { class: "field" }, h("span", { text: label }), input, h("span", { class: "hint", text: help })) };
  };
  const search = field("search", t("Szybkie wyszukiwanie"), t("Enter kopiuje hasło, Shift+Enter login, Ctrl+Enter kod 2FA."));
  const autotype = field("autotype", t("Autotype"), t("Wpisuje login i hasło w okno, w którym naciśniesz skrót."));
  showStatus(hk.registered || {});
  return h("div", { class: "card" }, h("h4", { text: t("Skróty klawiszowe") }),
    h("label", { class: "check" }, enabled, h("span", { text: t("Globalne skróty klawiszowe (działają w każdym programie)") })),
    h("div", { class: "two" }, search.el, autotype.el),
    status,
    h("button", { class: "btn", text: t("Zapisz skróty"), onclick: async () => {
      try {
        const reg = await call("hotkeys_set", { enabled: enabled.checked, search: search.input.value, autotypeKey: autotype.input.value });
        showStatus(reg);
        toast(t("Skróty zapisane"));
      } catch (e) { alertBox(t("Skróty klawiszowe"), t("Nieprawidłowy skrót: {error}", { error: errorText(e) })); }
    } }));
}

function unlockCard(sec, plugins, reopen) {
  const hello = sec.hello;
  let helloPart;
  if (hello.available === false) helloPart = h("p", { class: "hint", text: t("Windows Hello nie jest skonfigurowane na tym komputerze (Ustawienia Windows → Konta → Opcje logowania).") });
  else if (!hello.allowed) helloPart = h("p", { class: "hint", text: t("Polityka Twojej firmy nie pozwala na szybkie odblokowanie.") });
  else helloPart = h("div", { class: "input-row" },
    h("span", { class: "grow", text: hello.enrolled ? t("Włączone – hasło główne raz na {days} dni.", { days: hello.days }) : t("Odcisk palca, twarz lub PIN Windows zamiast hasła głównego.") }),
    h("button", { class: "btn" + (hello.enrolled ? "" : " primary"), text: hello.enrolled ? t("Wyłącz") : t("Włącz Windows Hello"), onclick: async () => {
      try {
        if (hello.enrolled) { await call("hello_disable"); toast(t("Szybkie odblokowanie wyłączone")); }
        else { await busy(t("Potwierdź w oknie Windows Hello…"), () => call("hello_enable")); toast(t("🔐 Windows Hello włączone")); }
        reopen();
      } catch (e) { alertBox(t("Windows Hello"), errorText(e)); }
    } }));

  const yk = sec.yubikey;
  const ykPart = h("div", { class: "input-row" },
    h("span", { class: "grow", text: yk.enabled ? t("Sejf otwiera hasło główne + ten YubiKey (slot 2, challenge-response).") : t("Drugi składnik: do otwarcia sejfu potrzebny będzie też YubiKey.") }),
    h("button", { class: "btn" + (yk.enabled ? " danger" : ""), text: yk.enabled ? t("Wyłącz YubiKey") : t("Zabezpiecz YubiKey"), onclick: async () => {
      if (!yk.enabled && !yk.recovery) return void alertBox(t("Klucz YubiKey"), t("Najpierw utwórz kod odzyskiwania.\n\nBez niego zgubiony lub zepsuty YubiKey oznaczałby utratę dostępu do sejfu."));
      if (!yk.enabled && !(await confirmBox(t("Klucz YubiKey"), t("Od teraz do otwarcia sejfu potrzebne będą hasło główne i ten YubiKey – na każdym komputerze, na którym używasz tego sejfu. Windows Hello nadal działa, ale też poprosi o YubiKey.\n\nPodłącz YubiKey (slot 2 ustawiony na challenge-response). Gdy klucz zacznie migać – dotknij go."), t("Dalej")))) return;
      const password = await promptBox(yk.enabled ? t("Wyłącz YubiKey") : t("Zabezpiecz YubiKey"), t("Wpisz hasło główne:"), { type: "password" });
      if (password === null) return;
      try {
        await busy(yk.enabled ? t("Zapisywanie…") : t("Dotknij YubiKey, gdy zacznie migać…"), () => call(yk.enabled ? "yubikey_disable" : "yubikey_enable", { password }));
        toast(yk.enabled ? t("YubiKey wyłączony – do otwarcia sejfu wystarczy hasło główne") : t("🔑 Sejf jest teraz zabezpieczony YubiKey"));
        reopen();
      } catch (e) { alertBox(t("Klucz YubiKey"), errorText(e)); }
    } }));

  return h("div", { class: "card" }, h("h4", { text: t("Szybkie odblokowanie") }),
    h("p", { class: "sub-h", text: t("Windows Hello") }), helloPart,
    // YubiKey to wtyczka – karta jest widoczna, gdy wtyczka jest włączona albo sejf już używa klucza
    plugins.includes("yubikey") || yk.enabled ? [h("p", { class: "sub-h", text: t("YubiKey") }), ykPart] : null);
}

function passwordCard(o, forced, done) {
  const current = h("input", { class: "input", type: "password", autocomplete: "off" });
  const p1 = h("input", { class: "input", type: "password", autocomplete: "new-password" });
  const p2 = h("input", { class: "input", type: "password", autocomplete: "new-password" });
  const bar = h("i");
  const hint = h("p", { class: "hint", text: t("Co najmniej 12 znaków i ocena „silne”.") });
  const error = h("div", { class: "error" });
  let keyfile = null;
  const kfLabel = h("span", { class: "hint" });
  let ok = false;
  p1.addEventListener("input", async () => {
    const r = await call("check_master_password", { password: p1.value });
    ok = r.ok;
    bar.style.width = p1.value ? `${(r.score + 1) * 20}%` : "0";
    bar.style.background = r.color;
    hint.textContent = p1.value ? t("{label} (~{entropy} bitów).", { label: tr(r.label), entropy: r.entropy }) + (r.ok ? "" : " " + tr(r.error || "")) : t("Co najmniej 12 znaków i ocena „silne”.");
  });
  const submit = async () => {
    if (!ok) return void (error.textContent = t("Nowe hasło jest za słabe."));
    if (p1.value !== p2.value) return void (error.textContent = t("Hasła się różnią."));
    try {
      await busy(t("Zmiana hasła…"), () => call("change_master_password", { current: forced ? null : current.value, newPassword: p1.value, keyfile }));
      current.value = p1.value = p2.value = "";
      error.textContent = "";
      done();
    } catch (e) { error.textContent = errorText(e); }
  };
  return h("div", { class: "card" },
    h("h4", { text: forced ? t("Nowe hasło główne") : t("Hasło główne") }),
    h("p", { text: forced ? t("Sejf otwarto kodem odzyskiwania. Ustaw nowe hasło – stare przestanie działać.") : t("Zmiana hasła głównego. Sejf w starym formacie zostanie przy okazji przeniesiony do nowego (z kodem odzyskiwania).") }),
    forced ? null : h("label", { class: "field" }, h("span", { text: t("Obecne hasło") }), current),
    h("label", { class: "field" }, h("span", { text: t("Nowe hasło") }), p1, h("div", { class: "strength" }, bar), hint),
    h("label", { class: "field" }, h("span", { text: t("Powtórz nowe hasło") }), p2),
    h("div", { style: { marginBottom: "12px" } }, h("button", { class: "link", text: t("Dodaj plik-klucz (opcjonalnie)"), onclick: async () => {
      keyfile = await pickFile(t("Wybierz plik-klucz"));
      kfLabel.textContent = keyfile ? ` ${keyfile.split(/[\\/]/).pop()}` : "";
    } }), kfLabel),
    error,
    h("button", { class: "btn primary", text: forced ? t("Ustaw hasło") : t("Zmień hasło"), onclick: submit }));
}

// ------------------------------------------------------------------ synchronizacja
export async function openSyncPanel(onChanged) {
  const body = h("div");
  openDrawer({ title: t("Synchronizacja z serwerem"), body, onClose: onChanged });
  const paint = async () => {
    let st;
    try { st = await call("sync_status"); } catch (e) { fill(body, h("p", { text: errorText(e) })); return; }
    clear(body);
    const company = st.branding?.company_name || t("Serwer firmy");
    add(body, h("div", { class: "card" }, h("h4", { text: company }),
      h("p", { style: { whiteSpace: "pre-line" }, text: [tr(st.message || ""), t("Wersja sejfu: v{version}", { version: st.version }) + (st.pending ? t(" (niewysłane zmiany)") : ""),
        st.last_sync ? t("Ostatnia synchronizacja: {formatDate}", { formatDate: formatDate(new Date(st.last_sync * 1000).toISOString()) }) : null,
        t("Urządzenie: {device}", { device: st.device || "?" }), t("Serwer: {url}", { url: st.url }) + (st.server_version ? ` (v${st.server_version})` : "")].filter(Boolean).join("\n") }),
      h("button", { class: "btn", text: t("Sprawdź teraz"), onclick: async () => {
        try { if (await call("sync_poll")) { toast(t("Pobrano zmiany z serwera")); onChanged?.(); } } catch (e) { toast(errorText(e), true); }
        paint();
      } })));
    if (st.state === "conflict" || st.state === "error") {
      add(body, h("div", { class: "card" }, h("h4", { text: t("Którą wersję zachować?") }),
        h("p", { text: t("Twoja wersja nadpisze serwer (jego wersja zostanie w historii). Wersja z serwera zastąpi zmiany z tego komputera.") }),
        h("div", { class: "input-row" },
          h("button", { class: "btn primary", text: t("Zachowaj moją wersję"), onclick: () => resolve(true) }),
          h("button", { class: "btn", text: t("Pobierz wersję z serwera"), onclick: () => resolve(false) }))));
    }
    const hist = h("div", { class: "fields" }, h("div", { class: "att" }, h("span", { class: "hint", text: t("Wczytywanie historii…") })));
    add(body, h("div", { class: "section-title", text: t("Historia wersji na serwerze") }), hist);
    try {
      const versions = await call("sync_history");
      clear(hist);
      for (const v of versions.slice(0, 50)) {
        add(hist, h("div", { class: "history-row" },
          h("span", { class: "when", text: formatDate(v.updated_at || v.created_at) }),
          h("span", { style: { flex: 1 }, text: t("v{version} · {updated_by}", { version: v.version, updated_by: v.updated_by || "?" }) }),
          v.version === st.version ? h("span", { class: "hint", text: t("bieżąca") }) :
            h("button", { class: "btn small ghost", text: t("Przywróć"), onclick: async () => {
              if (!(await confirmBox(t("Przywróć wersję"), t("Przywrócić v{version} jako nową, najnowszą wersję? Obecna zostanie w historii.", { version: v.version }), t("Przywróć")))) return;
              try { await busy(t("Przywracanie…"), () => call("sync_restore", { version: v.version })); toast(t("Przywrócono v{version}", { version: v.version })); onChanged?.(); paint(); }
              catch (e) { alertBox(t("Nie udało się przywrócić"), errorText(e)); }
            } })));
      }
      if (!versions.length) add(hist, h("div", { class: "att" }, h("span", { class: "hint", text: t("Brak historii.") })));
    } catch (e) { fill(hist, h("div", { class: "att" }, h("span", { class: "hint", text: errorText(e) }))); }
  };
  const resolve = async (keepLocal) => {
    try { await busy(t("Synchronizacja…"), () => call("sync_resolve", { keepLocal })); toast(keepLocal ? t("Twoja wersja wysłana na serwer") : t("Pobrano wersję z serwera")); onChanged?.(); paint(); }
    catch (e) { alertBox(t("Nie udało się"), errorText(e)); }
  };
  paint();
}
