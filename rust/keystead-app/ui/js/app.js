// Start aplikacji: logowanie ⇄ sejf, automatyczna blokada, skróty klawiszowe, synchronizacja w tle.
import { call, on, toast, errorText, alertBox, confirmBox } from "./api.js";
import { showLogin } from "./login.js";
import { showMain, refreshAll, mainShortcuts, setAuditBadge } from "./main.js";
import { closeDrawer } from "./drawer.js";
import { openSettings } from "./settings.js";
import { showOnboarding } from "./onboarding.js";
import { openImport } from "./importer.js";
import { initUpdates } from "./update.js";
import { t, tn, tr } from "./i18n.js";

const root = document.getElementById("root");
let unlocked = false;
let lastActivity = Date.now();
on("user-activity", () => { lastActivity = Date.now(); });
let autoLockMinutes = 5;
let pollTimer = null;
let watchTimer = null;
const WATCH_INTERVAL = 3 * 3600 * 1000;
const declinedOrgKeys = new Set(); // odrzucone w tej sesji zmiany klucza firmy (nie pytamy co 30 s)

async function goLogin() {
  unlocked = false;
  clearInterval(pollTimer);
  clearInterval(watchTimer);
  closeDrawer(true);
  document.querySelectorAll(".modal-wrap").forEach((m) => m.remove());
  await showLogin(root, goMain);
}

async function goMain(opts = {}) {
  unlocked = true;
  lastActivity = Date.now();
  await showMain(root, { onLock: lock, ...opts });
  const info = await loadSettings();
  const o = await call("vault_overview");
  clearInterval(pollTimer);
  if (o.server) {
    pollTimer = setInterval(poll, 30_000);
    orgSync();
    setTimeout(() => unlocked && call("security_report_tick").catch(() => {}), 4000);
  }
  clearInterval(watchTimer);
  watchTimer = setInterval(() => watchTick(false), WATCH_INTERVAL);
  if (info?.master_too_weak && !o.needs_new_password) {
    await alertBox(t("Wymagana zmiana hasła głównego"),
      t("Polityka bezpieczeństwa firmy wymaga hasła głównego o sile co najmniej: „{min_score_label}”.\n\nTwoje obecne hasło jest słabsze – ustaw nowe w panelu, który za chwilę się otworzy.", { min_score_label: info.min_score_label }));
    openSettings(refreshAll, { section: "password" });
    return;
  }
  if (o.needs_new_password) return;
  // pytania po kolei, nie jedno na drugim
  setTimeout(async () => {
    if (opts.method) await offerQuickUnlock(opts.method);
    await watchTick(true);
  }, 1200);
}

async function loadSettings() {
  try {
    const info = await call("security_info");
    autoLockMinutes = Number(info.auto_lock) || 0;
    return info;
  } catch { return null; /* zablokowany */ }
}

// Po odblokowaniu: propozycja Windows Hello albo odnowienie okresu ważności po wpisaniu hasła.
async function offerQuickUnlock(method) {
  if (!unlocked) return;
  let r;
  try { r = await call("hello_after_unlock", { method }); } catch (e) { return void toast(t("🔐 Windows Hello: {error}", { error: errorText(e) }), true); }
  if (r === "renewed") return void toast(t("🔐 Szybkie odblokowanie odnowione"));
  if (r !== "offer" || !unlocked) return;
  const info = await call("security_info");
  const yes = await confirmBox(t("Windows Hello"),
    t("Odblokowywać ten sejf odciskiem palca, twarzą lub PIN-em Windows (Windows Hello)?\n\nHasło główne będzie potrzebne raz na {days} dni – żeby go nie zapomnieć. Dane szybkiego odblokowania są chronione modułem bezpieczeństwa tego komputera.\n\nMożesz to zmienić w Ustawieniach.", { days: info.hello.days }), t("Włącz"));
  try {
    if (yes) { await call("hello_enable"); toast(t("🔐 Windows Hello włączone")); }
    else await call("hello_disable");
  } catch (e) { toast(t("🔐 Windows Hello: {error}", { error: errorText(e) }), true); }
}

// Monitor haseł w tle: plakietka „Audyt” i powiadomienie o NOWYCH wyciekach (zgoda pytana raz).
async function watchTick(ask) {
  if (!unlocked) return;
  try {
    let r = await call("watch_tick", { ask });
    if (r?.ask_consent) {
      const agreed = await confirmBox(t("Monitorowanie wycieków"),
        t("Sprawdzać automatycznie raz dziennie, czy Twoje hasła nie pojawiły się w nowych wyciekach danych?\n\nHasła nie opuszczają komputera – do usługi Have I Been Pwned trafia tylko początek (5 znaków) ich skrótu SHA-1. O nowym wycieku dowiesz się od razu.\n\nMożna to zmienić w Audycie."),
        t("Sprawdzaj"));
      await call("set_breach_consent", { agreed: !!agreed });
      r = await call("watch_tick", { ask: false });
    }
    if (!r || !unlocked) return;
    setAuditBadge(r.count, r.breached);
    if (r.new?.length) {
      const names = r.new.slice(0, 3).map((s) => `„${s}”`).join(", ");
      const more = r.new.length > 3 ? tn(r.new.length - 3, " i {n} inny", " i {n} inne", " i {n} innych") : "";
      toast(t("🚨 Nowy wyciek: {names}{more} – zmień te hasła (Audyt)", { names, more }), true);
    }
  } catch (e) { console.warn(errorText(e)); }
}

// Klucz odzyskiwania firmy z polityki serwera (zmiana klucza wymaga decyzji użytkownika).
let orgBusy = false;
async function orgSync() {
  if (!unlocked || orgBusy) return;
  orgBusy = true;
  try {
    const r = await call("org_sync");
    if (r?.removed) toast(t("🏢 Firma wyłączyła odzyskiwanie dostępu"));
    else if (r?.added) alertBox(t("Odzyskiwanie dostępu przez firmę"),
      t("Twoja firma włączyła odzyskiwanie dostępu: jeśli zapomnisz hasła głównego, administrator będzie mógł przywrócić Ci dostęp do sejfu.\n\nOdcisk klucza firmy: {key_id}", { key_id: r.key_id }));
    else if (r?.confirm && !declinedOrgKeys.has(r.confirm.new)) {
      const ok = await confirmBox(t("⚠️ Klucz odzyskiwania firmy się zmienił"),
        t("Serwer przekazał NOWY klucz odzyskiwania dostępu.\n\nDotychczasowy: {old}\nNowy: {p}\n\nZaakceptuj tylko, jeśli administrator potwierdził wymianę klucza (porównaj odcisk w panelu). Nowy klucz pozwoli administratorowi przywrócić Ci dostęp do sejfu.", { old: r.confirm.old, p: r.confirm.new }),
        t("Akceptuj nowy klucz"), true);
      if (ok) await call("org_key_accept", { key: r.confirm.key });
      else declinedOrgKeys.add(r.confirm.new);
    }
  } catch (e) { console.warn(errorText(e)); }
  finally { orgBusy = false; }
}

on("sync-status", (st) => { if (st.state === "synced") orgSync(); loadSettings(); });
on("yubikey-touch", () => toast(t("🔑 Dotknij YubiKey…")));
on("toast", (m) => (typeof m === "string" ? toast(tr(m)) : toast(tr(m.text), !!m.bad)));
on("locked", (reason) => {
  if (!unlocked) return;
  unlocked = false;
  goLogin();
  toast(reason === "session" ? t("Sejf zablokowany razem z komputerem") : t("Sejf zablokowany po uśpieniu komputera"));
});

async function poll() {
  if (!unlocked || document.querySelector(".drawer")) return; // nie podmieniamy sejfu pod otwartym formularzem
  try {
    if (await call("sync_poll")) { toast(t("Pobrano zmiany z innego urządzenia")); refreshAll(); }
  } catch (e) { console.warn(errorText(e)); }
}

async function lock() {
  if (!unlocked) return;
  unlocked = false;
  try { await call("lock"); } catch (e) { toast(errorText(e), true); }
  goLogin();
}

for (const ev of ["mousemove", "keydown", "mousedown", "wheel"]) {
  window.addEventListener(ev, () => { lastActivity = Date.now(); }, { passive: true, capture: true });
}
setInterval(() => {
  if (unlocked && autoLockMinutes > 0 && Date.now() - lastActivity > autoLockMinutes * 60_000) lock();
}, 5000);
window.addEventListener("keystead-settings", loadSettings);

document.addEventListener("keydown", (e) => {
  if (!unlocked) return;
  if (e.ctrlKey && e.key.toLowerCase() === "l") { e.preventDefault(); lock(); return; }
  mainShortcuts(e);
});
// brak menu kontekstowego przeglądarki (Odśwież, Zbadaj) poza polami tekstowymi
document.addEventListener("contextmenu", (e) => {
  if (!e.target.closest("input, textarea, .selectable")) e.preventDefault();
});

(async () => {
  initUpdates();
  const info = await call("app_info");
  if (info.unlocked) return goMain();
  const first = await call("onboarding_state").catch(() => null);
  if (!first?.show) return goLogin();
  showOnboarding(root, {
    onFinish: async ({ importNow }) => { await goMain(); if (importNow) openImport(refreshAll); },
    onSkip: goLogin,
  });
})();
