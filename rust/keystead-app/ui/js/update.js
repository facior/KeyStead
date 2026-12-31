// Aktualizacje aplikacji: pasek „Dostępna nowa wersja” nad oknem i ręczne sprawdzanie z „O programie”.
// Pasek pojawia się tylko dla wydania z poprawnym podpisem wydawcy (sprawdza to aplikacja, nie strona).
import { h } from "./dom.js";
import { call, on, openUrl, toast, errorText, alertBox, confirmBox } from "./api.js";
import { t } from "./i18n.js";

let dismissed = null; // wersja odłożona przyciskiem „Później” (do ponownego uruchomienia)
let canInstall = false;

const bar = () => document.getElementById("update-bar");

function hideBar() {
  bar()?.replaceChildren();
  document.body.classList.remove("has-update");
}

export function showUpdateBar(release, { force = false } = {}) {
  const el = bar();
  if (!el || !release || (!force && dismissed === release.version)) return;
  const action = h("button", { class: "btn primary small" });
  const later = h("button", { class: "btn small", text: t("Później"), onclick: () => { dismissed = release.version; hideBar(); } });
  const setIdle = (label) => {
    action.disabled = false;
    later.disabled = false;
    action.textContent = label;
  };
  if (canInstall) {
    setIdle(t("Zaktualizuj teraz"));
    action.onclick = () => install(release, action, later, setIdle);
  } else {
    setIdle(t("Pobierz"));
    action.onclick = () => openUrl(release.page_url);
  }
  el.replaceChildren(h("div", { class: "update-bar", role: "status" },
    h("span", { class: "update-text", text: t("⬆️  Dostępna nowa wersja KeyStead Manager {version} (masz {current})", { version: release.version, current: release.current }) }),
    release.page_url ? h("button", { class: "btn ghost small", text: t("Co nowego?"), onclick: () => openUrl(release.page_url) }) : null,
    action, later));
  document.body.classList.add("has-update");
}

async function install(release, action, later, setIdle) {
  const yes = await confirmBox(t("Aktualizacja"),
    t("Pobrać i zainstalować wersję {version}?\n\nAplikacja zamknie się na czas instalacji i uruchomi ponownie. Sejf trzeba będzie odblokować hasłem głównym.", { version: release.version }),
    t("Zaktualizuj teraz"));
  if (!yes) return;
  action.disabled = true;
  later.disabled = true;
  action.textContent = t("Pobieranie...");
  const off = on("app-update-progress", (p) => {
    if (p.stage === "waiting") action.textContent = t("Kończę wysyłanie zmian…");
    else if (p.total) action.textContent = t("Pobieranie {pct}", { pct: `${Math.floor((p.done * 100) / p.total)}%` });
    else action.textContent = t("Pobieranie {pct}", { pct: `${Math.floor(p.done / 1048576)} MB` });
  });
  try {
    await call("install_app_update"); // po sukcesie aplikacja się zamyka, instalator uruchomi ją ponownie
  } catch (e) {
    setIdle(t("Spróbuj ponownie"));
    await alertBox(t("Aktualizacja"), errorText(e));
  } finally {
    (await off)?.();
  }
}

/** Start okna głównego: pasek dla wydania już znalezionego w tle i nasłuch na kolejne. */
export async function initUpdates() {
  const state = call("update_state").catch(() => null);
  on("app-update", async (release) => { await state; showUpdateBar(release); });
  const s = await state;
  canInstall = !!s?.can_install;
  if (s?.release) showUpdateBar(s.release);
}

/** Karta „Aktualizacje” w „O programie”. */
export function updatesCard() {
  const status = h("p", { class: "hint", text: t("Aplikacja sprawdza dostępność nowej wersji co 12 godzin. Instaluje tylko wydania podpisane kluczem wydawcy.") });
  const btn = h("button", { class: "btn small", text: t("Sprawdź aktualizacje") });
  btn.onclick = async () => {
    btn.disabled = true;
    btn.textContent = t("Sprawdzanie…");
    try {
      const release = await call("check_app_update");
      if (release) {
        status.textContent = t("Dostępna jest wersja {version}.", { version: release.version });
        showUpdateBar(release, { force: true });
      } else {
        status.textContent = t("Masz najnowszą wersję.");
      }
    } catch (e) {
      toast(errorText(e), true);
    } finally {
      btn.disabled = false;
      btn.textContent = t("Sprawdź aktualizacje");
    }
  };
  return h("div", { class: "card" }, h("h4", { text: t("⬆️ Aktualizacje") }), status, h("div", { class: "row-btns" }, btn));
}
