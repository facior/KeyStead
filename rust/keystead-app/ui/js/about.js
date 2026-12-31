// „O programie”: wersja i zgodność z serwerem, autor, licencja (Ustawienia oraz link na ekranie logowania).
import { h } from "./dom.js";
import { call, openUrl, toast, errorText } from "./api.js";
import { openDrawer } from "./drawer.js";
import { t } from "./i18n.js";
import { updatesCard } from "./update.js";

const COMPATIBILITY = {
  ok: ["ok", "✅ Zgodna z aplikacją"],
  server_older: ["warn", "⚠️ Serwer ma starszą wersję – poproś administratora o aktualizację serwera"],
  app_older: ["warn", "⚠️ Serwer jest nowszy – zaktualizuj aplikację"],
  unknown: ["muted", "serwer nie podał wersji (starsza wersja serwera)"],
};

const rows = (list) => h("dl", { class: "about-rows" }, list.flatMap(([k, v]) => [h("dt", { text: k }), h("dd", { class: "selectable", text: v })]));
const link = (text, url) => h("button", { class: "btn small", text: `${text} ↗`, onclick: () => openUrl(url) });
const openFile = (kind) => call("open_about_file", { kind }).catch((e) => toast(errorText(e), true));

export async function aboutView() {
  const a = await call("about_info");
  const program = [[t("System"), a.system]];
  const server = a.server_url ? [[t("Serwer"), a.server_url], [t("Wersja serwera"), a.server_version || "—"]] : [];
  const [kind, text] = COMPATIBILITY[a.compatibility] || [];
  return h("div", { class: "about" },
    h("div", { class: "card about-head" },
      h("div", { class: "about-brand" }, h("img", { src: "logo.png", alt: "" }),
        h("div", {}, h("h3", { text: a.name }), h("p", { class: "accent", text: t("Wersja {version}", { version: a.version }) }))),
      h("p", { text: t("Menedżer haseł z szyfrowaniem end-to-end: sejf szyfrowany jest na tym komputerze (AES-256-GCM, klucz z hasła głównego – Argon2id). Serwer firmy przechowuje wyłącznie zaszyfrowane dane i nie zna Twoich haseł.") }),
      server.length ? rows(server) : null,
      text ? h("p", { class: `about-compat ${kind}`, text: t(text) }) : null,
      rows(program),
      h("p", { class: "hint", text: t("Ta wersja współpracuje z KeyStead Server {line}.x i nowszym z tej samej linii. Ostatnia liczba wersji oznacza poprawki.", { line: a.server_line }) }),
      h("div", { class: "row-btns" }, link(t("Wydania aplikacji"), a.releases_url), link(t("Serwer"), a.server_repo_url))),
    updatesCard(),
    h("div", { class: "card" }, h("h4", { text: t("👤 O autorze") }),
      rows([[t("Autor"), a.author], [t("Rola"), t("twórca i programista KeyStead Manager i KeyStead Server")]]),
      h("div", { class: "row-btns" }, link("GitHub: " + a.author_github.replace("https://", ""), a.author_github))),
    h("div", { class: "card" }, h("h4", { text: t("📜 Licencja") }),
      h("p", { class: "strong", text: t("© 2026 {author}. Wszelkie prawa zastrzeżone.", { author: a.author }) }),
      h("p", { class: "hint", text: t("Oprogramowanie jest chronione prawem autorskim. Korzystanie, kopiowanie, modyfikowanie i rozpowszechnianie jest dozwolone wyłącznie na podstawie zgody autora lub odrębnej umowy licencyjnej.") }),
      a.has_license || a.has_notices ? h("div", { class: "row-btns" },
        a.has_license ? h("button", { class: "btn small", text: t("Pełna treść licencji"), onclick: () => openFile("license") }) : null,
        a.has_notices ? h("button", { class: "btn small", text: t("Licencje użytych bibliotek"), onclick: () => openFile("notices") }) : null) : null));
}

/** Okienko „O programie” (np. z ekranu logowania, gdzie nie ma Ustawień). */
export async function openAbout() {
  openDrawer({ title: t("O programie – {app}", { app: "KeyStead Manager" }), body: await aboutView() });
}
