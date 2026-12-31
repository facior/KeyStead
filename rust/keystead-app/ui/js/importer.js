// Import z innych menedżerów haseł (Bitwarden, 1Password, LastPass, przeglądarki, KeePass)
// oraz porządkowanie loginów „strona.pl, jan” w już zapisanych wpisach.
import { h, add, fill } from "./dom.js";
import { call, toast, errorText, confirmBox, modal, pickFile } from "./api.js";
import { openDrawer } from "./drawer.js";
import { t, tn, tr } from "./i18n.js";

const AUTO = "";
const STRATEGIES = [
  ["skip", t("Pomiń wpisy, które już są w sejfie")],
  ["update", t("Zaktualizuj istniejące wpisy")],
  ["add_all", t("Dodaj wszystkie jako nowe")],
];

export async function openImport(onChanged) {
  const formats = await call("import_formats");
  const body = h("div", { class: "import" });
  const drawer = openDrawer({ title: t("Przenieś hasła z innego programu"), body, onClose: onChanged });
  let changed = false;

  const source = h("select", { class: "input" },
    h("option", { value: AUTO, text: t("Rozpoznaj automatycznie") }), formats.map((f) => h("option", { value: f, text: f })));
  const file = h("input", { class: "input grow", placeholder: t("Ścieżka do pliku eksportu") });
  const password = h("input", { class: "input", type: "password", placeholder: t("Hasło bazy KeePass"), autocomplete: "off" });
  const keyfile = h("input", { class: "input grow", placeholder: t("Plik klucza KeePass (opcjonalnie)") });
  const kdbxPart = h("div", { class: "kdbx-part", hidden: true },
    h("label", { class: "field" }, h("span", { text: t("Hasło bazy") }), password),
    h("label", { class: "field" }, h("span", { text: t("Plik klucza") }),
      h("div", { class: "input-row" }, keyfile, h("button", { class: "btn small", text: t("Wybierz…"), onclick: async () => {
        const p = await pickFile(t("Plik klucza KeePass"));
        if (p) keyfile.value = p;
      } }))));
  const strategy = h("select", { class: "input" }, STRATEGIES.map(([v, t]) => h("option", { value: v, text: t })));
  const result = h("div", { class: "import-result", "aria-live": "polite" });
  const importBtn = h("button", { class: "btn primary", text: t("Importuj"), hidden: true, onclick: () => apply() });
  const analyzeBtn = h("button", { class: "btn primary", text: t("Sprawdź plik"), onclick: () => analyze() });

  let lastPath = "";
  const onFile = async () => {
    const path = file.value.trim();
    if (path === lastPath) return;
    lastPath = path;
    kdbxPart.hidden = !/\.kdbx$/i.test(path);
    importBtn.hidden = true;
    fill(result);
    if (!path) return;
    const detected = await call("import_detect", { path }).catch(() => null);
    source.value = detected || AUTO;
  };
  file.addEventListener("change", onFile);
  file.addEventListener("keydown", async (e) => {
    if (e.key !== "Enter") return;
    await onFile();
    if (kdbxPart.hidden) analyze(); else password.focus();
  });
  password.addEventListener("keydown", (e) => { if (e.key === "Enter") analyze(); });

  async function analyze() {
    if (!file.value.trim()) { file.focus(); return; }
    analyzeBtn.disabled = true;
    importBtn.hidden = true;
    fill(result, h("p", { class: "hint", text: /\.kdbx$/i.test(file.value) ? t("Otwieranie bazy KeePass…") : t("Odczytywanie pliku…") }));
    try {
      const r = await call("import_analyze", {
        path: file.value.trim(), importer: source.value || null, password: password.value || null, keyfile: keyfile.value.trim() || null,
      });
      renderSummary(r);
      importBtn.hidden = r.count === 0;
      if (r.count) importBtn.textContent = tn(r.count, "Importuj {n} wpis", "Importuj {n} wpisy", "Importuj {n} wpisów");
    } catch (e) {
      fill(result, h("p", { class: "error", text: errorText(e) }));
    } finally {
      analyzeBtn.disabled = false;
    }
  }

  function renderSummary(r) {
    if (!r.count) {
      fill(result, h("p", { class: "error", text: r.errors.length ? r.errors.join("\n") : t("W pliku nie ma żadnych wpisów.") }));
      return;
    }
    const shown = r.preview.slice(0, 8);
    fill(result,
      h("p", { class: "ok", text: `${r.format}: ${tn(r.count, "{n} wpis", "{n} wpisy", "{n} wpisów")}` }),
      r.categories.length ? h("p", { class: "hint", text: t("Kategorie: ") + r.categories.slice(0, 8).join(", ") + (r.categories.length > 8 ? "…" : "") }) : null,
      r.errors.length ? h("p", { class: "warn", text: r.errors.slice(0, 5).join("\n") }) : null,
      h("ul", { class: "import-preview" }, shown.map((i) => h("li", {},
        h("span", { class: "t", text: i.title }),
        h("span", { class: "u", text: i.username || i.url || "" }),
        h("span", { class: "f", text: [i.has_password ? t("hasło") : "", i.has_totp ? "2FA" : ""].filter(Boolean).join(" · ") })))),
      r.count > shown.length ? h("p", { class: "hint", text: tn(r.count - shown.length, "…i {n} kolejny", "…i {n} kolejne", "…i {n} kolejnych") }) : null);
  }

  async function apply() {
    importBtn.disabled = true;
    try {
      const s = await call("import_apply", { strategy: strategy.value });
      changed = true;
      importBtn.hidden = true;
      const parts = [`Dodano: ${s.added}`];
      if (s.updated) parts.push(t("zaktualizowano: {updated}", { updated: s.updated }));
      if (s.skipped) parts.push(t("pominięto istniejące: {skipped}", { skipped: s.skipped }));
      fill(result, h("p", { class: "ok", text: t("Import zakończony. ") + parts.join(", ") + "." }));
      onChanged?.();
      if (s.plaintext) await offerDelete(s.plaintext);
      await renderTidy();
    } catch (e) {
      fill(result, h("p", { class: "error", text: errorText(e) }));
    } finally {
      importBtn.disabled = false;
    }
  }

  async function offerDelete(name) {
    const yes = await confirmBox(t("Usunąć plik eksportu?"),
      t("Plik {name} zawiera wszystkie hasła bez szyfrowania. Każdy, kto go skopiuje, pozna Twoje hasła.\n\n", { name })
      + t("KeyStead nadpisze go losowymi danymi i usunie. Na dyskach SSD i w folderach w chmurze mogą zostać kopie – sprawdź też Kosz."),
      t("Usuń plik"), true);
    if (!yes) return;
    try {
      await call("import_delete_source");
      file.value = "";
      lastPath = "";
      source.value = AUTO;
      toast(t("Plik eksportu usunięty"));
    } catch (e) {
      toast(errorText(e), true);
    }
  }

  const tidyCard = h("div");
  async function renderTidy() {
    const changes = await call("tidy_preview").catch(() => []);
    if (!changes.length) { fill(tidyCard); return; }
    const n = changes.length;
    fill(tidyCard, h("div", { class: "card" },
      h("h4", { text: t("Porządkowanie wpisów") }),
      h("p", { text: tn(n, "{n} wpis ma w loginie nazwę strony (np. „fotka.com, jan”) albo tytuł „--”. ", "{n} wpisy mają w loginie nazwę strony (np. „fotka.com, jan”) albo tytuł „--”. ", "{n} wpisów ma w loginie nazwę strony (np. „fotka.com, jan”) albo tytuł „--”. ")
        + t("Login zostanie skrócony do samej nazwy użytkownika, a tytuł zastąpiony adresem strony.") }),
      h("button", { class: "btn", text: tn(n, "Popraw {n} wpis", "Popraw {n} wpisy", "Popraw {n} wpisów"), onclick: async () => {
        const list = h("ul", { class: "import-preview" }, changes.slice(0, 6).map((c) => h("li", {},
          h("span", { class: "t", text: `${c.before[0]} / ${c.before[1]}` }), h("span", { class: "u", text: `→ ${c.after[0]} / ${c.after[1]}` }))));
        const more = n > 6 ? h("p", { class: "hint", text: tn(n - 6, "…i {n} inny", "…i {n} inne", "…i {n} innych") }) : null;
        const ok = await modal({ title: t("Porządkowanie wpisów"), body: h("div", {}, list, more),
          buttons: [{ label: t("Anuluj"), value: false }, { label: tn(n, "Popraw {n} wpis", "Popraw {n} wpisy", "Popraw {n} wpisów"), value: true, kind: "primary" }] });
        if (ok !== true) return;
        try {
          const count = await call("tidy_apply");
          changed = true;
          toast(tn(count, "Poprawiono {n} wpis", "Poprawiono {n} wpisy", "Poprawiono {n} wpisów"));
          onChanged?.();
          renderTidy();
        } catch (e) { toast(errorText(e), true); }
      } })));
  }

  add(body,
    h("div", { class: "card" },
      h("p", { text: t("Wyeksportuj hasła z poprzedniego programu i wskaż plik. Obsługiwane: Bitwarden, 1Password, LastPass, ")
        + t("Chrome, Edge, Firefox i KeePass (także zaszyfrowana baza .kdbx).") }),
      h("label", { class: "field" }, h("span", { text: t("Plik eksportu") }),
        h("div", { class: "input-row" }, file, h("button", { class: "btn small", text: t("Wybierz…"), onclick: async () => {
          const p = await pickFile(t("Plik z hasłami"), [
            { name: t("Eksport haseł"), extensions: ["csv", "json", "xml", "kdbx", "1pux", "zip"] },
            { name: "Wszystkie pliki", extensions: ["*"] }]);
          if (p) { file.value = p; await onFile(); }
        } }))),
      h("label", { class: "field" }, h("span", { text: t("Program") }), source),
      kdbxPart,
      h("label", { class: "field" }, h("span", { text: t("Gdy wpis już jest w sejfie (ten sam tytuł, login i adres)") }), strategy),
      h("div", { class: "row" }, analyzeBtn, importBtn),
      result),
    tidyCard);
  renderTidy();
  file.focus();
  return drawer;
}
