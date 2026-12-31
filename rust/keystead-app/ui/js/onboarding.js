// Kreator pierwszego uruchomienia: powitanie → nowy sejf → ochrona (kod odzyskiwania, kopia, blokada) → gotowe.
// Pokazywany tylko przy naprawdę pierwszym starcie (onboarding_state); znacznik jest wspólny z wersją 2.x.
import { h, add, fill } from "./dom.js";
import { call, busy, errorText, pickSave, pickFolder, VAULT_FILTER, confirmBox, toast } from "./api.js";
import { newPasswordFields } from "./login.js";
import { showRecoveryCode } from "./card.js";
import { languagePicker } from "./language.js";
import { t } from "./i18n.js";

const STEPS = ["Powitanie", "Twój sejf", "Ochrona", "Gotowe"];

/**
 * `onFinish({ importNow })` – sejf jest otwarty, pokaż widok główny;
 * `onSkip()` – użytkownik ma już sejf (plik albo serwer), pokaż logowanie.
 */
export async function showOnboarding(root, { onFinish, onSkip }) {
  const defaults = await call("onboarding_state");
  const st = { step: 0, mode: "new", recovery: false };
  const steps = h("ol", { class: "ob-steps" });
  const main = h("section", { class: "login-main ob-main" });
  fill(root, h("div", { class: "login onboarding" },
    h("aside", { class: "login-side" },
      h("div", { class: "brand" }, h("img", { src: "logo.png", alt: "" }), "KeyStead Manager"),
      steps,
      h("div", { class: "foot", text: t("Ten przewodnik pojawia się tylko przy pierwszym uruchomieniu.") })),
    main,
    h("div", { class: "login-lang" }, languagePicker("input small"))));

  const go = (n) => {
    st.step = n;
    fill(steps, STEPS.map((name, i) => h("li", { class: i === n ? "now" : i < n ? "done" : "", "aria-current": i === n ? "step" : null },
      h("span", { class: "n", text: i < n ? "✓" : String(i + 1) }), h("span", { text: t(name) }))));
    fill(main);
    [welcome, vaultStep, protectStep, doneStep][n]();
    main.scrollTop = 0;
  };

  const nav = (...buttons) => h("div", { class: "ob-nav" }, buttons);
  const back = (n) => h("button", { class: "btn", text: t("Wstecz"), onclick: () => go(n) });

  // 1. Powitanie i wybór drogi
  function welcome() {
    const option = (value, title, text) => h("label", { class: "ob-choice" + (st.mode === value ? " active" : "") },
      h("input", { type: "radio", name: "ob-mode", value, checked: st.mode === value, onchange: () => { st.mode = value; go(0); } }),
      h("div", {}, h("b", { text: title }), h("p", { class: "hint", text })));
    add(main,
      h("h2", { text: t("Witaj w KeyStead Manager") }),
      h("p", { class: "sub", text: t("Hasła trzymasz w zaszyfrowanym sejfie na tym komputerze. Otwiera go tylko Twoje hasło główne – nie zna go nikt inny, także serwer firmy ani twórca programu.") }),
      h("ul", { class: "ob-points" },
        h("li", { text: t("🔐 Szyfrowanie na Twoim komputerze: Argon2id i AES-256-GCM.") }),
        h("li", { text: t("🚨 Sprawdzanie wycieków bez wysyłania haseł (Have I Been Pwned, k-anonimowość).") }),
        h("li", { text: t("☁️ Zaszyfrowane kopie na pendrive, dysk sieciowy albo do chmury.") })),
      h("h4", { class: "section-title", text: t("Jak chcesz zacząć?") }),
      option("new", t("Utwórz nowy sejf"), t("Zalecane na start. Ustawisz hasło główne i kod odzyskiwania.")),
      option("import", t("Przenoszę hasła z innego programu"), t("Utworzysz sejf, a potem zaimportujesz hasła z Bitwarden, 1Password, LastPass, KeePass albo przeglądarki.")),
      option("existing", t("Mam już sejf"), t("Otwórz plik sejfu albo połącz się z serwerem firmy.")),
      nav(h("span"), h("button", { class: "btn primary", text: t("Dalej"), onclick: async () => {
        if (st.mode !== "existing") return go(1);
        await call("onboarding_done");
        onSkip();
      } })));
    main.querySelector("input:checked")?.focus();
  }

  // 2. Nowy sejf: nazwa, plik, hasło główne
  function vaultStep() {
    const name = h("input", { class: "input", value: st.name ?? t("Mój sejf") });
    let path = st.path || defaults.vault_path;
    const pathInput = h("input", { class: "input", readOnly: true, value: path });
    const choose = async () => {
      const p = await pickSave(t("Zapisz nowy sejf"), path, VAULT_FILTER);
      if (p) { path = p.toLowerCase().endsWith(".vault") ? p : p + ".vault"; pathInput.value = path; st.path = path; }
    };
    add(main, h("h2", { text: t("Twój sejf") }),
      h("p", { class: "sub", text: t("Hasło główne to jedyny klucz do sejfu. Nikt – także KeyStead – nie może go przypomnieć ani zresetować, dlatego w następnym kroku utworzysz kod odzyskiwania.") }),
      h("label", { class: "field" }, h("span", { text: t("Nazwa sejfu") }), name),
      h("label", { class: "field" }, h("span", { text: t("Plik sejfu") }), h("div", { class: "input-row" }, pathInput, h("button", { class: "btn", text: t("Zmień…"), onclick: choose }))));
    const fields = newPasswordFields(main);
    const suggest = h("button", { class: "link", type: "button", text: t("🎲 Podpowiedz hasło ze słów"), onclick: async () => {
      try {
        const opts = await call("generator_options");
        const r = await call("generate_password", { options: { ...opts, mode: "passphrase", words: Math.max(opts.words || 0, 5) } });
        fields.set(r.password);
        toast(t("Przepisz to hasło na kartkę albo zapamiętaj – potem już go nie zobaczysz."));
      } catch (e) { toast(errorText(e), true); }
    } });
    const error = h("div", { class: "error", role: "alert" });
    const create = async () => {
      const problem = fields.validate();
      if (problem) return void (error.textContent = problem);
      if (await call("vault_file_exists", { path }) && !(await confirmBox(t("Plik już istnieje"),
        t("Plik {path} już istnieje.\n\nNadpisanie go NIEODWRACALNIE usunie zapisany w nim sejf. Kontynuować?", { path }), t("Nadpisz"), true))) return;
      error.textContent = "";
      try {
        await busy(t("Tworzenie sejfu…"), () => call("create_vault", { path, password: fields.value(), keyfile: null, name: name.value }));
        go(2);
      } catch (e) { error.textContent = errorText(e); }
    };
    fields.onEnter(create);
    name.addEventListener("input", () => { st.name = name.value; });
    add(main, h("div", { style: { margin: "-6px 0 12px" } }, suggest), error,
      nav(back(0), h("button", { class: "btn primary", text: t("Utwórz sejf"), onclick: create })));
    name.focus();
  }

  // 3. Ochrona: kod odzyskiwania, kopia zapasowa, blokada
  async function protectStep() {
    const sec = await call("security_info");
    const codeBtn = h("button", { class: "btn primary", text: t("Utwórz kod odzyskiwania") });
    const codeState = h("p", { class: "hint" });
    const paintCode = () => {
      codeBtn.hidden = st.recovery;
      codeState.textContent = st.recovery ? t("✓ Kod odzyskiwania utworzony.") : t("Bez kodu zapomniane hasło główne oznacza utratę wszystkich haseł.");
      codeState.className = st.recovery ? "ok-text" : "hint warn-text";
    };
    codeBtn.onclick = async () => {
      try {
        const code = await busy(t("Tworzenie kodu…"), () => call("add_recovery_code"));
        await showRecoveryCode(code);
        st.recovery = true; paintCode();
      } catch (e) { toast(errorText(e), true); }
    };
    paintCode();

    const backupOn = h("input", { type: "checkbox", checked: true });
    const folder = h("input", { class: "input", value: defaults.backup_dir });
    const pick = async () => { const d = await pickFolder(t("Wybierz folder na kopie zapasowe")); if (d) folder.value = d; };
    const lock = h("select", { class: "input" }, sec.lock_choices.map((m) =>
      h("option", { value: m, text: m ? t("{m} min", { m }) : t("Nigdy"), selected: m === sec.auto_lock })));
    const error = h("div", { class: "error", role: "alert" });

    add(main, h("h2", { text: t("Ochrona") }),
      h("p", { class: "sub", text: t("Sejf jest już utworzony i zaszyfrowany. Trzy ustawienia sprawią, że nie stracisz do niego dostępu.") }),
      h("div", { class: "card" }, h("h4", { text: t("Kod odzyskiwania (zalecane)") }),
        h("p", { text: t("Otwiera sejf, gdy zapomnisz hasła głównego. Zapisz go na papierze i schowaj poza komputerem.") }),
        codeState, codeBtn),
      h("div", { class: "card" }, h("h4", { text: t("Kopia zapasowa") }),
        h("label", { class: "check" }, backupOn, h("span", { text: t("Rób zaszyfrowaną kopię po każdej zmianie") })),
        h("div", { class: "input-row" }, folder, h("button", { class: "btn", text: t("Zmień…"), onclick: pick })),
        h("p", { class: "hint", text: t("Najlepiej pendrive albo dysk sieciowy. Chmurę (Google Drive, OneDrive, Dropbox, WebDAV) ustawisz później w Ustawieniach → Kopie zapasowe.") })),
      h("div", { class: "card" }, h("h4", { text: t("Blokada po bezczynności") }),
        h("p", { class: "hint", text: t("Sejf zablokuje się sam, gdy odejdziesz od komputera.") }), lock),
      error,
      nav(h("span"), h("button", { class: "btn primary", text: t("Zapisz i dalej"), onclick: async () => {
        error.textContent = "";
        try {
          if (backupOn.checked && folder.value.trim()) {
            await call("backup_save", { form: { auto: true, local_folder: folder.value.trim(), webdav_url: "", webdav_user: "", webdav_password: null, folders: {} } });
          }
          await call("update_settings", { autoLockMinutes: +lock.value || 0, clipboardClearSeconds: +sec.clipboard || 0 });
          go(3);
        } catch (e) { error.textContent = errorText(e); }
      } })));
  }

  // 4. Gotowe: kilka wskazówek na start
  function doneStep() {
    const tip = (title, text) => h("li", {}, h("b", { text: title }), " ", text);
    add(main, h("h2", { text: t("Gotowe – sejf jest gotowy") }),
      h("p", { class: "sub", text: st.mode === "import"
        ? t("Za chwilę otworzy się import: wskaż plik wyeksportowany z poprzedniego programu.")
        : t("Kilka rzeczy, które warto wiedzieć na start:") }),
      st.recovery ? null : h("p", { class: "warn-text", text: t("⚠️ Nie masz jeszcze kodu odzyskiwania. Utworzysz go w Ustawieniach → Kod odzyskiwania.") }),
      h("ul", { class: "ob-tips" },
        tip(t("Nowy wpis:"), t("przycisk „+ Nowy” albo Ctrl+N.")),
        tip(t("Kopiowanie:"), t("skopiowane hasło samo znika ze schowka po kilkudziesięciu sekundach.")),
        tip(t("Szybki dostęp:"), t("Ctrl+Shift+Space wyszukuje wpis z dowolnego programu, Ctrl+Shift+L wpisuje login i hasło.")),
        tip(t("Audyt:"), t("pokazuje słabe, powtórzone i wyciekłe hasła."))),
      nav(h("span"), h("button", { class: "btn primary", text: st.mode === "import" ? t("Przejdź do importu") : t("Otwórz sejf"),
        onclick: () => onFinish({ importNow: st.mode === "import" }) })));
  }

  go(0);
}
