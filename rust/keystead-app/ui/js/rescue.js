// Centrum ratunkowe: mapa domina kont (które skrzynki e-mail otwierają które konta)
// i kreator „Ktoś przejął moje konto!” z listą kroków do odhaczania.
import { h, add, fill } from "./dom.js";
import { call, toast, errorText, openUrl } from "./api.js";
import { openDrawer } from "./drawer.js";
import { emergencyCard } from "./card.js";
import { t, tn, tr } from "./i18n.js";

const TILE = { bank: "#ef4444", gov: "#f59e0b", shop: "#3b82f6", social: "#a855f7", crypto: "#14b8a6" };
const RISK = [["dobrze", "ok"], ["sprawdź", "warn"], ["do poprawy", "warn"], ["PILNE", "bad"]];
const accounts = (n) => tn(n, "{n} konto", "{n} konta", "{n} kont");

/** Otwiera Centrum ratunkowe; z `entryId` – od razu kreator dla tego wpisu. `onSelect(id)` pokazuje wpis. */
export function openRescue({ entryId = null, onSelect } = {}) {
  const tabs = h("div", { class: "seg rescue-tabs" });
  const body = h("div", { class: "rescue" });
  const tab = (label, fn) => h("button", { type: "button", text: label, onclick: fn });
  const tDomino = tab(t("🧩 Mapa domina"), () => domino());
  const tRescue = tab(t("🚨 Ktoś przejął konto"), () => picker());
  add(tabs, tDomino, tRescue);
  const activate = (b) => [tDomino, tRescue].forEach((x) => x.classList.toggle("active", x === b));
  const drawer = openDrawer({ title: t("Centrum ratunkowe"), body: h("div", {}, h("p", { class: "hint", text: t("Co się stanie, gdy ktoś przejmie Twój e-mail – i co zrobić, gdy już to zrobił") }), tabs, body) });
  const select = (id) => { drawer.close(true); onSelect?.(id); };
  const card = (...kids) => h("div", { class: "card rescue-card" }, ...kids);
  const toTop = () => body.closest(".drawer-body")?.scrollTo(0, 0);

  // ---------------------------------------------------------------- mapa domina
  async function domino() {
    activate(tDomino);
    let d;
    try { d = await call("rescue_domino"); } catch (e) { return void fill(body, h("p", { class: "error", text: errorText(e) })); }
    const intro = card(h("h4", { text: t("🧩 Twoje cyfrowe domino") }),
      h("p", { class: "hint", text: t("Większość serwisów pozwala zresetować hasło przez e-mail. Kto przejmie skrzynkę, przejmie też konta założone na ten adres. Oto Twoje skrzynki – od najbardziej zagrożonej.") }),
      h("div", { class: "row-btns" }, h("button", { class: "btn", text: t("🖨 Karta awaryjna (PDF)…"), onclick: () => emergencyCard() })));
    fill(body, intro);
    toTop();
    if (!d.keys.length) {
      return void add(intro, h("p", { text: t("Nie znaleziono adresów e-mail w loginach. Dopisz do wpisów pole „E-mail” albo użyj adresu jako loginu, żeby zobaczyć mapę.") }));
    }
    const top = d.keys[0];
    add(intro, h("p", { class: "accent", text: t("Najważniejsza: {email} – od niej zależy {accounts}.", { email: top.email, accounts: accounts(top.dependents.length) }) }));
    for (const k of d.keys) add(body, keyCard(k));
    if (d.without_email) {
      const n = d.without_email;
      add(body, card(h("p", { class: "hint", text: tn(n,
        "{n} wpis ma login, który nie jest adresem e-mail – dopisz w nim pole „E-mail”, jeśli wiesz, na jaki adres założono konto.",
        "{n} wpisy mają login, który nie jest adresem e-mail – dopisz w nich pole „E-mail”, jeśli wiesz, na jaki adres założono konta.",
        "{n} wpisów ma login, który nie jest adresem e-mail – dopisz w nich pole „E-mail”, jeśli wiesz, na jaki adres założono konta.") })));
    }
  }

  function keyCard(k) {
    const [riskLabel, kind] = RISK[Math.max(0, Math.min(3, k.risk))];
    const label = t(riskLabel);
    const n = k.dependents.length;
    const names = k.dependents.map((e) => e.title);
    const c = card(
      h("div", { class: "rescue-head" }, h("b", { text: `📧 ${k.email}` }), h("span", { class: "risk " + kind, text: label })),
      h("p", { class: "big", text: t("Od tej skrzynki zależy {accounts}", { accounts: accounts(n) }) }),
      k.important.length ? h("p", { class: "accent", text: t("w tym ważne – {list}", { list: k.important.map(([l, c]) => `${tr(l)}: ${c}`).join(", ") }) }) : null,
      n ? h("div", { class: "tiles", "aria-hidden": "true" }, k.dependents.slice(0, 40).map((e) => h("i", { style: { background: TILE[e.importance] || "#64748b" }, title: e.title }))) : null,
      n ? h("p", { class: "hint", text: names.slice(0, 6).join(", ") + (names.length > 6 ? tn(names.length - 6, " i {n} inny", " i {n} inne", " i {n} innych") : "") }) : null,
      k.problems.map((p) => h("p", { class: k.risk >= 2 ? "danger-text" : "warn-text", text: `⚠️ ${p}` })),
      !k.problems.length && k.mailbox ? h("p", { class: "ok-text", text: t("✓ Skrzynka dobrze zabezpieczona (2FA, silne, unikalne hasło).") }) : null,
      h("div", { class: "row-btns" },
        k.mailbox ? h("button", { class: "btn small", text: t("Otwórz wpis skrzynki"), onclick: () => select(k.mailbox.id) }) : null,
        k.mailbox ? h("button", { class: "btn small danger", text: t("🚨 Co jeśli ją przejmą?"), onclick: () => steps(k.mailbox.id) }) : null,
        k.enable_2fa_url ? h("button", { class: "btn small primary", text: t("Włącz 2FA ↗"), onclick: () => openUrl(k.enable_2fa_url) }) : null));
    return c;
  }

  // ---------------------------------------------------------------- „Ktoś przejął moje konto”
  async function picker(selected = null) {
    activate(tRescue);
    let d;
    try { d = await call("rescue_cases"); } catch (e) { return void fill(body, h("p", { class: "error", text: errorText(e) })); }
    const sel = h("select", { class: "input", "aria-label": t("Przejęte konto") },
      h("option", { value: "", text: d.entries.length ? t("— wybierz konto —") : t("(brak wpisów)") }),
      d.entries.map((e) => h("option", { value: e.id, text: e.username ? `${e.title}  ·  ${e.username}` : e.title, selected: e.id === selected })));
    sel.addEventListener("change", () => sel.value && steps(sel.value));
    const others = d.open_cases.filter((c) => c.id !== selected);
    const intro = card(h("h4", { text: t("🚨 Ktoś przejął moje konto!") }),
      h("p", { class: "hint", text: t("Spokojnie – przejdziemy przez to krok po kroku. Wybierz konto, które zostało przejęte (albo co do którego masz podejrzenia).") }),
      sel,
      others.length ? h("p", { class: "hint" }, t("Rozpoczęte wcześniej: "),
        others.map((c, i) => [i ? ", " : "", h("button", { class: "link", type: "button", text: c.title, onclick: () => steps(c.id) })])) : null);
    fill(body, intro);
    toTop();
    return intro;
  }

  async function steps(id) {
    let d;
    try { d = await call("rescue_steps", { id }); } catch (e) { return void toast(errorText(e), true); }
    await picker(id);
    if (d.dependents_warning) {
      add(body, card(h("p", { class: "danger-text strong", text: t("⚠️ To skrzynka e-mail – od niej zależy {accounts}. Działaj szybko: napastnik może resetować hasła tych kont.", { accounts: accounts(d.dependents_warning) }) })));
    }
    const done = new Set(d.done);
    const entriesDone = new Set(d.entries_done);
    const progress = h("p", { class: "accent strong" });
    const paint = () => {
      const n = d.steps.filter((s) => done.has(s.id)).length;
      progress.textContent = t("Zrobione: {n} z {stepsCount}", { n, stepsCount: d.steps.length }) + (n === d.steps.length ? t("  ·  ✓ Wszystkie kroki wykonane – konto jest bezpieczne.") : "");
    };
    const toggle = async (item, on, sub = "done") => {
      try { await call("rescue_set_done", { id, item, done: on, sub }); } catch (e) { toast(errorText(e), true); }
      (sub === "done" ? done : entriesDone)[on ? "add" : "delete"](item);
      paint();
    };
    add(body, card(progress));
    d.steps.forEach((s, i) => add(body, stepCard(id, i + 1, s, done, entriesDone, toggle)));
    add(body, h("div", { class: "row-btns end" }, h("button", { class: "btn small", text: t("Zakończ i wyczyść postęp"), onclick: async () => {
      try { await call("rescue_finish", { id }); picker(); } catch (e) { toast(errorText(e), true); }
    } })));
    paint();
  }

  function stepCard(entryId, number, s, done, entriesDone, toggle) {
    const box = h("input", { type: "checkbox", checked: done.has(s.id), onchange: (e) => toggle(s.id, e.target.checked) });
    const c = card(h("label", { class: "check strong" }, box, `${number}. ${s.title}`), h("p", { class: "hint", text: s.text }));
    if (s.kind === "password") {
      const save = h("button", { class: "btn small success", text: t("💾 Zapisz nowe hasło we wpisie"), disabled: true, onclick: async () => {
        try {
          await call("rescue_save_password", { id: entryId });
          save.disabled = true; save.textContent = t("✓ Zapisano");
          box.checked = true; done.add(s.id); toggle(s.id, true);
        } catch (e) { toast(errorText(e), true); }
      } });
      add(c, h("div", { class: "row-btns" },
        h("button", { class: "btn small primary", text: t("⚡ Wygeneruj i skopiuj nowe hasło"), onclick: async () => {
          try {
            const sec = await call("rescue_generate", { id: entryId });
            toast(sec ? t("Nowe hasło skopiowane – schowek wyczyści się za {sec} s", { sec }) : t("Nowe hasło skopiowane"));
            save.disabled = false; save.textContent = t("💾 Zapisz nowe hasło we wpisie");
          } catch (e) { toast(errorText(e), true); }
        } }), save));
    }
    if (s.links.length) add(c, h("div", { class: "row-btns" }, s.links.map((l) => h("button", { class: "btn small", text: `${l.label} ↗`, onclick: () => openUrl(l.url) }))));
    if (s.kind === "entries") {
      add(c, h("div", { class: "rescue-entries" }, s.entries.map((e) => h("div", { class: "rescue-entry" },
        h("label", { class: "check" }, h("input", { type: "checkbox", checked: entriesDone.has(e.id), onchange: (x) => toggle(e.id, x.target.checked, "entries_done") }),
          e.title + (e.label ? `  (${e.label})` : "")),
        e.change_url ? h("button", { class: "btn small ghost", text: t("Zmień hasło ↗"), onclick: () => openUrl(e.change_url) }) : null))));
    }
    return c;
  }

  if (entryId) steps(entryId); else domino();
}
