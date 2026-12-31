// Formularz wpisu (nowy / edycja) w szufladzie, z wbudowanym generatorem.
import { h, add, fill, clear } from "./dom.js";
import { call, toast, errorText, confirmBox, promptBox } from "./api.js";
import { openDrawer } from "./drawer.js";
import { generatorPanel } from "./generator.js";
import { EXPIRY_FIELD, expiryOf, isExpiryField, inDays, readTotpQr } from "./plugins.js";
import { SSH_FIELD, isSshField, sshKeyOf, sshKeyEditor } from "./ssh.js";
import { t, tn, tr } from "./i18n.js";

const TEMPLATES = {
  "Karty płatnicze": [["Numer karty", ""], ["Właściciel", ""], ["Ważna do", ""], ["CVV", ""], ["PIN", ""]],
  "Serwery / Wi-Fi": [["Host / SSID", ""], ["Port", ""]],
  "Tożsamości": [["Imię i nazwisko", ""], ["PESEL", ""], ["Numer dokumentu", ""]],
};

export function openEntryForm(entry, { category = "Loginy", categories = [], plugins = [] } = {}, onSaved) {
  const isNew = !entry;
  const data = entry ? structuredClone(entry) : {
    id: null, title: "", category, username: "", password: "", url: "", totp_secret: "", notes: "", tags: [],
    custom_fields: (TEMPLATES[category] || []).map((f) => [...f]), favorite: false,
  };
  // wtyczka „Data ważności hasła”: pole z datą jest edytowane osobnym wierszem, nie na liście pól
  const expiryOn = plugins.includes("expiry");
  const exp = expiryOn ? expiryOf(data.custom_fields) : null;
  data._expiry = exp?.iso || "";
  if (exp?.iso) data.custom_fields = data.custom_fields.filter(([k]) => !isExpiryField(k));
  // wtyczka „Klucze SSH w sejfie”: klucz ma własny wiersz (wczytaj / wygeneruj / klucz publiczny)
  const sshOn = plugins.includes("ssh_agent");
  data._ssh = sshOn ? sshKeyOf(data.custom_fields) : "";
  if (data._ssh) data.custom_fields = data.custom_fields.filter(([k]) => !isSshField(k));
  const initial = JSON.stringify(data);
  const error = h("div", { class: "error", role: "alert" });

  const input = (key, attrs = {}) => {
    const el = h(attrs.multiline ? "textarea" : "input", { class: "input" + (attrs.mono ? " mono" : ""), value: data[key], placeholder: attrs.placeholder || "", autocomplete: "off", spellcheck: false });
    if (attrs.multiline) el.value = data[key];
    el.addEventListener("input", () => { data[key] = el.value; attrs.onInput?.(); });
    return el;
  };

  const title = input("title", { placeholder: t("np. Bank, Poczta, GitHub") });
  const catList = h("datalist", { id: "cat-list" }, categories.map((c) => h("option", { value: c })));
  const cat = input("category");
  cat.setAttribute("list", "cat-list");

  // hasło + siła + generator
  let sshRepaint = null;
  const pw = input("password", { mono: true, onInput: () => { paintStrength(); clearTimeout(sshRepaint); if (ssh) sshRepaint = setTimeout(ssh.repaint, 400); } });
  pw.type = "password";
  const bar = h("i");
  const strengthText = h("p", { class: "hint" });
  let seq = 0;
  async function paintStrength() {
    const mine = ++seq;
    const r = await call("password_strength", { password: pw.value });
    if (mine !== seq) return;
    bar.style.width = pw.value ? `${(r.score + 1) * 20}%` : "0";
    bar.style.background = r.color;
    strengthText.textContent = pw.value ? t("{label} · ~{entropy} bitów", { label: r.label, entropy: r.entropy }) : "";
  }
  paintStrength();
  const genBox = h("div", { class: "card", hidden: true });
  const quickGen = async () => {
    try {
      const r = await call("generate_password", {});
      pw.value = data.password = r.password; pw.type = "text"; paintStrength();
    } catch (e) { strengthText.textContent = errorText(e); strengthText.style.color = "var(--danger)"; }
  };
  const toggleGen = () => {
    genBox.hidden = !genBox.hidden;
    if (!genBox.hidden && !genBox.firstChild) {
      add(genBox, generatorPanel({ onUse: (p) => { pw.value = data.password = p; pw.type = "text"; paintStrength(); genBox.hidden = true; } }));
    }
  };

  // 2FA
  const totp = input("totp_secret", { mono: true, placeholder: t("Klucz z ekranu konfiguracji 2FA lub link otpauth://") });
  const applyOtp = (p) => {
    if (!p) return;
    totp.value = data.totp_secret = p.secret;
    if (!data.username && p.account) { data.username = p.account; user.value = p.account; }
    if (!data.title && p.issuer) { data.title = p.issuer; title.value = p.issuer; }
  };
  totp.addEventListener("change", async () => {
    if (totp.value.startsWith("otpauth://")) applyOtp(await call("parse_otpauth", { uri: totp.value }));
  });
  const qrButtons = plugins.includes("qr_import") ? h("div", { class: "row-btns", style: { marginTop: "6px" } },
    h("button", { class: "btn small", type: "button", text: t("📋 Wklej kod QR"), title: t("Zrzut ekranu z kodem QR (Win+Shift+S)"), onclick: async () => { const p = await readTotpQr("clipboard"); if (p) { applyOtp(p); toast(t("Klucz 2FA odczytany z kodu QR")); } } }),
    h("button", { class: "btn small", type: "button", text: t("🖼 Z pliku…"), onclick: async () => { const p = await readTotpQr("file"); if (p) { applyOtp(p); toast(t("Klucz 2FA odczytany z kodu QR")); } } })) : null;
  const user = input("username", { placeholder: t("login lub e-mail") });

  // własne pola
  const cfBox = h("div");
  const renderFields = () => {
    clear(cfBox);
    data.custom_fields.forEach((pair, i) => {
      const k = h("input", { class: "input", value: pair[0], placeholder: t("Nazwa pola") });
      const v = h("input", { class: "input", value: pair[1], placeholder: t("Wartość") });
      k.addEventListener("input", () => { pair[0] = k.value; });
      v.addEventListener("input", () => { pair[1] = v.value; });
      add(cfBox, h("div", { class: "cf-row" }, k, v, h("button", { class: "icon-btn", title: t("Usuń pole"), text: "✕", onclick: () => { data.custom_fields.splice(i, 1); renderFields(); } })));
    });
  };
  renderFields();

  const url = input("url", { placeholder: "https://…" });

  // data ważności (wtyczka)
  let expiryRow = null;
  if (expiryOn) {
    const d = h("input", { class: "input", type: "date", value: data._expiry, style: { width: "170px" } });
    d.addEventListener("input", () => { data._expiry = d.value; });
    const set = (v) => { d.value = data._expiry = v; };
    expiryRow = h("label", { class: "field" }, h("span", { text: t("⏰ Hasło ważne do (puste = bez terminu)") }),
      h("div", { class: "input-row" }, d,
        [[t("+30 dni"), 30], [t("+90 dni"), 90], [t("+1 rok"), 365]].map(([label, n]) => h("button", { class: "btn small", type: "button", text: label, onclick: () => set(inDays(n)) })),
        h("button", { class: "icon-btn", type: "button", title: t("Bez terminu"), text: "✕", onclick: () => set("") })));
  }

  // klucz SSH (wtyczka)
  const ssh = sshOn ? sshKeyEditor(data._ssh, {
    password: () => data.password,
    comment: () => data.username.trim() || data.title.trim() || "keystead",
    onChange: (v) => { data._ssh = v; },
    onFile: (name) => { if (!data.title.trim()) { data.title = title.value = name; } },
  }) : null;

  // szablony wpisów (wtyczka)
  let templateRow = null;
  const templatesOn = plugins.includes("templates");
  if (templatesOn && isNew) {
    const sel = h("select", { class: "input" }, h("option", { value: "", text: t("Zwykły wpis") }));
    const del = h("button", { class: "icon-btn", type: "button", title: t("Usuń ten własny szablon"), text: "🗑", hidden: true });
    let list = [];
    const load = async () => {
      list = await call("templates_list").catch(() => []);
      fill(sel, h("option", { value: "", text: t("Zwykły wpis") }), list.map((tp) => h("option", { value: tp.id, text: `${tp.icon} ${tp.name}` })));
    };
    load();
    sel.addEventListener("change", () => {
      const tp = list.find((x) => x.id === sel.value);
      del.hidden = !tp || tp.builtin;
      if (!tp) return;
      data.category = cat.value = tp.category;
      if (!data.url || /^[a-z]+:\/\/$/i.test(data.url)) data.url = url.value = tp.url;
      const keep = data.custom_fields.filter(([k, v]) => v.trim() && !tp.fields.some(([n]) => n === k));
      data.custom_fields = [...tp.fields.map((f) => [...f]), ...keep];
      renderFields();
      if (!data.title) title.focus();
    });
    del.addEventListener("click", async () => {
      const tp = list.find((x) => x.id === sel.value);
      if (!tp || !(await confirmBox(t("Usuń szablon"), t("Usunąć własny szablon „{name}”? Wpisy utworzone z niego zostają.", { name: tp.name }), t("Usuń"), true))) return;
      try { await call("template_delete", { name: tp.name }); toast(t("Szablon usunięty")); sel.value = ""; del.hidden = true; load(); } catch (e) { toast(errorText(e), true); }
    });
    templateRow = h("label", { class: "field" }, h("span", { text: t("Szablon") }), h("div", { class: "input-row" }, sel, del));
  }
  const saveTemplate = async () => {
    const name = await promptBox(t("Zapisz jako szablon"), t("Nazwa szablonu (zapisane zostaną kategoria, początek adresu i nazwy pól – bez wartości):"), { value: data.title, yes: t("Zapisz") });
    if (!name) return;
    try {
      await call("template_save", { name, category: data.category, url: data.url, fields: data.custom_fields.map(([k]) => k).filter((k) => k.trim()) });
      toast(t("Szablon „{trim}” zapisany", { trim: name.trim() }));
    } catch (e) { toast(errorText(e), true); }
  };

  const tags = h("input", { class: "input", value: data.tags.join(", "), placeholder: t("np. praca, bank (oddzielone przecinkami)") });
  tags.addEventListener("input", () => { data.tags = tags.value.split(",").map((s) => s.trim()).filter(Boolean); });

  const body = h("div", {},
    templateRow,
    h("label", { class: "field" }, h("span", { text: t("Nazwa") }), title),
    h("div", { class: "two" },
      h("label", { class: "field" }, h("span", { text: t("Kategoria") }), cat, catList),
      h("label", { class: "field" }, h("span", { text: t("Login") }), user)),
    h("label", { class: "field" }, h("span", { text: t("Hasło") }),
      h("div", { class: "input-row" }, pw,
        h("button", { class: "icon-btn", type: "button", title: t("Pokaż / ukryj"), text: "👁", onclick: () => { pw.type = pw.type === "password" ? "text" : "password"; } }),
        h("button", { class: "btn small", type: "button", title: t("Wygeneruj według zapisanych opcji"), text: t("Generuj"), onclick: quickGen }),
        h("button", { class: "icon-btn", type: "button", title: t("Opcje generatora"), text: "▾", onclick: toggleGen })),
      h("div", { class: "strength" }, bar), strengthText),
    genBox,
    expiryRow,
    ssh?.row,
    h("label", { class: "field" }, h("span", { text: t("Adres strony") }), url),
    h("label", { class: "field" }, h("span", { text: t("Kod 2FA (TOTP)") }), totp, qrButtons),
    h("div", { class: "section-title", text: t("Dodatkowe pola") }), cfBox,
    h("button", { class: "link", style: { marginBottom: "16px" }, text: t("+ Dodaj pole"), onclick: () => { data.custom_fields.push(["", ""]); renderFields(); cfBox.lastChild?.querySelector("input")?.focus(); } }),
    h("label", { class: "field" }, h("span", { text: t("Notatki") }), input("notes", { multiline: true })),
    h("label", { class: "field" }, h("span", { text: t("Tagi") }), tags),
    h("label", { class: "check" }, h("input", { type: "checkbox", checked: data.favorite, onchange: (e) => { data.favorite = e.target.checked; } }), t("Ulubiony")),
    templatesOn ? h("button", { class: "link", type: "button", style: { display: "block", marginTop: "10px" }, text: t("Zapisz układ pól jako szablon…"), onclick: saveTemplate }) : null,
    error);

  const save = async () => {
    try {
      const { _expiry, _ssh, ...entry } = data;
      if (sshOn) {
        if (!(await ssh.check())) return;
        entry.custom_fields = entry.custom_fields.filter(([k]) => !isSshField(k));
        if (_ssh) entry.custom_fields.push([SSH_FIELD, _ssh]);
      }
      if (expiryOn && (_expiry || exp?.iso)) {
        entry.custom_fields = entry.custom_fields.filter(([k]) => !isExpiryField(k));
        if (_expiry) entry.custom_fields.push([EXPIRY_FIELD, _expiry]);
      }
      const id = await call("save_entry", { entry });
      drawer.close(true);
      toast(isNew ? t("Wpis dodany") : t("Zmiany zapisane"));
      onSaved?.(id);
    } catch (e) { error.textContent = errorText(e); }
  };
  const drawer = openDrawer({
    title: isNew ? t("Nowy wpis") : t("Edytuj wpis"),
    body,
    footer: [h("button", { class: "btn", text: t("Anuluj"), onclick: () => drawer.close() }), h("button", { class: "btn primary", text: isNew ? t("Dodaj wpis") : t("Zapisz zmiany"), onclick: save })],
    canClose: async () => JSON.stringify(data) === initial || confirmBox(t("Niezapisane zmiany"), t("Zamknąć formularz bez zapisywania zmian?"), t("Odrzuć zmiany"), true),
  });
  body.addEventListener("keydown", (e) => { if (e.key === "Enter" && e.ctrlKey) save(); });
}
