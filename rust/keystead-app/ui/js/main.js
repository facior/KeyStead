// Główny widok: kategorie i tagi | lista wpisów | szczegóły wpisu.
import { h, add, fill, clear, avatar, formatDate, formatSize, debounce } from "./dom.js";
import { call, on, toast, errorText, confirmBox, alertBox, promptBox, openUrl, pickFile, pickSave } from "./api.js";
import { openEntryForm } from "./entry-form.js";
import { openGenerator } from "./generator.js";
import { openSettings, openSyncPanel } from "./settings.js";
import { openAudit } from "./audit.js";
import { openImport } from "./importer.js";
import { openFamily, sendToFamily } from "./family.js";
import { openRescue } from "./rescue.js";
import { siteAvatar, loadIcons, resetIcons } from "./icons.js";
import { sshKeyCard, sshKeyOf, isSshField, initSshEvents, onSshKeys } from "./ssh.js";
import { coloredPassword, showQr, pickChars, expiryOf, isExpiryField, expiryLabel, CONNECT_RE, connectEntry, secureSend, phoneHandoff } from "./plugins.js";
import { t, tn, tr, categoryLabel } from "./i18n.js";

const view = { filter: { kind: "all" }, query: "", selected: null, overview: null, entries: [], onLock: null };
let els = {};
let totpTimer = null;
const plug = (id) => !!view.overview?.plugins?.includes(id);

let quickHooked = false;
let panelHooked = false;

export async function showMain(root, { onLock, needsNewPassword, firstRun } = {}) {
  view.onLock = onLock;
  resetIcons();
  initSshEvents();
  if (!quickHooked) {
    quickHooked = true;
    on("quick-notify", (p) => toast(p.seconds ? t("{text} – schowek wyczyści się za {seconds} s", { text: tr(p.text), seconds: p.seconds }) : tr(p.text), !p.ok));
  }
  if (!panelHooked) {
    panelHooked = true;
    on("panel-select", (p) => { if (els) selectEntry(p.id); });
  }
  view.selected = null;
  view.filter = { kind: "all" };
  view.query = "";
  els = {
    nav: h("nav", { class: "nav" }),
    list: h("div", { class: "entries", role: "listbox", tabIndex: 0 }),
    listTitle: h("h3"),
    count: h("span", { class: "badge" }),
    detail: h("section", { class: "detail-col" }),
    vaultName: h("div", { class: "vault-name" }),
    auditBadge: h("span", { class: "badge", hidden: true }),
    panel: h("button", { class: "btn small", hidden: true, text: t("📌 Pływający panel"), title: t("Małe okno zawsze na wierzchu z ulubionymi i wyszukiwarką"),
      onclick: () => call("panel_toggle").catch((e) => toast(errorText(e), true)) }),
    family: h("button", { class: "btn small", hidden: true, text: t("👪 Domownicy"), title: t("Wysyłaj hasła bliskim bez serwera i chmury"),
      onclick: () => openFamily(async (id) => { view.selected = id; await refreshAll(); }) }),
    sync: h("button", { class: "sync-pill", hidden: true, onclick: () => openSyncPanel(refreshAll) }, h("span", { class: "dot" }), h("span", { text: t("Synchronizacja") })),
  };
  const search = h("input", { class: "input", type: "search", placeholder: t("Szukaj (Ctrl+F)"), "aria-label": t("Szukaj") });
  search.addEventListener("input", debounce(() => { view.query = search.value; refreshList(); }, 120));
  search.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown") { e.preventDefault(); moveSelection(1); els.list.focus(); }
    if (e.key === "Escape") { search.value = ""; view.query = ""; refreshList(); }
  });
  els.search = search;
  els.list.addEventListener("keydown", onListKey);

  fill(root, h("div", { class: "main" },
    h("aside", { class: "sidebar" },
      h("div", { class: "brand" }, h("img", { src: "logo.png", alt: "" }), t("KeyStead")),
      els.vaultName, els.nav,
      h("div", { class: "sidebar-foot" }, els.sync, els.panel, els.family,
        h("button", { class: "btn small audit-btn", title: t("Słabe, powtórzone i wyciekłe hasła"), onclick: () => openAudit(selectEntry) },
          h("span", { text: t("🛡 Audyt bezpieczeństwa") }), els.auditBadge),
        h("button", { class: "btn small", text: t("🚨 Centrum ratunkowe"), title: t("Co zrobić, gdy ktoś przejmie Twoje konto albo e-mail"),
          onclick: () => openRescue({ onSelect: selectEntry }) }),
        h("div", { class: "foot-row" },
          h("button", { class: "btn small", text: t("Generator"), onclick: () => openGenerator() }),
          h("button", { class: "btn small", text: t("Ustawienia"), onclick: () => openSettings(refreshAll) })),
        h("button", { class: "btn small ghost", text: t("🔒 Zablokuj (Ctrl+L)"), onclick: () => onLock() }))),
    h("div", { class: "list-col" },
      h("div", { class: "list-head" },
        h("div", { class: "list-title" }, els.listTitle, els.count,
          h("button", { class: "btn small primary", text: t("+ Nowy"), title: t("Nowy wpis (Ctrl+N)"), onclick: () => newEntry() })),
        h("div", { class: "search" }, search)),
      els.list),
    els.detail));

  await refreshAll();
  if (needsNewPassword) openSettings(refreshAll, { section: "password", forced: true });
  else if (firstRun) welcome();
}

export function setAuditBadge(count, critical = false) {
  if (!els.auditBadge) return;
  els.auditBadge.hidden = !count;
  els.auditBadge.textContent = count;
  els.auditBadge.classList.toggle("critical", !!critical);
}

/** Pokazuje wpis (np. z audytu): wszystkie wpisy, bez wyszukiwania. */
export async function selectEntry(id) {
  view.filter = { kind: "all" };
  view.query = "";
  if (els.search) els.search.value = "";
  view.selected = id;
  await refreshAll();
  els.list.querySelector(".entry.active")?.scrollIntoView({ block: "nearest" });
}

export function setSyncStatus(st) {
  if (!els.sync) return;
  els.sync.hidden = false;
  els.sync.dataset.state = st.state;
  els.sync.lastChild.textContent = st.message;
  els.sync.title = st.message;
}

on("sync-status", (st) => setSyncStatus(st));

export async function refreshAll() {
  if (!els.nav) return;
  try {
    view.overview = await call("vault_overview");
  } catch {
    return; // zablokowany
  }
  if (view.overview.save_error) toast(t("Nie udało się zapisać sejfu: {save_error}", { save_error: view.overview.save_error }), true);
  els.vaultName.textContent = view.overview.name;
  els.family.hidden = !plug("family_share");
  els.panel.hidden = !plug("floating_panel");
  els.vaultName.title = view.overview.path || t("Sejf na serwerze firmy");
  if (view.overview.server) {
    call("sync_status").then(setSyncStatus).catch(() => {});
  } else els.sync.hidden = true;
  renderNav();
  await refreshList();
}

function navButton(label, ico, count, filter) {
  const active = view.filter.kind === filter.kind && view.filter.value === filter.value;
  return h("button", { class: active ? "active" : "", title: label, onclick: () => { view.filter = filter; view.selected = null; renderNav(); refreshList(); } },
    h("span", { class: "ico", text: ico }), h("span", { class: "label", text: label }), count !== null ? h("span", { class: "count", text: count }) : null);
}

function renderNav() {
  const o = view.overview;
  fill(els.nav, 
    navButton(t("Wszystkie"), "▦", o.total, { kind: "all" }),
    navButton(t("Ulubione"), "★", o.favorites, { kind: "fav" }),
    h("h4", { text: t("Kategorie") }),
    o.categories.map(([c, n]) => navButton(categoryLabel(c), "•", n, { kind: "cat", value: c })),
    h("button", { onclick: async () => {
      const name = await promptBox(t("Nowa kategoria"), t("Nazwa kategorii:"), { yes: t("Dodaj") });
      if (name?.trim()) { await call("add_category", { name }); refreshAll(); }
    } }, h("span", { class: "ico", text: "+" }), h("span", { class: "label", text: t("Dodaj kategorię"), style: { color: "var(--muted)" } })),
    o.tags.length ? h("h4", { text: t("Tagi") }) : null,
    o.tags.map(([tag, n]) => navButton(tag, "#", n, { kind: "tag", value: tag })),
    h("h4", { text: t("Inne") }),
    navButton(t("Kosz"), "🗑", o.trash, { kind: "trash" }));
}

function listFilter() {
  const f = view.filter;
  return {
    query: view.query,
    category: f.kind === "cat" ? f.value : null,
    tag: f.kind === "tag" ? f.value : null,
    favorites: f.kind === "fav",
    trash: f.kind === "trash",
  };
}

function filterTitle() {
  const f = view.filter;
  return { all: t("Wszystkie wpisy"), fav: t("Ulubione"), trash: t("Kosz"), cat: f.value, tag: `#${f.value}` }[f.kind];
}

export async function refreshList() {
  view.entries = await call("list_entries", { filter: listFilter() });
  els.listTitle.textContent = filterTitle();
  els.count.textContent = view.entries.length;
  clear(els.list);
  if (!view.entries.length) {
    const vaultEmpty = !view.query && view.filter.kind === "all";
    add(els.list, h("div", { class: "empty-list" },
      h("div", { text: view.query ? t("Nic nie pasuje do wyszukiwania.") : view.filter.kind === "trash" ? t("Kosz jest pusty.") : t("Brak wpisów. Dodaj pierwszy przyciskiem „+ Nowy”.") }),
      vaultEmpty ? h("button", { class: "btn", text: t("Przenieś hasła z innego programu"), onclick: () => openImport(refreshAll) }) : null));
  }
  if (view.filter.kind === "trash" && view.entries.length) {
    add(els.list, h("div", { style: { padding: "0 4px 8px" } }, h("button", { class: "btn small danger", text: t("Opróżnij kosz"), onclick: async () => {
      if (await confirmBox(t("Opróżnij kosz"), t("Trwale usunąć {entriesCount} wpis(y)? Tej operacji nie można cofnąć.", { entriesCount: view.entries.length }), t("Usuń trwale"), true)) {
        await call("purge_entry", { id: null }); view.selected = null; refreshAll();
      }
    } })));
  }
  for (const e of view.entries) {
    add(els.list, h("div", { class: "entry" + (e.id === view.selected ? " active" : ""), role: "option", "aria-selected": e.id === view.selected,
      onclick: () => select(e.id), ondblclick: () => copyField(e.id, "password", t("Hasło")) },
      siteAvatar(e.title, e.domain),
      h("div", { class: "meta" }, h("div", { class: "t", text: e.title }), h("div", { class: "u", text: e.username || e.url || categoryLabel(e.category) })),
      h("div", { class: "flags" },
        e.expiry ? h("span", { class: "exp " + e.expiry, title: e.expiry === "expired" ? t("Hasło wygasło") : t("Hasło wkrótce wygasa"), text: "⌛" }) : null,
        e.has_totp ? h("span", { title: t("Kod 2FA"), text: "⏱" }) : null, e.favorite ? h("span", { class: "star", text: "★" }) : null)));
  }
  loadIcons();
  if (view.selected && !view.entries.some((e) => e.id === view.selected)) view.selected = null;
  renderDetail();
}

function moveSelection(delta) {
  if (!view.entries.length) return;
  const i = view.entries.findIndex((e) => e.id === view.selected);
  const next = view.entries[Math.max(0, Math.min(view.entries.length - 1, i + delta))];
  select(next.id);
  els.list.querySelectorAll(".entry")[view.entries.indexOf(next)]?.scrollIntoView({ block: "nearest" });
}

function onListKey(e) {
  if (e.key === "ArrowDown") { e.preventDefault(); moveSelection(1); }
  else if (e.key === "ArrowUp") { e.preventDefault(); moveSelection(-1); }
  else if (e.key === "Enter" && view.selected) copyField(view.selected, "password", t("Hasło"));
  else if (e.key === "Delete" && view.selected) deleteEntry(view.selected);
}

function select(id) {
  view.selected = id;
  els.list.querySelectorAll(".entry").forEach((el, i) => {
    const on = view.entries[i]?.id === id;
    el.classList.toggle("active", on);
    el.setAttribute("aria-selected", on);
  });
  renderDetail();
}

async function copyField(id, field, label) {
  try {
    const clearIn = await call("copy_field", { id, field });
    toast(clearIn ? t("{label} skopiowane – schowek wyczyści się za {clearIn} s", { label, clearIn }) : t("{label} skopiowane", { label }));
  } catch (e) { toast(errorText(e), true); }
}

function newEntry() {
  const category = view.filter.kind === "cat" ? view.filter.value : "Loginy";
  openEntryForm(null, { category, categories: view.overview.categories.map(([c]) => c), plugins: view.overview.plugins }, async (id) => { view.selected = id; await refreshAll(); });
}

async function deleteEntry(id) {
  const e = view.entries.find((x) => x.id === id);
  if (view.filter.kind === "trash") {
    if (!(await confirmBox(t("Usuń trwale"), t("Trwale usunąć „{title}”? Tej operacji nie można cofnąć.", { title: e?.title }), t("Usuń trwale"), true))) return;
    await call("purge_entry", { id });
  } else {
    if (!(await confirmBox(t("Przenieś do kosza"), t("Przenieść „{title}” do kosza?", { title: e?.title }), t("Przenieś do kosza")))) return;
    await call("delete_entry", { id });
    toast(t("Wpis przeniesiony do kosza"));
  }
  view.selected = null;
  refreshAll();
}

// ------------------------------------------------------------------ szczegóły
function placeholder() {
  return h("div", { class: "placeholder" }, h("div", {},
    h("img", { class: "shield", src: "logo.png", alt: "" }),
    h("h3", { text: t("Wybierz wpis z listy") }),
    h("p", { text: t("Zobaczysz tu hasło, kod 2FA i pozostałe dane.\nDwuklik albo Enter kopiuje hasło.") , style: { whiteSpace: "pre-line" } })));
}

function ring(remaining) {
  const r = 15, c = 2 * Math.PI * r;
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("class", "ring" + (remaining <= 5 ? " ending" : ""));
  svg.setAttribute("viewBox", "0 0 38 38");
  for (const cls of ["track", "left"]) {
    const ci = document.createElementNS("http://www.w3.org/2000/svg", "circle");
    ci.setAttribute("class", cls); ci.setAttribute("cx", 19); ci.setAttribute("cy", 19); ci.setAttribute("r", r);
    if (cls === "left") { ci.setAttribute("stroke-dasharray", c); ci.setAttribute("stroke-dashoffset", c * (1 - remaining / 30)); }
    add(svg, ci);
  }
  return svg;
}

function fieldRow(label, value, { copy, link, mono, secret } = {}) {
  let shown = !secret;
  const v = h("div", { class: "v selectable" + (mono || secret ? " mono" : "") });
  const paint = () => { v.textContent = shown ? value : "•".repeat(Math.min(value.length, 16)); };
  if (link) add(v, h("a", { text: value, onclick: () => openUrl(value) })); else paint();
  return h("div", { class: "frow" }, h("div", { class: "k", text: label }), v,
    h("div", { class: "actions" },
      secret ? h("button", { class: "icon-btn", title: t("Pokaż / ukryj"), text: "👁", onclick: () => { shown = !shown; paint(); } }) : null,
      copy ? h("button", { class: "icon-btn", title: t("Kopiuj"), text: "⧉", onclick: copy }) : null));
}

async function renderDetail() {
  clearInterval(totpTimer);
  clear(els.detail);
  const banner = syncBanner();
  if (banner) add(els.detail, banner);
  if (!view.selected) return void add(els.detail, placeholder());
  let e;
  try { e = await call("get_entry", { id: view.selected }); } catch { return void add(els.detail, placeholder()); }
  if (e.id !== view.selected) return;
  const id = e.id;
  const trash = e.in_trash;

  const actions = trash
    ? [h("button", { class: "btn small", text: t("Przywróć"), onclick: async () => { await call("restore_entry", { id }); toast(t("Wpis przywrócony")); refreshAll(); } }),
       h("button", { class: "btn small danger", text: t("Usuń trwale"), onclick: () => deleteEntry(id) })]
    : [h("button", { class: "icon-btn" + (e.favorite ? " on" : ""), title: e.favorite ? t("Usuń z ulubionych") : t("Dodaj do ulubionych"), text: e.favorite ? "★" : "☆",
         onclick: async () => { await call("toggle_favorite", { id }); refreshAll(); } }),
       plug("connect") && CONNECT_RE.test(e.url) ? h("button", { class: "btn small primary", text: t("🖥️ Połącz"), title: t("Otwórz połączenie z danymi tego wpisu"), onclick: () => connectEntry(e) }) : null,
       h("button", { class: "btn small", text: t("Edytuj"), onclick: () => openEntryForm(e, { categories: view.overview.categories.map(([c]) => c), plugins: view.overview.plugins }, async () => refreshAll()) }),
       h("button", { class: "btn small ghost", text: t("Duplikuj"), onclick: async () => { view.selected = await call("duplicate_entry", { id }); toast(t("Utworzono kopię wpisu")); refreshAll(); } }),
       h("button", { class: "btn small ghost", text: t("Usuń"), onclick: () => deleteEntry(id) })];

  const d = h("div", { class: "detail" },
    h("div", { class: "detail-head" }, siteAvatar(e.title, view.entries.find((x) => x.id === id)?.domain),
      h("div", { class: "grow" }, h("h2", { class: "selectable", text: e.title }), h("div", { class: "cat", text: trash ? t("{category} · w koszu", { category: categoryLabel(e.category) }) : categoryLabel(e.category) })),
      h("div", { class: "actions" }, actions)));

  // pasek sekretu
  if (e.password || e.totp_secret) {
    const strip = h("div", { class: "secret-strip" + (e.totp_secret ? " with-totp" : "") });
    if (e.password) {
      let shown = false;
      const val = h("div", { class: "secret-value masked selectable" });
      const paint = () => {
        if (shown && plug("colored_password")) coloredPassword(val, e.password);
        else val.textContent = shown ? e.password : "•".repeat(Math.min(e.password.length, 18));
        val.classList.toggle("masked", !shown);
      };
      paint();
      add(strip, h("div", { class: "secret-cell" },
        h("div", { class: "lbl" }, h("span", { text: t("Hasło") })),
        h("div", { class: "secret-row" }, val,
          h("button", { class: "icon-btn", title: t("Pokaż / ukryj"), text: "👁", onclick: () => { shown = !shown; paint(); } }),
          h("button", { class: "icon-btn", title: t("Kopiuj hasło"), text: "⧉", onclick: () => copyField(id, "password", t("Hasło")) }),
          plug("qr_show") ? h("button", { class: "icon-btn", title: t("Pokaż jako kod QR"), text: "🔳", onclick: () => showQr(e) }) : null,
          plug("pick_chars") ? h("button", { class: "icon-btn", title: t("Wybrane znaki hasła (np. 3., 5. i 8.)"), text: "🔢", onclick: () => pickChars(e) }) : null,
          plug("phone_handoff") && !trash ? h("button", { class: "icon-btn", title: t("Hasło na telefon (kod QR, przez Wi-Fi)"), text: "📱", onclick: () => phoneHandoff(e) }) : null,
          plug("family_share") && !trash ? h("button", { class: "icon-btn", title: t("Udostępnij domownikowi"), text: "👪", onclick: () => sendToFamily(e) }) : null,
          plug("secure_send") && !trash ? h("button", { class: "icon-btn", title: t("Bezpieczny link – jednorazowy link do hasła dla kogoś spoza KeyStead"), text: "✉", onclick: () => secureSend(e) }) : null)));
    } else add(strip, h("div", { class: "secret-cell" }, h("div", { class: "lbl", text: t("Hasło") }), h("div", { class: "hint", text: t("Brak hasła") })));
    if (e.totp_secret) {
      const code = h("div", { class: "totp-code", text: "––– –––" });
      const holder = h("div");
      const tick = async () => {
        const otp = await call("totp_code", { secret: e.totp_secret });
        code.textContent = otp.code ? `${otp.code.slice(0, 3)} ${otp.code.slice(3)}` : t("błędny klucz");
        fill(holder, ring(otp.remaining));
      };
      tick();
      totpTimer = setInterval(tick, 1000);
      add(strip, h("div", { class: "secret-cell totp-cell", title: t("Kliknij, aby skopiować kod"), onclick: () => copyField(id, "totp", t("Kod 2FA")) },
        holder, h("div", {}, h("div", { class: "lbl", text: t("Kod 2FA") }), code)));
    }
    add(d, strip);
  }

  const rows = [];
  if (e.username) rows.push(fieldRow(t("Login"), e.username, { copy: () => copyField(id, "username", t("Login")) }));
  if (e.url) rows.push(fieldRow(t("Adres"), e.url, { link: true, copy: () => copyField(id, "url", t("Adres")) }));
  const exp = plug("expiry") ? expiryOf(e.custom_fields) : null;
  const sshKey = plug("ssh_agent") && sshKeyOf(e.custom_fields);
  for (const [k, v] of e.custom_fields) {
    if (exp?.iso && isExpiryField(k)) continue;
    if (sshKey && isSshField(k)) continue;
    const secret = /pin|has[łl]o|password|cvv|cvc|kod|secret|klucz/i.test(k);
    rows.push(fieldRow(k, v, { secret, copy: () => copyField(id, k, k) }));
  }
  if (exp?.iso) {
    const l = expiryLabel(exp.iso);
    add(d, h("p", { class: "expiry-line " + l.kind, text: l.text }));
  }
  if (sshKey) {
    const card = sshKeyCard(id);
    add(d, card);
    const off = onSshKeys(() => (card.isConnected ? card.refresh() : off()));
  }
  if (rows.length) add(d, h("div", { class: "fields" }, rows));
  if (e.notes) add(d, h("div", { class: "section-title", text: t("Notatki") }), h("div", { class: "notes selectable", text: e.notes }));
  if (e.tags.length) add(d, h("div", { class: "tags" }, e.tags.map((tag) => h("span", { class: "tag", text: `#${tag}` }))));

  // załączniki
  add(d, h("div", { class: "section-title", text: t("Załączniki") }));
  const atts = h("div", { class: "fields" });
  for (const a of e.attachments) {
    add(atts, h("div", { class: "att" }, h("span", { text: "📎" }), h("span", { class: "name", text: a.name, title: a.name }), h("span", { class: "size", text: formatSize(a.size || 0) }),
      h("button", { class: "btn small ghost", text: t("Otwórz"), onclick: async () => { try { await call("open_attachment", { entryId: id, attId: a.id }); } catch (x) { toast(errorText(x), true); } } }),
      h("button", { class: "btn small ghost", text: t("Zapisz…"), onclick: async () => {
        const target = await pickSave(t("Zapisz załącznik"), a.name);
        if (target) { try { await call("save_attachment", { entryId: id, attId: a.id, target }); toast(t("Załącznik zapisany")); } catch (x) { toast(errorText(x), true); } }
      } }),
      trash ? null : h("button", { class: "icon-btn", title: t("Usuń załącznik"), text: "✕", onclick: async () => {
        if (await confirmBox(t("Usuń załącznik"), t("Usunąć „{name}”?", { name: a.name }), t("Usuń"), true)) { await call("remove_attachment", { entryId: id, attId: a.id }); renderDetail(); }
      } })));
  }
  if (!trash) add(atts, h("div", { class: "att" }, h("button", { class: "link", text: t("+ Dodaj plik (do 10 MB)"), onclick: async () => {
    const path = await pickFile(t("Dodaj załącznik"));
    if (!path) return;
    try { await call("add_attachment", { entryId: id, path }); toast(t("Załącznik dodany")); renderDetail(); } catch (x) { alertBox(t("Nie udało się dodać załącznika"), errorText(x)); }
  } })));
  add(d, atts);

  if (e.password_history.length) {
    const box = h("div", { class: "fields", hidden: true });
    for (const p of [...e.password_history].reverse()) {
      add(box, h("div", { class: "history-row" }, h("span", { class: "when", text: formatDate(p.archived_at) }), h("span", { class: "pw selectable", text: p.password || "" })));
    }
    add(d, h("button", { class: "link section-title", style: { display: "block" }, text: t("Poprzednie hasła ({password_historyCount})", { password_historyCount: e.password_history.length }), onclick: () => { box.hidden = !box.hidden; } }), box);
  }
  add(d, h("div", { class: "stamps", text: t("Utworzono {formatDate} · zmieniono {formatDate2}", { formatDate: formatDate(e.created_at), formatDate2: formatDate(e.updated_at) }) }));
  add(els.detail, d);
  loadIcons();
}

function syncBanner() {
  const st = els.sync?.dataset.state;
  if (st === "conflict") {
    return h("div", { class: "banner bad" }, h("p", { text: els.sync.title }),
      h("button", { class: "btn small", text: t("Rozwiąż"), onclick: () => openSyncPanel(refreshAll) }));
  }
  if (st === "revoked") return h("div", { class: "banner bad" }, h("p", { text: els.sync.title }), h("button", { class: "btn small", text: t("Zablokuj"), onclick: () => view.onLock() }));
  return null;
}

async function welcome() {
  const v = await alertBox(t("Sejf gotowy"), t("Twój sejf jest zaszyfrowany (Argon2id + AES-256-GCM).\n\nZalecamy od razu zapisać kod odzyskiwania: Ustawienia → Bezpieczeństwo. Bez niego zapomniane hasło główne oznacza utratę danych."));
  if (v) openSettings(refreshAll, { section: "security" });
}

export function mainShortcuts(e) {
  if (!els.search?.isConnected || document.querySelector(".drawer, .modal-wrap")) return false;
  const k = e.key.toLowerCase();
  if (e.ctrlKey && k === "f") { e.preventDefault(); els.search.focus(); els.search.select(); return true; }
  if (e.ctrlKey && k === "n") { e.preventDefault(); newEntry(); return true; }
  if (e.ctrlKey && e.shiftKey && k === "c" && view.selected) { e.preventDefault(); copyField(view.selected, "username", t("Login")); return true; }
  if (e.ctrlKey && k === "c" && view.selected && !window.getSelection().toString() && document.activeElement?.tagName !== "INPUT") {
    e.preventDefault(); copyField(view.selected, "password", t("Hasło")); return true;
  }
  return false;
}
