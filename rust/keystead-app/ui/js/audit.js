// Audyt bezpieczeństwa: wynik, wyciekłe / powtórzone / słabe / stare hasła, brak 2FA, daty ważności.
import { h, add, fill } from "./dom.js";
import { call, on, toast, errorText } from "./api.js";
import { openDrawer } from "./drawer.js";
import { t, tn, tr } from "./i18n.js";

const GROUPS = [
  ["breached", t("Wyciekłe hasła"), t("Zmień je od razu – są w słownikach atakujących.")],
  ["reused", t("Powtórzone hasła"), t("Wyciek jednego konta otwiera pozostałe.")],
  ["weak", t("Słabe hasła"), t("Łatwe do odgadnięcia – wygeneruj nowe.")],
  ["stale", t("Stare hasła"), t("Niezmieniane od ponad pół roku.")],
  ["missing_totp", t("Brak 2FA"), t("Zalecenie: włącz kody jednorazowe tam, gdzie serwis to umożliwia.")],
];

export async function openAudit(onSelect) {
  const body = h("div", { class: "audit" });
  const drawer = openDrawer({ title: t("Audyt bezpieczeństwa"), body });
  const consent = await call("breach_consent").catch(() => null);

  const progress = h("p", { class: "hint" });
  const result = h("div");
  const hibpBox = h("input", { type: "checkbox", checked: consent !== false });
  const run = async () => {
    fill(result);
    progress.textContent = hibpBox.checked ? t("Sprawdzanie haseł (w tym wycieków)…") : t("Sprawdzanie haseł…");
    runBtn.disabled = true;
    const stop = await on("audit-progress", (p) => { progress.textContent = t("Sprawdzono {done} z {total}…", { done: p.done, total: p.total }); });
    try {
      const r = await call("run_audit", { checkHibp: hibpBox.checked });
      progress.textContent = r.hibp_failures && hibpBox.checked
        ? t("Nie udało się sprawdzić wycieków dla {hibp_failures} haseł (brak połączenia z Have I Been Pwned).", { hibp_failures: r.hibp_failures }) : "";
      render(result, r, (id) => { drawer.close(true); onSelect(id); });
    } catch (e) {
      progress.textContent = errorText(e);
    } finally {
      stop();
      runBtn.disabled = false;
    }
  };
  const runBtn = h("button", { class: "btn primary", text: t("Sprawdź ponownie"), onclick: run });

  add(body,
    h("div", { class: "card" },
      h("label", { class: "check" }, hibpBox, h("span", { text: t("Sprawdzaj wycieki (Have I Been Pwned)") })),
      h("p", { class: "hint", text: t("Hasła nie opuszczają komputera – do usługi trafia tylko 5 pierwszych znaków ich skrótu SHA-1.") }),
      h("label", { class: "check" },
        h("input", { type: "checkbox", checked: consent === true, onchange: async (e) => {
          try { await call("set_breach_consent", { agreed: e.target.checked }); toast(e.target.checked ? t("Monitorowanie wycieków włączone") : t("Monitorowanie wycieków wyłączone")); }
          catch (err) { toast(errorText(err), true); }
        } }),
        h("span", { text: t("Sprawdzaj automatycznie raz dziennie i powiadamiaj o nowych wyciekach") })),
      runBtn, progress),
    result);
  run();
}

function scoreRing(score, color) {
  const r = 34, c = 2 * Math.PI * r;
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 80 80");
  svg.setAttribute("class", "score-ring");
  for (const [cls, dash] of [["track", 0], ["val", c * (1 - score / 100)]]) {
    const ci = document.createElementNS(ns, "circle");
    ci.setAttribute("cx", 40); ci.setAttribute("cy", 40); ci.setAttribute("r", r); ci.setAttribute("class", cls);
    if (cls === "val") { ci.setAttribute("stroke-dasharray", c); ci.setAttribute("stroke-dashoffset", dash); ci.style.stroke = color; }
    svg.append(ci);
  }
  return svg;
}

function render(box, r, onSelect) {
  const byType = (kind) => r.issues.filter((i) => i.issue_type === kind);
  add(box, h("div", { class: "card audit-score" },
    h("div", { class: "ring-wrap" }, scoreRing(r.score, r.rating_color), h("span", { class: "score", text: r.score })),
    h("div", {},
      h("h4", { text: r.rating_label, style: { color: r.rating_color } }),
      h("p", { text: r.total_entries ? t("{total_entries} wpisów · {attention} wymaga uwagi", { total_entries: r.total_entries, attention: r.attention }) : t("Sejf jest pusty.") }))));

  if (r.expiry.length) {
    add(box, h("div", { class: "card" }, h("h4", { text: t("Daty ważności haseł") }),
      r.expiry.map((x) => h("button", { class: "issue", onclick: () => onSelect(x.entry_id) },
        h("span", { class: "sev " + (x.status === "expired" ? "critical" : "medium") }),
        h("span", { class: "grow" }, h("b", { text: x.entry_title }),
          h("span", { class: "hint", text: x.days < 0 ? t(" – wygasło {p} dni temu", { p: -x.days }) : x.days === 0 ? t(" – wygasa dziś") : t(" – wygasa za {days} dni", { days: x.days }) }))))));
  }
  for (const [type, title, hint] of GROUPS) {
    const items = byType(type);
    if (!items.length) continue;
    add(box, h("div", { class: "card" },
      h("h4", {}, title, h("span", { class: "badge" + (type === "breached" ? " critical" : ""), text: items.length })),
      h("p", { class: "hint", text: hint }),
      items.map((i) => h("button", { class: "issue", title: i.description, onclick: () => onSelect(i.entry_id) },
        h("span", { class: "sev " + i.severity }),
        h("span", { class: "grow" }, h("b", { text: i.entry_title }), h("span", { class: "hint", text: i.entry_username ? ` · ${i.entry_username}` : "" }),
          h("div", { class: "hint", text: i.description }))))));
  }
  if (!r.issues.length && !r.expiry.length && r.total_entries) add(box, h("p", { class: "hint", text: t("Nie znaleziono problemów. 👏") }));
}
