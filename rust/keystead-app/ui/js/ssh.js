// Wtyczka „Klucze SSH w sejfie”: pole klucza w formularzu, karta w szczegółach wpisu, opcje agenta i zgoda na użycie.
import { h, add, fill } from "./dom.js";
import { call, on, toast, errorText, modal, confirmBox, alertBox, pickFile } from "./api.js";
import { t, tn, tr } from "./i18n.js";

export const SSH_FIELD = "Klucz SSH";
const ALIASES = [SSH_FIELD, "SSH key"];
export const isSshField = (k) => ALIASES.includes(k);

/** Tekst klucza z pól wpisu (pierwsze niepuste pole „Klucz SSH” albo „SSH key”). */
export function sshKeyOf(fields) {
  for (const name of ALIASES) {
    const f = fields.find(([k, v]) => k === name && v.trim());
    if (f) return f[1];
  }
  return "";
}

// ------------------------------------------------------------ formularz wpisu
/**
 * Wiersz „Klucz SSH” w formularzu. `ctx`: password() – hasło wpisu (hasło klucza), comment() – komentarz nowego
 * klucza, onFile(name) – po wczytaniu pliku (np. nazwa wpisu z nazwy pliku).
 * Zwraca { row, value(), check() } – check() przed zapisem: true = można zapisać.
 */
export function sshKeyEditor(initial, ctx) {
  let text = initial ? initial.trim() + "\n" : "";
  let publicLine = "";
  let seq = 0;
  const status = h("p", { class: "ssh-status" });
  const pubBtn = h("button", { class: "btn small", type: "button", text: t("📋 Klucz publiczny"), disabled: true, onclick: async () => {
    try { await call("ssh_copy_public_line", { line: publicLine }); toast(t("Klucz publiczny skopiowany – wklej go na serwerze do ~/.ssh/authorized_keys")); }
    catch (e) { toast(errorText(e), true); }
  } });

  const paint = async () => {
    const mine = ++seq;
    publicLine = "";
    pubBtn.disabled = true;
    if (!text) { status.className = "ssh-status muted"; status.textContent = t("Brak klucza"); return; }
    status.className = "ssh-status muted";
    status.textContent = t("Sprawdzanie klucza…");
    try {
      const k = await call("ssh_key_inspect", { text, password: ctx.password() });
      if (mine !== seq) return;
      publicLine = k.public;
      pubBtn.disabled = false;
      status.className = "ssh-status ok";
      status.textContent = `✓ ${k.description} · ${k.fingerprint}${k.comment ? " · " + k.comment : ""}`;
    } catch (e) {
      if (mine !== seq) return;
      status.className = "ssh-status warn";
      status.textContent = `⚠️ ${errorText(e)}`;
    }
  };
  const set = (v) => { text = v.trim() ? v.trim() + "\n" : ""; ctx.onChange?.(text); paint(); };

  const loadFile = async () => {
    const path = await pickFile(t("Plik klucza prywatnego SSH"), [{ name: "Klucze SSH", extensions: ["ppk", "pem", "key", "*"] }]);
    if (!path) return;
    try {
      set(await call("ssh_key_read_file", { path }));
      ctx.onFile?.(path.split(/[\\/]/).pop());
    } catch (e) { alertBox(t("Klucz SSH"), errorText(e)); }
  };
  const generate = async () => {
    if (text && !(await confirmBox(t("Klucz SSH"), t("Zastąpić obecny klucz nowym?"), t("Zastąp"), true))) return;
    set(await call("ssh_key_generate", { comment: ctx.comment() }));
    alertBox(t("Klucz SSH"), t("Utworzono nowy klucz Ed25519. Skopiuj klucz publiczny i dodaj go na serwerze (plik ~/.ssh/authorized_keys), a potem zapisz wpis."));
  };

  const row = h("div", { class: "field" },
    h("span", { text: t("🗝️ Klucz SSH (hasło klucza = pole „Hasło” powyżej)") }),
    h("div", { class: "card ssh-card" }, status,
      h("div", { class: "row-btns" },
        h("button", { class: "btn small primary", type: "button", text: t("📂 Wczytaj plik…"), onclick: loadFile }),
        h("button", { class: "btn small", type: "button", text: t("✨ Nowy klucz"), onclick: generate }),
        pubBtn,
        h("button", { class: "icon-btn", type: "button", title: t("Usuń klucz z wpisu"), text: "✕", onclick: () => set("") }))));
  paint();

  return {
    row,
    repaint: paint,
    value: () => text,
    async check() {
      if (!text) return true;
      try { await call("ssh_key_inspect", { text, password: ctx.password() }); return true; }
      catch (e) { return confirmBox(t("Klucz SSH"), t("Tego klucza SSH nie da się teraz użyć:\n{error}\n\nZapisać wpis mimo to?", { error: errorText(e) }), t("Zapisz mimo to")); }
    },
  };
}

// ------------------------------------------------------------ szczegóły wpisu
/** Karta klucza w szczegółach wpisu (stan z agenta: gotowy / błąd / wczytywanie). */
export function sshKeyCard(entryId) {
  const info = h("b");
  const detail = h("p", { class: "hint" });
  const copy = h("button", { class: "btn small", text: t("📋 Klucz publiczny"), onclick: async () => {
    try { await call("ssh_copy_public", { id: entryId }); toast(t("Klucz publiczny skopiowany – wklej go na serwerze do ~/.ssh/authorized_keys")); }
    catch (e) { toast(errorText(e), true); }
  } });
  const card = h("div", { class: "card ssh-card" }, h("div", { class: "lbl", text: t("🗝️ Klucz SSH") }), info, detail, h("div", { class: "row-btns" }, copy));
  const refresh = async () => {
    let k;
    try { k = await call("ssh_entry_key", { id: entryId }); } catch (e) { info.textContent = errorText(e); return; }
    copy.disabled = k.state !== "ok";
    if (k.state === "ok") {
      info.className = "";
      info.textContent = `${k.description}  ·  ${k.fingerprint}`;
      detail.textContent = k.channels.length
        ? t("{comment} – dostępny dla: {join}", { comment: k.comment, join: k.channels.join(", ") })
        : t("{comment} – agent SSH nie działa (szczegóły: Ustawienia → Wtyczki)", { comment: k.comment });
    } else if (k.state === "error") {
      info.className = "danger-text";
      info.textContent = t("⚠️ Klucza nie można użyć");
      detail.textContent = k.error;
    } else {
      info.className = "muted";
      info.textContent = t("Wczytywanie klucza…");
      detail.textContent = "";
    }
  };
  refresh();
  card.refresh = refresh;
  return card;
}

// ------------------------------------------------------------ opcje w szufladzie wtyczek
const CHANNEL_TEXT = {
  openssh: {
    running: t("✓ ssh, scp, ssh-add, git (Windows OpenSSH): działa"),
    busy: t("⚠️ Windows OpenSSH: kanał zajęty – działa usługa „OpenSSH Authentication Agent”. Wyłącz ją w Usługach Windows, żeby ssh brał klucze z KeyStead."),
    stopped: t("Windows OpenSSH: włączy się po zapisaniu wtyczek"),
  },
  pageant: {
    running: t("✓ PuTTY, WinSCP, TortoiseGit (Pageant): działa"),
    busy: t("⚠️ PuTTY: działa już Pageant – zamknij go, żeby PuTTY brał klucze z KeyStead."),
    stopped: t("PuTTY/Pageant: włączy się po zapisaniu wtyczek"),
  },
};

export function agentOptions() {
  const box = h("div", { class: "plugin-options" });
  (async () => {
    let s;
    try { s = await call("ssh_agent_status"); } catch { return; }
    const sw = h("input", { type: "checkbox", checked: s.confirm, onchange: async (e) => {
      try { await call("ssh_agent_set_confirm", { on: e.target.checked }); } catch (x) { toast(errorText(x), true); e.target.checked = !e.target.checked; }
    } });
    fill(box,
      h("div", { class: "check" }, sw, h("span", { text: t("Pytaj o zgodę przy każdym użyciu klucza"), onclick: () => sw.click() })),
      h("p", { class: "hint", text: t("Bez tej opcji KeyStead tylko pokazuje powiadomienie, który program użył klucza.") }),
      ["openssh", "pageant"].map((ch) => {
        const st = s[ch];
        return h("p", { class: "hint " + (st === "running" ? "ok-text" : st === "stopped" ? "" : "warn-text"),
          text: CHANNEL_TEXT[ch][st] || t("⚠️ Nie udało się uruchomić ({ch}).", { ch }) });
      }));
  })();
  // kliknięcia w opcjach nie mogą przełączać pola wyboru wtyczki (cała karta to <label>)
  box.addEventListener("click", (e) => { if (e.target.tagName !== "INPUT") e.preventDefault(); e.stopPropagation(); });
  return box;
}

// ------------------------------------------------------------ zdarzenia agenta
let started = false;
const keyListeners = new Set();
export const onSshKeys = (cb) => { keyListeners.add(cb); return () => keyListeners.delete(cb); };

export function initSshEvents() {
  if (started) return;
  started = true;
  on("ssh-used", (p) => toast(t("🗝️ {program} użył klucza „{title}”", { program: p.program, title: p.title })));
  on("ssh-keys", () => keyListeners.forEach((cb) => cb()));
  on("ssh-confirm", async (p) => {
    const body = h("p", { class: "selectable", "data-ssh": String(p.id),
      text: t("Program {program} chce użyć klucza SSH „{title}” ({fingerprint}).\n\nZezwolić?", { program: p.program, title: p.title, fingerprint: p.fingerprint }) });
    const v = await modal({ title: t("Użycie klucza SSH"), body, buttons: [{ label: t("Odmów"), value: false }, { label: t("Zezwól"), value: true, kind: "primary" }] });
    call("ssh_confirm", { id: p.id, ok: v === true }).catch(() => {});
  });
  // bez odpowiedzi w 60 s (albo po blokadzie) okno pytania znika – agent już odmówił
  on("ssh-confirm-done", (p) => {
    document.querySelector(`[data-ssh="${p.id}"]`)?.closest(".modal")?.querySelector(".row .btn")?.click();
  });
}
