// An append-only record of everything that touches an account or its data.
//
// Without this, the honest answer to "has anyone else been in my account?" is
// "there is no way to tell". With it the answer is a list. That is the whole
// purpose: not compliance paperwork, but the ability to notice.
//
// What goes in: sign-ins and the ones that failed, lockouts, password and
// two-factor changes, sessions started and ended, accounts approved, suspended
// or deleted, broadcasts sent and recalled, conversations opened, exports taken,
// data wiped. What is refused goes in too -- a customer reaching for the
// broker's chats is exactly the line worth having.
//
// What does not go in: message text, attachments, and phone numbers in the
// clear. An audit trail that quotes the messages is a second copy of the data it
// is supposed to be protecting. Counts, list names and fingerprints instead.
//
// One file per day, each line a sealed record, encrypted with the same key as
// everything else. Append-only in the sense that this module only ever adds:
// nothing here edits or removes a line, and old days are removed whole by the
// retention job rather than rewritten.
const fs = require("fs");
const path = require("path");
const crypt = require("./crypt");
const secrets = require("./secrets");

const DIR = process.env.AUDIT_DIR || path.join(secrets.DATA_DIR, "audit");
const KEEP_DAYS = Number(process.env.AUDIT_KEEP_DAYS || 400);

// Every event this app records, with how it reads in a list. Declared rather
// than free text so the log stays greppable and a typo cannot invent a new
// category that nobody ever looks at.
const EVENTS = {
  "signin.ok": "Signed in",
  "signin.failed": "Wrong password",
  "signin.2fa.failed": "Wrong two-factor code",
  "signin.locked": "Sign-in blocked — too many attempts",
  "signin.unknown": "Sign-in attempted for an address with no account",
  "session.revoked": "A session was ended",
  "session.revoked.all": "Signed out everywhere",
  "session.device": "A session was refused — different browser",
  "signout": "Signed out",
  "password.changed": "Password changed",
  "2fa.enabled": "Two-factor turned on",
  "2fa.disabled": "Two-factor turned off",
  "account.registered": "Account requested",
  "account.approved": "Account approved",
  "account.suspended": "Account suspended",
  "account.deleted": "Account deleted",
  "authz.refused": "Refused — not available on that account",
  "wa.linked": "WhatsApp linked",
  "wa.unlinked": "WhatsApp unlinked",
  "wa.wiped": "WhatsApp session data wiped",
  "broadcast.sent": "Broadcast sent",
  "broadcast.recalled": "Broadcast recalled",
  "broadcast.failed": "Broadcast failed",
  "data.exported": "Data exported",
  "data.deleted": "Data deleted",
  "retention.purged": "Old data removed automatically",
};

const dayFile = (d = new Date()) => path.join(DIR, `${d.toISOString().slice(0, 10)}.log`);

// Anything that might carry a phone number, an address or message text is
// scrubbed before it is written, whatever the caller passed.
const PHONE = /\+?\d[\d\s()‑.-]{6,}\d/g;
const EMAIL = /[^\s@]+@[^\s@]+\.[^\s@]+/g;

function scrub(value, depth = 0) {
  if (depth > 6) return "…";
  if (value == null) return value;
  if (typeof value === "number" || typeof value === "boolean") return value;
  if (typeof value === "string") {
    return value
      .replace(EMAIL, (e) => `email:${crypt.fingerprint(e.toLowerCase(), "email")}`)
      .replace(PHONE, (p) => `number:${crypt.fingerprint(p.replace(/\D/g, ""), "phone")}`)
      .slice(0, 400);
  }
  if (Array.isArray(value)) return value.slice(0, 50).map((v) => scrub(v, depth + 1));
  if (typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value).slice(0, 40)) {
      // Never recorded, whatever it is called.
      if (/^(password|current|next|secret|totp|token|ticket|cookie|body|text|caption|message)$/i.test(k)) continue;
      out[k] = scrub(v, depth + 1);
    }
    return out;
  }
  return String(value).slice(0, 200);
}

// An address is kept as a fingerprint plus enough to recognise it -- the first
// character and the domain. "p…@gmail.com" is identifiable by its owner and
// useless to anyone else.
function maskEmail(email) {
  const s = String(email || "").trim().toLowerCase();
  if (!s.includes("@")) return s ? "someone" : "";
  const [local, domain] = s.split("@");
  return `${local.slice(0, 1)}…@${domain}`;
}

let warned = false;

// Never throws. A log that can take the request down with it is worse than no
// log, and an audit failure must not be a way to stop somebody signing in.
function record(event, { actor = null, ip = "", detail = {} } = {}) {
  try {
    const entry = {
      at: new Date().toISOString(),
      event: String(event),
      // Both: the id to join on, the mask to read.
      actorId: actor ? String(actor.id || "") : "",
      actor: actor ? maskEmail(actor.email) : "",
      role: actor ? String(actor.role || "") : "",
      // Where from, without keeping the address. Enough to see that six failed
      // sign-ins came from one place and the seventh did not.
      from: ip ? crypt.fingerprint(ip, "ip") : "",
      detail: scrub(detail),
    };
    fs.mkdirSync(DIR, { recursive: true, mode: 0o700 });
    fs.appendFileSync(dayFile(), crypt.encrypt(JSON.stringify(entry)).toString("base64") + "\n", { mode: 0o600 });
  } catch (e) {
    if (!warned) { warned = true; console.warn("  [audit] could not write the audit log:", (e && e.message) || e); }
  }
}

// Newest first. `days` bounds how far back to look so the admin screen never
// reads a year of files to show twenty lines.
function read({ days = 7, limit = 200, event = "", actorId = "" } = {}) {
  const out = [];
  for (let i = 0; i < days && out.length < limit * 4; i++) {
    const d = new Date(Date.now() - i * 864e5);
    let lines;
    try { lines = fs.readFileSync(dayFile(d), "utf8").split("\n"); } catch { continue; }
    for (const line of lines) {
      if (!line.trim()) continue;
      try {
        const e = JSON.parse(crypt.decrypt(Buffer.from(line, "base64")).toString("utf8"));
        if (event && e.event !== event) continue;
        if (actorId && e.actorId !== actorId) continue;
        out.push({ ...e, label: EVENTS[e.event] || e.event });
      } catch { /* a line written under a different key is skipped, not fatal */ }
    }
  }
  return out.sort((a, b) => String(b.at).localeCompare(String(a.at))).slice(0, limit);
}

// How many of each kind in the last stretch -- the shape of the thing, for a
// panel that has to say "nothing unusual" or "look at this".
function summary({ days = 7 } = {}) {
  const all = read({ days, limit: 5000 });
  const counts = {};
  for (const e of all) counts[e.event] = (counts[e.event] || 0) + 1;
  return {
    days,
    total: all.length,
    counts,
    failedSignins: counts["signin.failed"] || 0,
    refusals: counts["authz.refused"] || 0,
    lockouts: counts["signin.locked"] || 0,
    lastSignin: (all.find((e) => e.event === "signin.ok") || {}).at || "",
  };
}

// Days older than the retention window, removed whole. Returns what went, so
// the removal is itself an audited event.
function purge({ keepDays = KEEP_DAYS } = {}) {
  const cutoff = Date.now() - keepDays * 864e5;
  const gone = [];
  let files;
  try { files = fs.readdirSync(DIR); } catch { return gone; }
  for (const f of files) {
    const m = /^(\d{4}-\d{2}-\d{2})\.log$/.exec(f);
    if (!m) continue;
    if (Date.parse(m[1] + "T23:59:59Z") >= cutoff) continue;
    try { fs.rmSync(path.join(DIR, f), { force: true }); gone.push(m[1]); } catch { /* next time */ }
  }
  return gone;
}

module.exports = { record, read, summary, purge, maskEmail, scrub, EVENTS, DIR, KEEP_DAYS };
