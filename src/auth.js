// Signing in.
//
// This file answers one question -- who is making this request -- and authz.js
// decides what they may do with it.
//
// It used to answer that question from the cookie alone: `userId.expiry.mac`,
// signed with a key derived from the admin password. Two things were wrong with
// that. The cookie could not be revoked, so a copied one was good for a month
// whatever anybody did about it. And the signing key was the password, so
// learning the password was enough to mint a session for any account without
// signing in at all.
//
// Now the cookie carries a random identifier and nothing else, the session lives
// in sessions.js where it can be listed and ended, and the signing key is random
// and unrelated to anybody's password.
//
// One consequence worth knowing: the first deploy after this change signs
// everybody out, because the old cookies name no session that exists. That is
// the correct behaviour for a change of session system, and it happens once.
const crypto = require("crypto");
const users = require("./users");
const sessions = require("./sessions");
const secrets = require("./secrets");
const audit = require("./audit");

// __Host- is a browser-enforced promise: the cookie must be Secure, must have
// Path=/, and must carry no Domain -- which means no sibling subdomain can set
// or overwrite it. On a shared hosting domain, where the neighbours are other
// people's apps on sister subdomains, that is worth having. It requires HTTPS,
// so plain HTTP keeps the unprefixed name and both are read.
const NAME = "sb_session";
const HOST_NAME = `__Host-${NAME}`;
// Read as well as the current ones, so a session from the version before this
// is recognised as "not a session" and cleared rather than confusing anybody.
const LEGACY_NAMES = ["acm_session"];

const DAYS = Number(process.env.SESSION_DAYS || 30);

const isHttps = (req) =>
  String(req.headers["x-forwarded-proto"] || "").split(",")[0].trim() === "https" ||
  Boolean(req.socket && req.socket.encrypted);

// Sign-in is on if there is any reason for it to be: an admin email, the older
// single APP_PASSWORD, or accounts already on disk. Only a machine with none of
// those -- a developer's laptop, a test run -- is open.
//
// APP_PASSWORD counts deliberately. The deployed site has it set and no
// ADMIN_EMAIL, and forgetting it here would have turned the password off on the
// next deploy and left the broker's chats on a public URL.
function enabled() {
  if (process.env.AUTH_OFF === "1") return false;
  if (String(process.env.ADMIN_EMAIL || "").trim()) return true;
  if (String(process.env.APP_PASSWORD || "").trim()) return true;
  try { return users.list().length > 0; } catch { return false; }
}

// Who a request with no sign-in counts as while the server is open. An admin, so
// local development and the test suites behave as they always did.
const DEV_ADMIN = Object.freeze({ id: "dev", email: "dev@localhost", name: "Developer", role: "admin", status: "active" });

// ---- the cookie -------------------------------------------------------------

function sessionCookie(req, user) {
  const sid = sessions.create(user.id, req);
  return { header: cookieHeader(req, sid), sid };
}

function cookieHeader(req, sid) {
  const https = isHttps(req);
  const name = https ? HOST_NAME : NAME;
  const bits = [
    `${name}=${sid}`,
    "Path=/",
    "HttpOnly",
    // Lax rather than Strict on purpose. Strict would withhold the cookie on
    // the first request after following a link from anywhere else -- an email,
    // a bookmark on a phone home screen -- and land a signed-in person on the
    // sign-in page. The cross-site hole Strict would close is closed instead by
    // the Origin check in httpguard.js, which does not cost that.
    "SameSite=Lax",
    `Max-Age=${DAYS * 86400}`,
  ];
  if (https) bits.push("Secure");
  return bits.join("; ");
}

// Cleared under every name this app has used, and on both schemes, so no stale
// cookie can survive a sign-out and be presented later.
function clearCookie(req) {
  const https = isHttps(req);
  const out = [];
  for (const n of [NAME, ...LEGACY_NAMES]) {
    out.push(`${n}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`);
  }
  if (https) out.push(`${HOST_NAME}=; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=0`);
  return out;
}

function readCookie(req) {
  const jar = String(req.headers.cookie || "");
  for (const n of [HOST_NAME, NAME]) {
    const m = jar.match(new RegExp(`(?:^|;\\s*)${n.replace(/[-[\]{}()*+?.\\^$|]/g, "\\$&")}=([^;]+)`));
    if (m) return m[1];
  }
  return null;
}

// The account behind this request, or null. The account is re-read every time,
// so suspending somebody takes effect on their next click rather than whenever
// their cookie happens to run out.
function whoami(req) {
  if (!enabled()) return DEV_ADMIN;
  const sid = readCookie(req);
  if (!sid) return null;
  const s = sessions.resolve(sid, req);
  if (!s) return null;
  if (s.revoked) {
    // The cookie was presented by a different browser than the one it was
    // issued to. The session is already gone; this is worth a line in the log.
    audit.record("session.device", { ip: ipOf(req) });
    return null;
  }
  const u = users.findById(s.userId);
  if (!u) return null;                       // deleted since signing in
  return { ...users.publicView(u), sid: s.sid };
}

const ipOf = (req) => String(req.headers["x-forwarded-for"] || (req.socket && req.socket.remoteAddress) || "")
  .split(",")[0].trim();

// ---- The two-step sign-in for the admin ------------------------------------
// Password first. If the account is the admin and has 2FA on, the password alone
// yields a short-lived ticket rather than a session, and the code redeems it.
// The ticket is signed, carries its own expiry and is not a session: on its own
// it opens nothing.
const TICKET_SECONDS = 180;
const mac = (data) => crypto.createHmac("sha256", secrets.sessionKey()).update(String(data)).digest("base64url");

function makeTicket(user) {
  const exp = Date.now() + TICKET_SECONDS * 1000;
  const body = `2fa.${user.id}.${exp}`;
  return `${body}.${mac(body)}`;
}

function readTicket(ticket) {
  const parts = String(ticket || "").split(".");
  if (parts.length !== 4 || parts[0] !== "2fa") return null;
  const [, uid, exp, sig] = parts;
  if (!(Number(exp) > Date.now())) return null;
  const want = Buffer.from(mac(`2fa.${uid}.${exp}`));
  const got = Buffer.from(sig);
  if (want.length !== got.length || !crypto.timingSafeEqual(want, got)) return null;
  return uid;
}

// ---- throttling --------------------------------------------------------------
//
// Two separate limits, because each covers the other's blind spot.
//
// By address: ten attempts a minute. Cheap, and stops a single machine grinding.
// It is not enough on its own, because the address comes from X-Forwarded-For,
// which the client supplies -- anyone willing to vary it is not limited at all.
//
// By account: five failures and the account stops answering for a quarter of an
// hour, then an hour, then six. This one cannot be dodged by changing address,
// because the thing being counted is the account being guessed at. It is the
// limit that actually protects a password.
//
// Held in memory. A restart clears it, which is a real limitation and the reason
// every lockout is also written to the audit log, where a restart does not reach.
const attempts = new Map();
const LOGIN_LIMIT = Number(process.env.LOGIN_ATTEMPTS_PER_MIN || 10);

function allowAttempt(ip, kind = "login", limit = LOGIN_LIMIT) {
  const key = `${kind}:${ip}`;
  const now = Date.now();
  const recent = (attempts.get(key) || []).filter((t) => now - t < 60_000);
  if (recent.length >= limit) { attempts.set(key, recent); return false; }
  recent.push(now);
  attempts.set(key, recent);
  return true;
}

const failures = new Map();
const FAIL_WINDOW_MS = 15 * 60e3;
const FAIL_THRESHOLD = Number(process.env.LOCKOUT_AFTER || 5);
// Each further threshold of failures costs longer. The last step repeats, so
// somebody grinding away is held at six hours rather than released.
const LOCK_STEPS_MS = [15 * 60e3, 60 * 60e3, 6 * 3600e3];

const accountKey = (email) => `a:${String(email || "").trim().toLowerCase()}`;

// How long this account is locked for, in seconds, or 0.
function lockedFor(email) {
  const f = failures.get(accountKey(email));
  if (!f || !f.until) return 0;
  const left = f.until - Date.now();
  if (left <= 0) return 0;
  return Math.ceil(left / 1000);
}

function noteFailure(email) {
  const key = accountKey(email);
  const now = Date.now();
  const f = failures.get(key) || { count: 0, firstAt: now, until: 0, locks: 0 };
  // A fresh window once the old one has gone quiet, so yesterday's typo does
  // not count towards today's lockout.
  if (now - f.firstAt > FAIL_WINDOW_MS && !f.until) { f.count = 0; f.firstAt = now; }
  f.count++;
  if (f.count >= FAIL_THRESHOLD) {
    const step = LOCK_STEPS_MS[Math.min(f.locks, LOCK_STEPS_MS.length - 1)];
    f.until = now + step;
    f.locks++;
    f.count = 0;
    f.firstAt = now;
    failures.set(key, f);
    return Math.ceil(step / 1000);
  }
  failures.set(key, f);
  return 0;
}

// A real sign-in clears the count. Someone who gets it right on the fourth go
// should not be one typo away from a lockout for the rest of the day.
const clearFailures = (email) => failures.delete(accountKey(email));

// Readable for a message: "try again in 15 minutes".
function waitText(seconds) {
  if (seconds <= 90) return `${seconds} seconds`;
  const mins = Math.ceil(seconds / 60);
  if (mins < 90) return `${mins} minutes`;
  return `${Math.ceil(mins / 60)} hours`;
}

// Only for the tests, which need to arrive at a known state.
function resetThrottles() { attempts.clear(); failures.clear(); }

module.exports = {
  enabled, whoami, sessionCookie, cookieHeader, clearCookie, readCookie, ipOf,
  allowAttempt, lockedFor, noteFailure, clearFailures, waitText, resetThrottles,
  makeTicket, readTicket, DEV_ADMIN,
  NAME, HOST_NAME, LEGACY_NAMES, isHttps,
};
