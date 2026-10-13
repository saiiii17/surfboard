// Sessions, kept on the server.
//
// They used to be a signed cookie and nothing else: `userId.expiry.signature`.
// That is cheap and survives restarts, but it has one flaw that matters for an
// app holding somebody's WhatsApp -- a session cannot be taken away. A cookie
// copied off a borrowed laptop stayed valid for thirty days. Changing the
// password did not stop it. There was no way to see where you were signed in,
// and no way to end it.
//
// So the cookie now carries a random identifier and nothing else, and the
// session itself lives here. That buys four things the old design could not:
//
//   Revocation. Sign out this device, or every device. Changing a password ends
//   every other session, because the usual reason to change one is that you
//   think somebody has it.
//
//   Timeouts the server enforces. An idle session expires even if the cookie
//   says otherwise, which a cookie-only design cannot do -- the expiry it
//   checks is the one the holder of the cookie presents.
//
//   Device binding. A session is tied to a fingerprint of the browser that
//   created it, so a stolen cookie replayed from somewhere else is refused.
//
// The identifier is 256 bits from the CSPRNG -- far past the 64 bits OWASP asks
// for -- and carries no meaning at all. It is looked up, never parsed.
//
// Stored as one encrypted file. A restart does not sign anyone out, which is the
// one virtue of the old design worth keeping.
const crypto = require("crypto");
const path = require("path");
const crypt = require("./crypt");
const secrets = require("./secrets");

const FILE = process.env.SESSIONS_FILE || path.join(secrets.DATA_DIR, "sessions.json");

// Idle: how long a session may sit untouched. Absolute: how long it may live at
// all, however busy. OWASP suggests tighter numbers for a bank; this is a tool
// somebody keeps open beside their work all day and opens on a phone at the
// quay, and a session that dies at lunchtime would be turned off by whoever
// had to live with it. Twelve hours idle and thirty days absolute is the
// compromise, and both are configurable for a deployment that wants stricter.
const IDLE_MS = Number(process.env.SESSION_IDLE_HOURS || 12) * 3600e3;
const ABSOLUTE_MS = Number(process.env.SESSION_DAYS || 30) * 864e5;

// A cap per account, oldest dropped first. Stops the file growing without limit
// and means a script hammering sign-in cannot fill the volume.
const MAX_PER_USER = Number(process.env.SESSIONS_PER_USER || 10);

const now = () => Date.now();

let warnedUnreadable = false;

function load() {
  let raw;
  try {
    raw = crypt.readJson(FILE, null);
  } catch (e) {
    // Sessions are disposable. An accounts file that will not decrypt is a
    // reason to stop and ask for the right key; a sessions file that will not
    // decrypt means nothing worse than everybody signing in again -- so it must
    // not take every request down with it. Said once, then treated as empty.
    if (!warnedUnreadable) {
      warnedUnreadable = true;
      console.warn(`  [sessions] ${(e && e.message) || e} — starting with no sessions; everyone signs in again`);
    }
    return {};
  }
  return raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
}

const save = (all) => crypt.writeJson(FILE, all);

// What a browser is, for the purpose of noticing that it changed. The user agent
// only -- not the IP, which moves every time a phone changes cell and would end
// a session on the walk to the car.
const deviceOf = (req) => crypt.fingerprint(String((req && req.headers && req.headers["user-agent"]) || ""), "device");

// Written next to each session so the list is readable without storing the
// full user-agent string, which is itself a tracking surface.
function describeDevice(ua) {
  const s = String(ua || "");
  const os = /iPhone|iPad/i.test(s) ? "iPhone" : /Android/i.test(s) ? "Android"
    : /Mac OS X|Macintosh/i.test(s) ? "Mac" : /Windows/i.test(s) ? "Windows"
      : /Linux/i.test(s) ? "Linux" : "";
  const app = /Edg\//.test(s) ? "Edge" : /OPR\//.test(s) ? "Opera" : /Chrome\//.test(s) ? "Chrome"
    : /Firefox\//.test(s) ? "Firefox" : /Safari\//.test(s) ? "Safari" : "";
  return [app, os].filter(Boolean).join(" on ") || "Unknown browser";
}

// Dropped on every read, so expiry is enforced by the server rather than
// trusted to whatever the cookie claims.
function prune(all) {
  const t = now();
  let changed = false;
  for (const [sid, s] of Object.entries(all)) {
    if (!s || t > s.absoluteExpiry || t - s.lastSeen > IDLE_MS) { delete all[sid]; changed = true; }
  }
  return changed;
}

function create(userId, req) {
  const all = load();
  prune(all);
  const sid = crypto.randomBytes(32).toString("base64url");   // 256 bits
  const ua = String((req && req.headers && req.headers["user-agent"]) || "");
  all[sid] = {
    userId: String(userId),
    device: deviceOf(req),
    deviceName: describeDevice(ua),
    createdAt: now(),
    lastSeen: now(),
    absoluteExpiry: now() + ABSOLUTE_MS,
  };
  // Oldest first past the cap, so signing in on an eleventh device ends the
  // session nobody has touched since March rather than refusing the sign-in.
  const mine = Object.entries(all)
    .filter(([, s]) => s.userId === String(userId))
    .sort((a, b) => a[1].lastSeen - b[1].lastSeen);
  while (mine.length > MAX_PER_USER) delete all[mine.shift()[0]];
  save(all);
  return sid;
}

// The account id behind a session id, or null. Touches lastSeen, which is what
// makes the idle timeout a sliding window.
//
// `req` is used to check the session is being presented by the browser that
// created it. A cookie lifted from one machine and replayed from another has a
// different fingerprint and is refused -- and, because that is a signal and not
// a mistake, the session is destroyed rather than merely denied.
function resolve(sid, req) {
  const id = String(sid || "");
  if (!id) return null;
  const all = load();
  const pruned = prune(all);
  const s = all[id];
  if (!s) { if (pruned) save(all); return null; }

  if (s.device !== deviceOf(req)) {
    delete all[id];
    save(all);
    return { revoked: true, reason: "device" };
  }

  // Written back at most once a minute. Every request would mean a file write
  // per request, which on a volume is slow and wears it out for no gain.
  if (now() - s.lastSeen > 60e3 || pruned) {
    s.lastSeen = now();
    save(all);
  } else {
    s.lastSeen = now();
  }
  return { userId: s.userId, sid: id };
}

function destroy(sid) {
  const all = load();
  if (!all[String(sid)]) return false;
  delete all[String(sid)];
  save(all);
  return true;
}

// Everything for one account. The reason to change a password is usually that
// somebody else might have it, so that is one of the places this is called.
// `except` keeps the session doing the asking alive, or the act of securing an
// account would sign you out of it.
function destroyAllFor(userId, { except = "" } = {}) {
  const all = load();
  let n = 0;
  for (const [sid, s] of Object.entries(all)) {
    if (s.userId !== String(userId) || sid === except) continue;
    delete all[sid];
    n++;
  }
  if (n) save(all);
  return n;
}

const countFor = (userId) => Object.values(load()).filter((s) => s.userId === String(userId)).length;

module.exports = {
  FILE, IDLE_MS, ABSOLUTE_MS, MAX_PER_USER,
  create, resolve, destroy, destroyAllFor, countFor,
  describeDevice,
};
