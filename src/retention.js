// Throwing things away on purpose.
//
// Data you no longer hold cannot leak, be subpoenaed, or be read by whoever
// turns up with the volume in three years. Everything here has a reason to be
// kept for a while and no reason to be kept forever, so each one gets a window
// and is removed when it closes.
//
// This runs itself: once a few seconds after boot, then once a day. Nobody has
// to remember, which is the only kind of retention policy that actually happens.
//
// The windows are deliberately generous, because this is a working tool and a
// broker looking back at a fixture from eight months ago is doing their job.
// Every one of them is an environment variable, so a deployment that wants to
// hold less can say so without a code change.
const fs = require("fs");
const path = require("path");
const audit = require("./audit");
const secrets = require("./secrets");

const DAY = 864e5;

const WINDOWS = {
  // The captured WhatsApp days behind the C5 reading and the C3 matching. This
  // is the broker's own working record and the longest-lived thing here.
  chats: Number(process.env.KEEP_CHAT_DAYS || 365),
  // Attachments already sent. The broadcast went out; the file was the vehicle.
  uploads: Number(process.env.KEEP_UPLOAD_DAYS || 30),
  // The generated digests, which can always be rebuilt from the chats.
  digests: Number(process.env.KEEP_DIGEST_DAYS || 120),
  // Model output cached to avoid paying for the same answer twice.
  cache: Number(process.env.KEEP_CACHE_DAYS || 60),
  // The audit log itself. Long, because its whole value is being able to look
  // back further than you remember.
  audit: Number(process.env.AUDIT_KEEP_DAYS || 400),
};

const dirOf = (envName, fallback) => process.env[envName] || path.join(secrets.DATA_DIR, fallback);

// Files in one directory older than `days`, by modification time. Only files
// whose name matches `match`, so nothing unexpected in a folder is destroyed on
// the strength of its timestamp.
function sweep(dir, days, match = /./) {
  const gone = [];
  if (!days || days <= 0) return gone;              // 0 means keep indefinitely
  const cutoff = Date.now() - days * DAY;
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return gone; }
  for (const e of entries) {
    if (!e.isFile() || !match.test(e.name)) continue;
    const full = path.join(dir, e.name);
    try {
      if (fs.statSync(full).mtimeMs >= cutoff) continue;
      fs.rmSync(full, { force: true });
      gone.push(e.name);
    } catch { /* next sweep will get it */ }
  }
  return gone;
}

// Runs every window and reports what went. Never throws: a retention sweep that
// can crash the server is a worse problem than the data it was tidying.
function run({ reason = "scheduled" } = {}) {
  const removed = {};
  try {
    const chats = sweep(dirOf("LIVE_STORE_DIR", "live"), WINDOWS.chats, /\.(json|jsonl|txt)$/);
    if (chats.length) removed.chats = chats.length;

    const uploads = sweep(dirOf("UPLOAD_DIR", "uploads"), WINDOWS.uploads);
    if (uploads.length) removed.uploads = uploads.length;

    const digests = sweep(dirOf("DIGEST_DIR", "digests"), WINDOWS.digests);
    if (digests.length) removed.digests = digests.length;

    for (const c of ["c3-cache", "c3-cache-anthropic"]) {
      const n = sweep(path.join(secrets.DATA_DIR, c), WINDOWS.cache);
      if (n.length) removed.cache = (removed.cache || 0) + n.length;
    }

    // Each customer's own uploads, in their own directory, on the same window.
    const customers = dirOf("USERS_DATA_DIR", "customers");
    try {
      for (const e of fs.readdirSync(customers, { withFileTypes: true })) {
        if (!e.isDirectory()) continue;
        const n = sweep(path.join(customers, e.name, "uploads"), WINDOWS.uploads);
        if (n.length) removed.customerUploads = (removed.customerUploads || 0) + n.length;
      }
    } catch { /* no customers yet */ }

    const days = audit.purge({ keepDays: WINDOWS.audit });
    if (days.length) removed.auditDays = days.length;
  } catch (e) {
    return { ok: false, error: String((e && e.message) || e), removed };
  }

  // Only recorded when something actually went, so the log is not one line a
  // day saying nothing happened.
  if (Object.keys(removed).length) audit.record("retention.purged", { detail: { reason, ...removed } });
  return { ok: true, removed, windows: WINDOWS };
}

let timer = null;

// Soon after boot so a long-running deployment never drifts, then daily.
// unref'd: a pending timer must not be the reason the process will not exit.
function schedule() {
  if (timer || process.env.RETENTION_OFF === "1") return;
  setTimeout(() => run({ reason: "boot" }), Number(process.env.RETENTION_BOOT_DELAY_MS || 20000)).unref();
  timer = setInterval(() => run({ reason: "daily" }), DAY);
  timer.unref();
}

module.exports = { run, schedule, sweep, WINDOWS };
