// The keys everything else is built on.
//
// Two of them, and they do different jobs:
//
//   The session key signs session cookies. It used to be derived from a hash of
//   ADMIN_EMAIL and APP_PASSWORD, which meant the password and the cookie
//   signing key were the same secret: anyone who learned the password could mint
//   a valid session for any account without ever signing in. It is now a random
//   key with no relationship to anybody's password.
//
//   The data key encrypts what is written to disk -- accounts, two-factor
//   secrets, broadcast lists full of clients' phone numbers.
//
// Each is read from the environment first and generated once if it is not there.
// A generated key is written to the data directory with owner-only permissions
// and reused on every later boot, because a key that changed on restart would
// sign everyone out and, worse, make yesterday's encrypted files unreadable.
//
// WHERE THE DATA KEY LIVES DECIDES WHAT ENCRYPTION BUYS YOU, and it is worth
// being straight about it:
//
//   DATA_KEY set in the environment -- the key is not on the disk it protects.
//   A copied volume, a leaked backup or a snapshot is then genuinely unreadable
//   without the hosting account. This is the mode to run in.
//
//   No DATA_KEY -- the key sits beside the data it encrypts. That still protects
//   against a single file going astray: a users.json pasted into a chat, an
//   attachment on a support ticket, a file committed by accident. It does not
//   protect against someone who has the whole volume.
//
// mode() reports which of those is true, the boot log says it out loud, and the
// security page tells the owner rather than implying a guarantee that is not there.
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "..", "data");
const KEY_DIR = process.env.KEY_DIR || path.join(DATA_DIR, "keys");

const KEY_BYTES = 32;   // AES-256, and 256 bits of HMAC key

// Noted while the keys are being resolved and reported by describe(), so a
// deployment never runs in a weaker mode than the owner believes it is in.
const weak = new Set();
const unwritable = new Map();

// A key given in the environment may be hex, base64 or base64url -- whichever
// the hosting panel made it easy to paste. Anything that decodes to 32 bytes is
// taken as a key; anything else is stretched with a KDF rather than refused, so
// a short DATA_KEY is weak but never silently wrong.
function parseKey(given, label) {
  const s = String(given || "").trim();
  if (!s) return null;
  for (const enc of ["hex", "base64url", "base64"]) {
    try {
      const b = Buffer.from(s, enc);
      if (b.length === KEY_BYTES && b.toString(enc).replace(/=+$/, "") === s.replace(/=+$/, "")) return b;
    } catch { /* try the next encoding */ }
  }
  // Not a 32-byte key in any encoding, so treat it as a passphrase. scrypt with
  // a fixed salt: the same passphrase must give the same key on every boot, or
  // nothing written yesterday opens today.
  const key = crypto.scryptSync(s, `surfboard:${label}`, KEY_BYTES, { N: 16384, r: 8, p: 1 });
  if (s.length < 32) weak.add(label);
  return key;
}

// Generated once and kept. Written 0600, in a directory created 0700, so a
// process running as another user on the same box cannot read it.
function persisted(name, label) {
  const file = path.join(KEY_DIR, name);
  try {
    const raw = fs.readFileSync(file, "utf8").trim();
    const b = Buffer.from(raw, "base64url");
    if (b.length === KEY_BYTES) return { key: b, generated: true, file };
  } catch { /* not there yet, or unreadable -- make one */ }
  const key = crypto.randomBytes(KEY_BYTES);
  try {
    fs.mkdirSync(KEY_DIR, { recursive: true, mode: 0o700 });
    // Written and renamed so a crash cannot leave a truncated key file, which
    // would lock the data away for good.
    const tmp = file + ".tmp";
    fs.writeFileSync(tmp, key.toString("base64url"), { mode: 0o600 });
    fs.renameSync(tmp, file);
    try { fs.chmodSync(file, 0o600); fs.chmodSync(KEY_DIR, 0o700); } catch { /* best effort on odd filesystems */ }
  } catch (e) {
    // Nowhere to keep it. Running on with a key that dies at restart would
    // encrypt today's data into something tomorrow cannot read, so this is
    // reported rather than swallowed.
    unwritable.set(label, String((e && e.message) || e));
  }
  return { key, generated: true, file };
}

const cache = new Map();

function keyFor(envName, fileName, label) {
  if (cache.has(label)) return cache.get(label);
  const fromEnv = parseKey(process.env[envName], label);
  const out = fromEnv
    ? { key: fromEnv, source: "environment", file: "" }
    : { ...persisted(fileName, label), source: "file" };
  cache.set(label, out);
  return out;
}

const sessionKey = () => keyFor("SESSION_SECRET", "session.key", "session").key;
const dataKey = () => keyFor("DATA_KEY", "data.key", "data").key;

// Keys that may open an existing file but are never used to write one.
//
// This exists for one specific journey, which is the journey everybody takes:
// deploy without DATA_KEY (a key is generated and kept on the volume), then
// later read the advice and set DATA_KEY properly. At that moment every file on
// the volume is encrypted under the generated key and the new one cannot open
// any of them -- so a sensible, recommended change would have bricked the
// deployment.
//
// Instead, reading tries the current key first and then these; writing always
// uses the current key. So the first write of each file quietly moves it onto
// the new key, and no migration step exists to be forgotten or got wrong.
//
// DATA_KEY_OLD covers the other direction: rotating from one explicit key to
// another. Set both for one deploy, then drop the old one.
function fallbackKeys() {
  const out = [];
  const old = parseKey(process.env.DATA_KEY_OLD, "data-old");
  if (old) out.push(old);
  // The generated key, if one was ever written. Read directly rather than
  // through keyFor, which would create one that did not exist.
  try {
    const raw = fs.readFileSync(path.join(KEY_DIR, "data.key"), "utf8").trim();
    const b = Buffer.from(raw, "base64url");
    if (b.length === KEY_BYTES && !b.equals(dataKey())) out.push(b);
  } catch { /* no generated key, or it is the current one */ }
  return out;
}

// Which of the two modes above this deployment is actually in, said plainly
// enough to put on a page the owner reads.
function mode() {
  const d = keyFor("DATA_KEY", "data.key", "data");
  const s = keyFor("SESSION_SECRET", "session.key", "session");
  return {
    encryptionAtRest: true,
    dataKeySource: d.source,
    sessionKeySource: s.source,
    // The honest headline.
    keySeparateFromData: d.source === "environment",
    weakPassphrase: [...weak],
    couldNotPersist: [...unwritable.entries()].map(([k, v]) => `${k}: ${v}`),
    keyDir: KEY_DIR,
  };
}

// One or two lines at boot. Silence here would let a deployment run for months
// in the weaker mode without anyone knowing which one it was in.
function describe() {
  const m = mode();
  const out = [];
  if (m.keySeparateFromData) {
    out.push("encryption at rest: on · key from the environment (not on the disk it protects)");
  } else {
    out.push(`encryption at rest: on · key stored at ${m.keyDir}`);
    out.push("   set DATA_KEY in the environment so a copied volume cannot be read");
  }
  if (m.sessionKeySource === "file") out.push("   set SESSION_SECRET too, or sessions end if the key file is lost");
  for (const w of m.weakPassphrase) out.push(`   ⚠  the ${w} key is a short passphrase — use 32 random bytes instead`);
  for (const u of m.couldNotPersist) out.push(`   ⚠  could not store the ${u} — data written now may not open after a restart`);
  return out;
}

module.exports = { sessionKey, dataKey, fallbackKeys, mode, describe, parseKey, KEY_BYTES, KEY_DIR, DATA_DIR };
