// Encryption for everything this app keeps on disk.
//
// AES-256-GCM, a fresh 96-bit nonce per write, and the authentication tag kept
// with the ciphertext. GCM rather than CBC because it detects tampering: a file
// edited on the volume fails to open instead of opening as something else.
//
// The format, so a file found in ten years can still be read:
//
//   bytes 0..3    "SBE1"            magic, so a plaintext file is never mistaken
//                                   for an encrypted one or the other way round
//   bytes 4       version (1)
//   bytes 5..16   nonce (12 bytes)
//   bytes 17..32  GCM tag (16 bytes)
//   bytes 33..    ciphertext
//
// The magic is what makes migration safe. readJson looks at the first four
// bytes: encrypted files are decrypted, files written before any of this existed
// are read as plain JSON, and the next write encrypts them. Nobody has to run a
// migration, and a half-migrated data directory works throughout.
//
// The nonce is random rather than a counter. With a 96-bit random nonce the
// chance of a repeat only matters after billions of writes to the same key, and
// these files are written a few times a day.
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const secrets = require("./secrets");

const MAGIC = Buffer.from("SBE1", "ascii");
const VERSION = 1;
const NONCE = 12;
const TAG = 16;
const HEADER = MAGIC.length + 1 + NONCE + TAG;

const looksEncrypted = (buf) =>
  Buffer.isBuffer(buf) && buf.length >= HEADER && buf.subarray(0, 4).equals(MAGIC);

function encrypt(plain, key = secrets.dataKey()) {
  const data = Buffer.isBuffer(plain) ? plain : Buffer.from(String(plain), "utf8");
  const nonce = crypto.randomBytes(NONCE);
  const c = crypto.createCipheriv("aes-256-gcm", key, nonce);
  const body = Buffer.concat([c.update(data), c.final()]);
  return Buffer.concat([MAGIC, Buffer.from([VERSION]), nonce, c.getAuthTag(), body]);
}

function decrypt(buf, key = secrets.dataKey()) {
  if (!looksEncrypted(buf)) throw new Error("not an encrypted file");
  const version = buf[MAGIC.length];
  if (version !== VERSION) throw new Error(`encrypted with a newer format (v${version})`);
  const nonce = buf.subarray(5, 5 + NONCE);
  const tag = buf.subarray(5 + NONCE, HEADER);
  const d = crypto.createDecipheriv("aes-256-gcm", key, nonce);
  d.setAuthTag(tag);
  // final() is where a wrong key or an edited file is caught.
  return Buffer.concat([d.update(buf.subarray(HEADER)), d.final()]);
}

// ---- files -------------------------------------------------------------------

// Written to a neighbour and renamed. A crash halfway through must not leave a
// truncated accounts file, and with encryption it must not leave one that no
// longer decrypts -- that would be data loss, not a glitch.
function writeFileAtomic(file, buf, { mode = 0o600 } = {}) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.tmp`;
  const fd = fs.openSync(tmp, "w", mode);
  try {
    fs.writeSync(fd, buf);
    // Forced to the platter before the rename, so a power cut cannot leave the
    // directory entry pointing at a file whose contents never landed.
    try { fs.fsyncSync(fd); } catch { /* not supported everywhere */ }
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmp, file);
  try { fs.chmodSync(file, mode); } catch { /* best effort */ }
}

function writeBuffer(file, buf) {
  writeFileAtomic(file, encrypt(buf));
}

// Returns { value, wasPlaintext } so a caller can re-write a legacy file once
// and move it under encryption without a migration step.
function readRaw(file) {
  const buf = fs.readFileSync(file);
  if (!looksEncrypted(buf)) return { buf, wasPlaintext: true, staleKey: false };
  try { return { buf: decrypt(buf), wasPlaintext: false, staleKey: false }; }
  catch (first) {
    // The current key cannot open it. Before giving up, try the keys that are
    // allowed to read but never to write -- the generated key left on the
    // volume from before DATA_KEY was set, and DATA_KEY_OLD during a rotation.
    // See secrets.fallbackKeys(): without this, setting DATA_KEY on a running
    // deployment -- which is the advice -- would make every existing file
    // unreadable.
    for (const key of secrets.fallbackKeys()) {
      try {
        const out = decrypt(buf, key);
        // Flagged so the next write moves it onto the current key, which is
        // what makes this a migration rather than a permanent dependency on
        // an old key still being around.
        return { buf: out, wasPlaintext: false, staleKey: true };
      } catch { /* try the next one */ }
    }
    throw first;
  }
}

// The two calls the rest of the app uses. Everything about encryption, legacy
// files and atomic writes stays in here.
// `onStaleKey` is called when the file opened only with a fallback key, so the
// caller can write it back under the current one.
function readJson(file, fallback = null) {
  let got;
  try { got = readRaw(file); }
  catch (e) {
    // A missing file is ordinary. A file that will not decrypt is not, and
    // returning the fallback silently would look like "no accounts yet" and
    // invite the app to create a fresh admin over the top of real data.
    if (e && e.code === "ENOENT") return fallback;
    if (/unable to authenticate|not an encrypted file|newer format/i.test(String(e && e.message))) {
      throw new Error(`${path.basename(file)} will not decrypt — wrong DATA_KEY, or the file was altered`);
    }
    return fallback;
  }
  let value;
  try { value = JSON.parse(got.buf.toString("utf8")); }
  catch { return fallback; }
  // Opened with a key we are no longer writing with, so move it across now --
  // while the old key is still available. Leaving it until "some later write"
  // risks the old key being removed first.
  if (got.staleKey) {
    try { writeJson(file, value); } catch { /* it still read, which is what matters */ }
  }
  return value;
}

function writeJson(file, value) {
  writeBuffer(file, Buffer.from(JSON.stringify(value, null, 2), "utf8"));
  return value;
}

// True when the file on disk is still plaintext, so a caller can say so.
function isPlaintextOnDisk(file) {
  try { return !looksEncrypted(fs.readFileSync(file)); } catch { return false; }
}

// Encrypt a file that is still in the clear, leaving its contents alone. Used at
// boot to bring an older data directory up to date.
function encryptInPlace(file) {
  let buf;
  try { buf = fs.readFileSync(file); } catch { return false; }
  if (looksEncrypted(buf)) return false;
  writeBuffer(file, buf);
  return true;
}

// ---- for things that are not whole files ------------------------------------
// A short string encrypted to text, for a value that has to sit inside a bigger
// document: a two-factor secret inside an account record, say.
const sealString = (s) => encrypt(String(s)).toString("base64");
const openString = (s) => decrypt(Buffer.from(String(s), "base64")).toString("utf8");

// A one-way, keyed fingerprint. For values that must be comparable but never
// readable -- which browser a session came from, which address an audit line
// refers to. Keyed with the data key so a stolen log cannot be brute-forced
// against a list of likely inputs.
function fingerprint(value, scope = "fp") {
  return crypto.createHmac("sha256", secrets.dataKey())
    .update(`${scope}:${String(value || "")}`).digest("base64url").slice(0, 16);
}

module.exports = {
  encrypt, decrypt, looksEncrypted,
  readJson, writeJson, readRaw, writeBuffer, writeFileAtomic,
  isPlaintextOnDisk, encryptInPlace,
  sealString, openString, fingerprint,
  MAGIC, HEADER,
};
