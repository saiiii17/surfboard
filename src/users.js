// Accounts.
//
// Two kinds of person use this. the owner is the admin: his account sees the C5 and
// C3 reading, the vessel matches and the broadcast tools. Everybody else is a
// customer who gets the broadcast tools and nothing else -- not a hidden tab,
// nothing. That separation is enforced in authz.js on every request; this file
// only decides who someone is.
//
// Stored as one file. There are tens of accounts, not thousands, and a file
// small enough to hold in your head is worth more here than a database.
//
// The file is encrypted at rest (crypt.js), because it holds every customer's
// address and the admin's two-factor secret. Passwords were never in it -- only
// a scrypt hash and its salt -- and the two-factor secret is sealed a second
// time inside the record, so even a decrypted copy of this file does not hand
// somebody the admin's codes.
//
// A file written before encryption existed is read as plain JSON and encrypted
// on the next write, so nothing has to be migrated by hand.
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const crypt = require("./crypt");

// DATA_DIR is the one place all of this lives by default, so moving it moves
// everything together. These used to default to ../data independently of it,
// which meant setting DATA_DIR alone moved the encryption key and left the
// data behind -- and the next boot could not read its own accounts.
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "..", "data");

const USERS_FILE = process.env.USERS_FILE || path.join(DATA_DIR, "users.json");

// scrypt with the parameters Node recommends: deliberately slow, so a stolen
// file cannot be brute-forced at speed. 64 MB of memory per hash.
const SCRYPT = { N: 16384, r: 8, p: 1, keylen: 64 };

function hashPassword(plain, salt = crypto.randomBytes(16).toString("hex")) {
  const key = crypto.scryptSync(String(plain), salt, SCRYPT.keylen, { N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p });
  return `scrypt$${salt}$${key.toString("hex")}`;
}

function verifyPassword(plain, stored) {
  const s = String(stored || "");
  const [scheme, salt, hex] = s.split("$");
  if (scheme !== "scrypt" || !salt || !hex) return false;
  const want = Buffer.from(hex, "hex");
  const got = crypto.scryptSync(String(plain), salt, want.length, { N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p });
  // Same length by construction, but checked so timingSafeEqual cannot throw.
  return want.length === got.length && crypto.timingSafeEqual(want, got);
}

// ---- what counts as an acceptable password ---------------------------------
//
// Following NIST SP 800-63B rather than the older habit of demanding a capital,
// a digit and a symbol. Those rules push people towards Passw0rd! -- short,
// predictable, and already in every cracking dictionary -- while banning the
// long memorable phrase that is actually strong. So: length, and a check
// against the passwords attackers try first. No composition rules.
//
// Twelve characters is the floor for anything somebody chooses here. The
// bootstrap admin created from ADMIN_PASSWORD is held to eight, because raising
// the bar on an environment variable that is already set would mean the admin
// account silently fails to exist on the next deploy and nobody can approve a
// single customer. That one is warned about at boot instead.
const MIN_PASSWORD = Number(process.env.MIN_PASSWORD || 12);
const MIN_PASSWORD_BOOTSTRAP = 8;

// The ones that turn up at the top of every breach corpus, plus the ones people
// reach for when a form demands a symbol, plus the words specific to this
// product. Not a dictionary -- a dictionary belongs in a file and this is the
// short list of things that must never be a password for an account that can
// broadcast to somebody's clients.
//
// A twelve-character floor means most of these would be refused on length
// anyway. The list earns its place because of how it is used: the password is
// reduced first -- padding stripped, repeats collapsed -- so "password123!",
// "Password" twice over and "letmein000000" are all recognised as the entry
// they are built from. That is the gap a plain exact-match list leaves, and it
// is the gap people walk through when a form tells them to make it longer.
const COMMON = new Set([
  "password", "password1", "password123", "passw0rd", "p@ssw0rd", "p@ssword",
  "123456", "1234567", "12345678", "123456789", "1234567890", "12345678910",
  "qwerty", "qwerty123", "qwertyuiop", "asdfghjkl", "zxcvbnm", "1q2w3e4r",
  "letmein", "welcome", "welcome1", "welcome123", "admin", "admin123", "administrator",
  "iloveyou", "monkey", "dragon", "sunshine", "princess", "football", "baseball",
  "abc123", "abcd1234", "trustno1", "changeme", "secret", "login", "master",
  "whatsapp", "whatsapp123", "surfboard", "surfboard1", "surfboard123",
  "shipping", "capesize", "broadcast", "testtest", "test1234", "qazwsxedc",
  "administrator", "passwordpassword", "qwerty123456", "iloveyou123",
  "thisisapassword", "mypassword", "newpassword", "oldpassword", "temppassword",
]);

// Keyboard runs, which people reach for to make something longer. Checked as
// substrings because "myqwertyuiopkey" is not a password.
const KEYBOARD = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890", "qazwsxedc", "1qaz2wsx", "abcdefghij"];

// The forms of a password that are really the same password. Each reduction is
// checked against the common list, so padding and repetition do not launder a
// known-bad choice into an acceptable one.
function reductions(s) {
  const low = s.toLowerCase();
  const out = new Set([low]);
  // "password123", "password!!!", "password2024"
  out.add(low.replace(/[^a-z]+$/g, ""));
  out.add(low.replace(/^[^a-z]+/g, ""));
  // Letters only: "p@ssw0rd" does not become "password", but "pass.word" does.
  out.add(low.replace(/[^a-z]/g, ""));
  // The usual character swaps, so "p@ssw0rd1234" is recognised.
  const unleet = low.replace(/[@4]/g, "a").replace(/[0]/g, "o").replace(/[1!|]/g, "l")
    .replace(/[3]/g, "e").replace(/[5$]/g, "s").replace(/[7]/g, "t");
  out.add(unleet);
  out.add(unleet.replace(/[^a-z]/g, ""));
  // One block repeated to reach a length rule: "passwordpassword".
  for (const v of [...out]) {
    for (let len = 3; len <= v.length / 2; len++) {
      const block = v.slice(0, len);
      if (block.repeat(Math.ceil(v.length / len)).slice(0, v.length) === v) out.add(block);
    }
  }
  out.delete("");
  return out;
}

// Rejected with the reason, so the screen can say what to do instead of "invalid".
//
// `contextual` covers the checks that compare the password against who the
// person is -- their address, their name. Those are right for a password
// somebody types into a form, where the answer is "pick another one". They are
// wrong for the bootstrap admin, where the password arrives in an environment
// variable and the only thing a rejection can do is leave the deployment with
// no admin account and nobody able to approve a single customer. That failure
// mode is far worse than a password containing the word "admin", so the
// bootstrap keeps the hard floor and the common-password list and skips these.
function checkPassword(plain, { email = "", name = "", min = MIN_PASSWORD, contextual = true } = {}) {
  const s = String(plain == null ? "" : plain);
  if (s.length < min) throw new Error(`Use at least ${min} characters — a short phrase you will remember is ideal`);
  // Long enough to be a paste accident or an attempt to make scrypt do work.
  if (s.length > 200) throw new Error("That is longer than 200 characters");
  const low = s.toLowerCase();
  // Checked against every form of the password that is really the same one, so
  // padding a known-bad choice out to twelve characters does not get it past.
  for (const form of reductions(s)) {
    if (COMMON.has(form)) {
      throw new Error(form === low
        ? "That is one of the most commonly used passwords — please pick another"
        : `That is "${form}" with characters added, which is one of the first things anybody tries`);
    }
  }
  for (const run of KEYBOARD) {
    if (low.includes(run)) throw new Error(`"${run}" is a row of your keyboard — it is in every cracking list`);
  }
  // A password that is the address, or the name, is the first thing anybody tries.
  if (contextual) {
    const local = String(email || "").split("@")[0].toLowerCase();
    if (local.length >= 3 && low.includes(local)) throw new Error("Do not use your email address in your password");
    const first = String(name || "").trim().split(/\s+/)[0].toLowerCase();
    if (first.length >= 3 && low.includes(first)) throw new Error("Do not use your name in your password");
  }
  // "aaaaaaaaaaaa" clears a length rule and nothing else.
  if (new Set(s).size < 5) throw new Error("That is too repetitive — mix in some more characters");
  if (/^(.)\1+$/.test(s)) throw new Error("That is the same character repeated");
  return true;
}

// For the meter beside the box. Deliberately about length and variety, the two
// things that actually matter, and it never blocks -- checkPassword does that.
function strength(plain) {
  const s = String(plain || "");
  if (!s) return { score: 0, label: "" };
  let score = 0;
  if (s.length >= 12) score++;
  if (s.length >= 16) score++;
  if (s.length >= 24) score++;
  if (new Set(s).size >= 10) score++;
  if (/\s/.test(s)) score++;                       // a phrase, not a word
  if (COMMON.has(s.toLowerCase())) score = 0;
  const labels = ["Too weak", "Weak", "Fair", "Good", "Strong", "Very strong"];
  return { score: Math.min(score, 5), label: labels[Math.min(score, 5)] };
}

const normalise = (email) => String(email || "").trim().toLowerCase();

// The two-factor secret is the one value in here that is equivalent to a
// credential: with it, anybody can generate the admin's codes forever. The file
// is already encrypted, so this is a second wrapper -- it means a decrypted
// copy, an export or a stray console.log still does not give the secret away.
// A record written before this existed holds the bare secret; opening falls
// back to that, and the next write seals it.
function sealTotp(secret) {
  if (!secret) return "";
  try { return "sealed:" + crypt.sealString(String(secret)); } catch { return String(secret); }
}
function openTotp(stored) {
  const s = String(stored || "");
  if (!s) return "";
  if (!s.startsWith("sealed:")) return s;
  try { return crypt.openString(s.slice(7)); } catch { return ""; }
}

function load() {
  // readJson throws when a file exists but will not decrypt. That must not be
  // swallowed: returning [] would read as "no accounts yet" and invite
  // ensureAdmin to write a brand new admin over the top of real accounts.
  const raw = crypt.readJson(USERS_FILE, []);
  return Array.isArray(raw) ? raw : [];
}

// Encrypted, written to a neighbour and renamed, so a crash midway cannot leave
// a half-written accounts file and lock everyone out.
const save = (users) => (crypt.writeJson(USERS_FILE, users), users);

// What a request handler is allowed to see. Never includes the password hash or
// the 2FA secret -- those exist only inside this file.
function publicView(u) {
  if (!u) return null;
  return {
    id: u.id,
    email: u.email,
    name: u.name || "",
    role: u.role,
    status: u.status,
    twoFactor: Boolean(u.totpSecret),
    createdAt: u.createdAt || "",
    approvedAt: u.approvedAt || "",
    lastLoginAt: u.lastLoginAt || "",
    passwordChangedAt: u.passwordChangedAt || "",
  };
}

const findByEmail = (email) => load().find((u) => u.email === normalise(email)) || null;
const findById = (id) => load().find((u) => u.id === String(id)) || null;
const list = () => load().map(publicView);

function createUser({ email, password, name = "", role = "user", status = "pending",
  minPassword = MIN_PASSWORD, contextualPasswordChecks = true }) {
  const addr = normalise(email);
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(addr)) throw new Error("That does not look like an email address");
  checkPassword(password, { email: addr, name, min: minPassword, contextual: contextualPasswordChecks });
  const users = load();
  if (users.some((u) => u.email === addr)) throw new Error("There is already an account with that email");
  const user = {
    id: "u" + crypto.randomBytes(8).toString("hex"),
    email: addr,
    name: String(name || "").trim().slice(0, 80),
    role: role === "admin" ? "admin" : "user",
    // A new customer waits for the owner: an account that cannot sign in yet cannot
    // start a WhatsApp session or see anything at all.
    status,
    password: hashPassword(password),
    createdAt: new Date().toISOString(),
    approvedAt: status === "active" ? new Date().toISOString() : "",
  };
  users.push(user);
  save(users);
  return publicView(user);
}

function update(id, change) {
  const users = load();
  const i = users.findIndex((u) => u.id === String(id));
  if (i < 0) throw new Error("No such account");
  users[i] = { ...users[i], ...change };
  save(users);
  return publicView(users[i]);
}

function setStatus(id, status) {
  if (!["pending", "active", "suspended"].includes(status)) throw new Error("Unknown status");
  const u = findById(id);
  if (!u) throw new Error("No such account");
  // The last admin must not be able to lock themselves out.
  if (u.role === "admin" && status !== "active") throw new Error("The admin account cannot be suspended");
  return update(id, { status, approvedAt: status === "active" ? (u.approvedAt || new Date().toISOString()) : u.approvedAt });
}

function setPassword(id, plain) {
  const u = findById(id);
  if (!u) throw new Error("No such account");
  checkPassword(plain, { email: u.email, name: u.name });
  // Refusing a change to the password already in use: somebody changing it
  // because they think it is known must actually change it.
  if (verifyPassword(plain, u.password)) throw new Error("That is the password you are already using");
  return update(id, { password: hashPassword(plain), passwordChangedAt: new Date().toISOString() });
}

function remove(id) {
  const u = findById(id);
  if (!u) throw new Error("No such account");
  if (u.role === "admin") throw new Error("The admin account cannot be deleted");
  save(load().filter((x) => x.id !== String(id)));
  return true;
}

// Returns the account when the password is right AND the account may sign in.
// A pending or suspended account is refused with its own reason, so the owner can
// tell a customer why rather than guessing.
function authenticate(email, password) {
  const u = findByEmail(email);
  // Still hashes when there is no such account, so a missing address and a wrong
  // password take the same time and cannot be told apart.
  const ok = verifyPassword(password, u ? u.password : "scrypt$00$00");
  if (!u || !ok) return { ok: false, reason: "Wrong email or password" };
  if (u.status === "pending") return { ok: false, reason: "This account is waiting to be approved" };
  if (u.status === "suspended") return { ok: false, reason: "This account has been suspended" };
  return { ok: true, user: u };
}

// ---- Two-factor, for the admin only ----------------------------------------
// the owner's account reaches the broker's chat history and the vessel matching; a
// password alone is thin protection for that. Customers do not get this: they
// hold only their own broadcast lists, and a code they cannot receive would lock
// them out of a product they are paying for.

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function base32(buf) {
  let bits = 0, value = 0, out = "";
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

function unbase32(str) {
  let bits = 0, value = 0;
  const out = [];
  for (const ch of String(str).toUpperCase().replace(/[^A-Z2-7]/g, "")) {
    value = (value << 5) | B32.indexOf(ch);
    bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}

const newTotpSecret = () => base32(crypto.randomBytes(20));

// RFC 6238, the scheme every authenticator app implements: a 6-digit code from
// an HMAC of the 30-second counter.
function totpAt(secret, counter) {
  const key = unbase32(secret);
  const msg = Buffer.alloc(8);
  msg.writeUInt32BE(Math.floor(counter / 0x100000000), 0);
  msg.writeUInt32BE(counter % 0x100000000, 4);
  const mac = crypto.createHmac("sha1", key).update(msg).digest();
  const offset = mac[mac.length - 1] & 15;
  const code = ((mac[offset] & 0x7f) << 24 | mac[offset + 1] << 16 | mac[offset + 2] << 8 | mac[offset + 3]) % 1e6;
  return String(code).padStart(6, "0");
}

// One step either side, for a phone whose clock is slightly off.
function verifyTotp(secret, code, { at = Date.now(), window = 1 } = {}) {
  const given = String(code || "").replace(/\D/g, "");
  if (given.length !== 6 || !secret) return false;
  const step = Math.floor(at / 30000);
  for (let i = -window; i <= window; i++) {
    const want = Buffer.from(totpAt(secret, step + i));
    const got = Buffer.from(given);
    if (want.length === got.length && crypto.timingSafeEqual(want, got)) return true;
  }
  return false;
}

// What an authenticator app scans. The secret never leaves the server except
// here, once, while the admin is enrolling.
function totpUri(secret, email, issuer = "Surfboard") {
  return `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(email)}` +
    `?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
}

const needsTotp = (u) => Boolean(u && u.role === "admin" && u.totpSecret);
const totpSecretOf = (id) => openTotp((findById(id) || {}).totpSecret);
const enableTotp = (id, secret) => update(id, { totpSecret: sealTotp(secret), twoFactorAt: new Date().toISOString() });
const disableTotp = (id) => update(id, { totpSecret: "", twoFactorAt: "" });

// The admin account exists from the first boot, from the environment, so there
// is never a window where the site is up with no owner. ADMIN_PASSWORD is only
// read when the account is being created; changing it later is done in the app.
// Where an admin lands when the deployment only ever had one password and no
// email. Kept stable so the account is found again on the next boot.
const LEGACY_ADMIN_EMAIL = "admin@arrowcape.local";

let bootstrapWeak = false;
const adminPasswordIsWeak = () => bootstrapWeak;

function ensureAdmin() {
  // A deployment that predates accounts has APP_PASSWORD and nothing else. It
  // still needs an admin, or nobody could approve a single customer.
  const email = normalise(process.env.ADMIN_EMAIL) ||
    (String(process.env.APP_PASSWORD || "").trim() ? LEGACY_ADMIN_EMAIL : "");
  if (!email) return null;
  const existing = findByEmail(email);
  if (existing) {
    // Promote in place if the role was ever lost, but never reset the password.
    if (existing.role !== "admin" || existing.status !== "active") {
      return update(existing.id, { role: "admin", status: "active" });
    }
    return publicView(existing);
  }
  const password = process.env.ADMIN_PASSWORD || process.env.APP_PASSWORD || "";
  if (String(password).length < MIN_PASSWORD_BOOTSTRAP) return null;
  // Held to the lower floor deliberately -- see MIN_PASSWORD above. Flagged so
  // the boot log can say it out loud rather than leaving it at eight forever.
  if (String(password).length < MIN_PASSWORD) bootstrapWeak = true;
  return createUser({ email, password, name: process.env.ADMIN_NAME || "Admin",
    role: "admin", status: "active", minPassword: MIN_PASSWORD_BOOTSTRAP,
    contextualPasswordChecks: false });
}

const touchLogin = (id) => update(id, { lastLoginAt: new Date().toISOString() });

module.exports = {
  USERS_FILE, LEGACY_ADMIN_EMAIL,
  hashPassword, verifyPassword,
  list, findByEmail, findById, publicView,
  createUser, update, setStatus, setPassword, remove,
  authenticate, touchLogin, ensureAdmin,
  newTotpSecret, verifyTotp, totpUri, totpAt, needsTotp, totpSecretOf, enableTotp, disableTotp,
  checkPassword, strength, MIN_PASSWORD, MIN_PASSWORD_BOOTSTRAP, adminPasswordIsWeak, COMMON,
};
