// The data-protection layer, checked piece by piece.
//
// Everything here is a property somebody is relying on: that a file on the
// volume cannot be read, that a cookie lifted off a laptop stops working, that
// the audit log does not quietly keep a copy of the messages it is logging. None
// of those is visible by looking at the app, so each one is asserted.
//
// Runs with its own temporary data directory and its own keys. Nothing here
// touches the real one.
const assert = require("assert");
const fs = require("fs");
const os = require("os");
const path = require("path");

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sec-test-"));
process.env.DATA_DIR = tmp;
process.env.KEY_DIR = path.join(tmp, "keys");
process.env.USERS_FILE = path.join(tmp, "users.json");
process.env.SESSIONS_FILE = path.join(tmp, "sessions.json");
process.env.AUDIT_DIR = path.join(tmp, "audit");
process.env.WA_PREWARM = "0";

const secrets = require("./secrets");
const crypt = require("./crypt");
const sessions = require("./sessions");
const audit = require("./audit");
const users = require("./users");
const guard = require("./httpguard");
const retention = require("./retention");

let n = 0;
const test = (name, fn) => {
  n++;
  try { fn(); console.log(`  ok   ${name}`); }
  catch (e) { console.log(`  FAIL ${name}\n       ${e.message}`); process.exitCode = 1; }
};

// A stand-in request. Only the headers and the socket are ever read.
const reqFrom = ({ ua = "TestBrowser/1.0", https = false, origin, referer, host = "app.example.com", method = "POST", xfh } = {}) => ({
  method,
  headers: {
    "user-agent": ua, host,
    ...(https ? { "x-forwarded-proto": "https" } : {}),
    ...(origin !== undefined ? { origin } : {}),
    ...(referer !== undefined ? { referer } : {}),
    ...(xfh ? { "x-forwarded-host": xfh } : {}),
  },
  socket: { encrypted: https },
});

// ---- encryption at rest ------------------------------------------------------
console.log("\nencryption at rest");

test("what goes in comes back out", () => {
  const secret = "C5 fixture · 180,000 dwt · $24,500 daily";
  assert.strictEqual(crypt.decrypt(crypt.encrypt(secret)).toString("utf8"), secret);
});

test("the ciphertext does not contain the plaintext", () => {
  const sealed = crypt.encrypt("sam@example.com +971501234567");
  const flat = sealed.toString("latin1");
  assert.ok(!flat.includes("sam@example.com"));
  assert.ok(!flat.includes("971501234567"));
});

test("the same text encrypts differently every time", () => {
  // A fresh nonce per write. Identical ciphertext would leak that two files
  // hold the same thing.
  const a = crypt.encrypt("same text").toString("base64");
  const b = crypt.encrypt("same text").toString("base64");
  assert.notStrictEqual(a, b);
});

test("a file edited on the volume refuses to open", () => {
  // This is why GCM and not CBC: tampering is detected rather than decrypting
  // to something else.
  const sealed = crypt.encrypt("the original");
  sealed[sealed.length - 1] ^= 0xff;
  assert.throws(() => crypt.decrypt(sealed), /unable to authenticate|bad decrypt/i);
});

test("a header edited on the volume refuses to open", () => {
  const sealed = crypt.encrypt("the original");
  sealed[10] ^= 0xff;                       // inside the nonce
  assert.throws(() => crypt.decrypt(sealed));
});

test("the wrong key cannot open it", () => {
  const other = require("crypto").randomBytes(32);
  assert.throws(() => crypt.decrypt(crypt.encrypt("mine"), other));
});

test("an encrypted file is recognisable as one, and plaintext is not", () => {
  assert.ok(crypt.looksEncrypted(crypt.encrypt("x")));
  assert.ok(!crypt.looksEncrypted(Buffer.from('{"a":1}')));
  assert.ok(!crypt.looksEncrypted(Buffer.from("")));
  assert.ok(!crypt.looksEncrypted(Buffer.from("SBE")));   // too short to be one
});

test("a file written before encryption existed is still readable", () => {
  // The migration has to be invisible, or every existing deployment loses its
  // accounts the day this ships.
  const f = path.join(tmp, "legacy.json");
  fs.writeFileSync(f, JSON.stringify({ kept: "yes" }));
  assert.deepStrictEqual(crypt.readJson(f), { kept: "yes" });
});

test("and the next write encrypts it", () => {
  const f = path.join(tmp, "legacy2.json");
  fs.writeFileSync(f, JSON.stringify({ kept: "yes" }));
  assert.ok(crypt.isPlaintextOnDisk(f));
  crypt.writeJson(f, { kept: "yes", now: 1 });
  assert.ok(!crypt.isPlaintextOnDisk(f));
  assert.deepStrictEqual(crypt.readJson(f), { kept: "yes", now: 1 });
});

test("encryptInPlace converts without changing the contents", () => {
  const f = path.join(tmp, "legacy3.json");
  fs.writeFileSync(f, JSON.stringify([1, 2, 3]));
  assert.strictEqual(crypt.encryptInPlace(f), true);
  assert.deepStrictEqual(crypt.readJson(f), [1, 2, 3]);
  // Already done, so nothing to do the second time.
  assert.strictEqual(crypt.encryptInPlace(f), false);
});

test("a file that will not decrypt is reported, not treated as missing", () => {
  // Returning the fallback here would read as "no accounts yet" and invite the
  // app to write a brand new admin over the top of real accounts.
  const f = path.join(tmp, "broken.json");
  const sealed = crypt.encrypt("{}");
  sealed[sealed.length - 1] ^= 0xff;
  fs.writeFileSync(f, sealed);
  assert.throws(() => crypt.readJson(f, { fallback: true }), /will not decrypt/);
});

test("a missing file is ordinary and gives the fallback", () => {
  assert.deepStrictEqual(crypt.readJson(path.join(tmp, "nope.json"), []), []);
});

test("files are written owner-only", () => {
  const f = path.join(tmp, "perm.json");
  crypt.writeJson(f, { a: 1 });
  assert.strictEqual(fs.statSync(f).mode & 0o777, 0o600);
});

test("a write leaves no temporary file behind", () => {
  const f = path.join(tmp, "atomic.json");
  crypt.writeJson(f, { a: 1 });
  assert.ok(!fs.readdirSync(tmp).some((x) => x.startsWith("atomic.json.") && x.endsWith(".tmp")));
});

// ---- introducing a key without bricking the data ----------------------------
// The journey everybody takes: deploy with no DATA_KEY so one is generated and
// kept on the volume, then read the advice and set DATA_KEY properly. At that
// moment every file is encrypted under the generated key. Without a read-only
// fallback, taking the recommended advice would make the whole deployment
// unreadable -- the worst possible outcome for doing the right thing.
console.log("\nchanging the key");

test("a file written under the generated key still opens once DATA_KEY is set", () => {
  const f = path.join(tmp, "migrate.json");
  // Written under the generated key, which is what secrets has been using.
  crypt.writeJson(f, { account: "kept" });
  const generated = fs.readFileSync(path.join(process.env.KEY_DIR, "data.key"), "utf8").trim();
  assert.ok(generated, "a key should have been generated by now");

  // Now a brand new DATA_KEY arrives. A fresh process is needed, because the
  // key is resolved once and cached.
  const { execFileSync } = require("child_process");
  const brandNew = require("crypto").randomBytes(32).toString("base64url");
  const probe = `
    const crypt = require(${JSON.stringify(path.join(__dirname, "crypt.js"))});
    const out = crypt.readJson(${JSON.stringify(f)}, null);
    console.log(JSON.stringify(out));
  `;
  const got = execFileSync(process.execPath, ["-e", probe], {
    env: { ...process.env, DATA_KEY: brandNew, KEY_DIR: process.env.KEY_DIR, WA_PREWARM: "0" },
    encoding: "utf8",
  });
  assert.deepStrictEqual(JSON.parse(got.trim()), { account: "kept" },
    "the old generated key must still be allowed to READ");

  // And reading it moved it onto the new key, so the generated one is no
  // longer needed. Checked by opening it with only the new key available.
  const probe2 = `
    const crypt = require(${JSON.stringify(path.join(__dirname, "crypt.js"))});
    console.log(JSON.stringify(crypt.readJson(${JSON.stringify(f)}, null)));
  `;
  const emptyKeyDir = fs.mkdtempSync(path.join(os.tmpdir(), "nokeys-"));
  const after = execFileSync(process.execPath, ["-e", probe2], {
    env: { ...process.env, DATA_KEY: brandNew, KEY_DIR: emptyKeyDir, WA_PREWARM: "0" },
    encoding: "utf8",
  });
  assert.deepStrictEqual(JSON.parse(after.trim()), { account: "kept" },
    "the file should have been re-written under the new key");
  try { fs.rmSync(emptyKeyDir, { recursive: true, force: true }); } catch { /* ignore */ }
});

test("DATA_KEY_OLD lets one explicit key be rotated to another", () => {
  const { execFileSync } = require("child_process");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "rotate-"));
  const f = path.join(dir, "rot.json");
  const keyA = require("crypto").randomBytes(32).toString("base64url");
  const keyB = require("crypto").randomBytes(32).toString("base64url");
  const cryptPath = JSON.stringify(path.join(__dirname, "crypt.js"));
  const run = (env, code) => execFileSync(process.execPath, ["-e", code],
    { env: { ...process.env, KEY_DIR: path.join(dir, "keys"), WA_PREWARM: "0", ...env }, encoding: "utf8" });

  run({ DATA_KEY: keyA }, `require(${cryptPath}).writeJson(${JSON.stringify(f)}, {v:1})`);

  // The new key alone cannot open it. The child reports the refusal on stdout
  // rather than throwing, so a passing test does not print a stack trace.
  const refused = run({ DATA_KEY: keyB }, `
    try { require(${cryptPath}).readJson(${JSON.stringify(f)}, null); console.log("OPENED"); }
    catch (e) { console.log("REFUSED: " + e.message); }
  `);
  assert.match(refused, /REFUSED: .*will not decrypt/, refused.trim());

  // ...but with the old one named as readable, it does.
  const got = run({ DATA_KEY: keyB, DATA_KEY_OLD: keyA },
    `console.log(JSON.stringify(require(${cryptPath}).readJson(${JSON.stringify(f)}, null)))`);
  assert.deepStrictEqual(JSON.parse(got.trim()), { v: 1 });

  // And afterwards the old key can be dropped.
  const after = run({ DATA_KEY: keyB },
    `console.log(JSON.stringify(require(${cryptPath}).readJson(${JSON.stringify(f)}, null)))`);
  assert.deepStrictEqual(JSON.parse(after.trim()), { v: 1 });
  try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* ignore */ }
});

test("a key that matches nothing is still refused", () => {
  // The fallback must not become a way to open anything with any key.
  const sealed = crypt.encrypt("secret");
  assert.throws(() => crypt.decrypt(sealed, require("crypto").randomBytes(32)));
});

// ---- fingerprints ------------------------------------------------------------
console.log("\nfingerprints");

test("the same value always fingerprints the same way", () => {
  assert.strictEqual(crypt.fingerprint("+971501234567", "phone"), crypt.fingerprint("+971501234567", "phone"));
});

test("a fingerprint does not contain what went into it", () => {
  const fp = crypt.fingerprint("sam@example.com", "email");
  assert.ok(!fp.includes("sam"));
  assert.ok(!fp.includes("example"));
});

test("the same value in two scopes gives two different fingerprints", () => {
  // So a number seen in an audit line cannot be matched against the same
  // number seen as a chat id.
  assert.notStrictEqual(crypt.fingerprint("x", "phone"), crypt.fingerprint("x", "chat"));
});

// ---- keys --------------------------------------------------------------------
console.log("\nkeys");

test("a key is generated once and reused", () => {
  const a = secrets.dataKey();
  const b = secrets.dataKey();
  assert.ok(a.equals(b), "a key that changed would make yesterday's files unreadable");
  assert.strictEqual(a.length, 32);
});

test("a generated key is stored owner-only, in an owner-only directory", () => {
  const f = path.join(process.env.KEY_DIR, "data.key");
  assert.ok(fs.existsSync(f), "the key should have been persisted");
  assert.strictEqual(fs.statSync(f).mode & 0o777, 0o600);
  assert.strictEqual(fs.statSync(process.env.KEY_DIR).mode & 0o777, 0o700);
});

test("a key from the environment is accepted as hex, base64 and base64url", () => {
  const raw = require("crypto").randomBytes(32);
  for (const enc of ["hex", "base64", "base64url"]) {
    const got = secrets.parseKey(raw.toString(enc), "t");
    assert.ok(got.equals(raw), `${enc} should round-trip`);
  }
});

test("a passphrase is stretched rather than refused, and deterministically", () => {
  // A short DATA_KEY is weak, but it must not be silently wrong -- the same
  // passphrase has to give the same key on every boot or nothing opens.
  const a = secrets.parseKey("a passphrase somebody typed", "t");
  const b = secrets.parseKey("a passphrase somebody typed", "t");
  assert.strictEqual(a.length, 32);
  assert.ok(a.equals(b));
});

test("the deployment can say which protection mode it is in", () => {
  const m = secrets.mode();
  assert.strictEqual(m.encryptionAtRest, true);
  // No DATA_KEY in this test, so the key is beside the data -- and it says so
  // rather than claiming a guarantee it cannot make.
  assert.strictEqual(m.dataKeySource, "file");
  assert.strictEqual(m.keySeparateFromData, false);
  assert.ok(secrets.describe().some((l) => /set DATA_KEY/.test(l)), "it should advise setting DATA_KEY");
});

// ---- sessions ----------------------------------------------------------------
console.log("\nsessions");

test("a session identifier is long, random and carries no meaning", () => {
  const sid = sessions.create("u1", reqFrom());
  assert.ok(sid.length >= 40, "256 bits, base64url");
  assert.ok(!sid.includes("u1"), "the account must not be readable from the cookie");
  assert.notStrictEqual(sid, sessions.create("u1", reqFrom()));
});

test("it resolves to the account that created it", () => {
  const sid = sessions.create("u2", reqFrom());
  assert.strictEqual(sessions.resolve(sid, reqFrom()).userId, "u2");
});

test("an identifier nobody issued resolves to nothing", () => {
  assert.strictEqual(sessions.resolve("a".repeat(43), reqFrom()), null);
  assert.strictEqual(sessions.resolve("", reqFrom()), null);
});

test("a cookie replayed from a different browser is refused", () => {
  const sid = sessions.create("u3", reqFrom({ ua: "Chrome on the real laptop" }));
  const out = sessions.resolve(sid, reqFrom({ ua: "Firefox somewhere else" }));
  assert.ok(out && out.revoked, "a stolen cookie should not work");
});

test("and that session is destroyed, not merely denied", () => {
  // A replay is a signal, not a mistake. Leaving the session alive would let
  // whoever has the cookie keep trying.
  const sid = sessions.create("u4", reqFrom({ ua: "the real one" }));
  sessions.resolve(sid, reqFrom({ ua: "the other one" }));
  assert.strictEqual(sessions.resolve(sid, reqFrom({ ua: "the real one" })), null);
});

test("signing out ends it on the server", () => {
  const sid = sessions.create("u5", reqFrom());
  assert.strictEqual(sessions.destroy(sid), true);
  assert.strictEqual(sessions.resolve(sid, reqFrom()), null);
  assert.strictEqual(sessions.destroy(sid), false);
});

test("signing out everywhere leaves the one asking alive", () => {
  const mine = sessions.create("u6", reqFrom());
  const phone = sessions.create("u6", reqFrom());
  const other = sessions.create("u7", reqFrom());
  assert.strictEqual(sessions.destroyAllFor("u6", { except: mine }), 1);
  assert.ok(sessions.resolve(mine, reqFrom()), "the current session must survive");
  assert.strictEqual(sessions.resolve(phone, reqFrom()), null);
  assert.ok(sessions.resolve(other, reqFrom()), "another account must be untouched");
});

test("a session knows what kind of browser it is, for the security log", () => {
  assert.strictEqual(sessions.describeDevice("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0) Safari/604.1"), "Safari on iPhone");
  assert.strictEqual(sessions.describeDevice("Mozilla/5.0 (Macintosh) Chrome/120"), "Chrome on Mac");
  assert.strictEqual(sessions.describeDevice(""), "Unknown browser");
});

test("sessions per account are capped, oldest dropped first", () => {
  const made = [];
  for (let i = 0; i < sessions.MAX_PER_USER + 3; i++) made.push(sessions.create("cap", reqFrom()));
  assert.strictEqual(sessions.countFor("cap"), sessions.MAX_PER_USER);
  assert.strictEqual(sessions.resolve(made[0], reqFrom()), null, "the oldest should have gone");
  assert.ok(sessions.resolve(made[made.length - 1], reqFrom()), "the newest should be there");
});

test("an idle session expires even though the cookie has not", () => {
  // The whole point of keeping sessions on the server: expiry the holder of the
  // cookie cannot argue with.
  const sid = sessions.create("idle", reqFrom());
  const all = JSON.parse(crypt.readRaw(sessions.FILE).buf.toString("utf8"));
  all[sid].lastSeen = Date.now() - sessions.IDLE_MS - 1000;
  crypt.writeJson(sessions.FILE, all);
  assert.strictEqual(sessions.resolve(sid, reqFrom()), null);
});

test("an absolute expiry ends a session however busy it has been", () => {
  const sid = sessions.create("old", reqFrom());
  const all = JSON.parse(crypt.readRaw(sessions.FILE).buf.toString("utf8"));
  all[sid].absoluteExpiry = Date.now() - 1000;
  crypt.writeJson(sessions.FILE, all);
  assert.strictEqual(sessions.resolve(sid, reqFrom()), null);
});

test("a sessions file that will not decrypt means sign in again, not a crash", () => {
  // Accounts are worth stopping for; sessions are not. Anyone can sign in
  // again, so an unreadable sessions file must never take requests down.
  const saved = fs.existsSync(sessions.FILE) ? fs.readFileSync(sessions.FILE) : null;
  const sealed = crypt.encrypt("{}");
  sealed[sealed.length - 1] ^= 0xff;
  fs.writeFileSync(sessions.FILE, sealed);
  assert.doesNotThrow(() => sessions.countFor("anyone"));
  assert.strictEqual(sessions.resolve("a".repeat(43), reqFrom()), null);
  // And it recovers: a new session can be created straight away.
  const sid = sessions.create("recovered", reqFrom());
  assert.strictEqual(sessions.resolve(sid, reqFrom()).userId, "recovered");
  if (saved) fs.writeFileSync(sessions.FILE, saved);
});

test("the session file is encrypted too", () => {
  sessions.create("enc", reqFrom());
  assert.ok(crypt.looksEncrypted(fs.readFileSync(sessions.FILE)));
});

// ---- the audit trail ---------------------------------------------------------
console.log("\nthe audit trail");

test("an event is written and reads back", () => {
  audit.record("signin.ok", { actor: { id: "a1", email: "sam@example.com", role: "admin" }, ip: "1.2.3.4" });
  const rows = audit.read({ days: 1, limit: 10 });
  assert.ok(rows.some((r) => r.event === "signin.ok"));
});

test("an address is masked, never written whole", () => {
  const row = audit.read({ days: 1, limit: 50 }).find((r) => r.event === "signin.ok");
  assert.strictEqual(row.actor, "s…@example.com");
  assert.ok(!JSON.stringify(row).includes("sam@example.com"));
});

test("the address someone signed in from is a fingerprint, not an address", () => {
  const row = audit.read({ days: 1, limit: 50 }).find((r) => r.event === "signin.ok");
  assert.ok(row.from && !row.from.includes("1.2.3.4"));
});

test("a phone number in a detail is fingerprinted", () => {
  audit.record("broadcast.sent", { detail: { who: "called +971 50 123 4567 today" } });
  const row = audit.read({ days: 1, limit: 50 }).find((r) => r.event === "broadcast.sent");
  assert.ok(!JSON.stringify(row).includes("971501234567"));
  assert.ok(!JSON.stringify(row).includes("50 123 4567"));
  assert.match(JSON.stringify(row), /number:/);
});

test("message text is never recorded, whatever the caller passes", () => {
  // An audit trail that quotes the messages is a second copy of the data it is
  // supposed to be protecting.
  audit.record("inbox.replied", { detail: {
    text: "Confidential: we will take the Capesize at 24,500",
    body: "also confidential", caption: "and this",
    password: "hunter2", secret: "s3cr3t", ticket: "t", characters: 48,
  } });
  const row = audit.read({ days: 1, limit: 50 }).find((r) => r.event === "inbox.replied");
  const flat = JSON.stringify(row);
  for (const leak of ["Capesize at 24,500", "also confidential", "and this", "hunter2", "s3cr3t"]) {
    assert.ok(!flat.includes(leak), `${leak} reached the audit log`);
  }
  assert.strictEqual(row.detail.characters, 48, "counts are the point and must survive");
});

test("the log on disk is encrypted", () => {
  const files = fs.readdirSync(audit.DIR).filter((f) => f.endsWith(".log"));
  assert.ok(files.length, "a day file should exist");
  const first = fs.readFileSync(path.join(audit.DIR, files[0]), "utf8").split("\n")[0];
  assert.ok(crypt.looksEncrypted(Buffer.from(first, "base64")));
});

test("it can be filtered by event and by account", () => {
  assert.ok(audit.read({ days: 1, limit: 50, event: "signin.ok" }).every((r) => r.event === "signin.ok"));
  assert.ok(audit.read({ days: 1, limit: 50, actorId: "a1" }).every((r) => r.actorId === "a1"));
});

test("the summary counts what matters", () => {
  const s = audit.summary({ days: 1 });
  assert.ok(s.total > 0);
  assert.strictEqual(typeof s.failedSignins, "number");
  assert.ok(s.lastSignin, "it should know when somebody last signed in");
});

test("a failure to write the log never throws", () => {
  // A log that can take a request down with it is worse than no log, and an
  // audit failure must not become a way to stop somebody signing in.
  const real = audit.DIR;
  const broken = path.join(tmp, "not-a-dir");
  fs.writeFileSync(broken, "i am a file");
  process.env.AUDIT_DIR = broken;
  assert.doesNotThrow(() => audit.record("signin.ok", { actor: { id: "x", email: "a@b.c" } }));
  process.env.AUDIT_DIR = real;
});

test("every event has a readable label", () => {
  for (const [key, label] of Object.entries(audit.EVENTS)) {
    assert.ok(label && label.length > 3, `${key} needs a readable label`);
  }
});

// ---- passwords ---------------------------------------------------------------
console.log("\npasswords");

test("length is the rule, not a capital and a digit", () => {
  // NIST SP 800-63B. A long memorable phrase is strong; Passw0rd! is not.
  assert.doesNotThrow(() => users.checkPassword("correct horse battery staple"));
  assert.doesNotThrow(() => users.checkPassword("the quayside at dawn"));
  assert.throws(() => users.checkPassword("Sh0rt!"), /at least 12/);
});

test("the passwords attackers try first are refused", () => {
  for (const p of ["passwordpassword", "administrator", "qwerty123456", "surfboard123"]) {
    assert.throws(() => users.checkPassword(p), /commonly used|anybody tries|keyboard/, `${p} should be refused`);
  }
});

test("padding a known-bad password out to the length rule does not get it past", () => {
  // The gap a plain exact-match list leaves. Twelve characters is easy to reach
  // by adding digits, and "password123!" is not a password.
  for (const p of ["password123!", "letmein000000", "p@ssw0rd1234", "welcome123456", "surfboard2026!!"]) {
    assert.throws(() => users.checkPassword(p), /anybody tries|commonly used/, `${p} should be refused`);
  }
});

test("a row of the keyboard is refused wherever it appears", () => {
  assert.throws(() => users.checkPassword("myqwertyuiopkey"), /keyboard/);
  assert.throws(() => users.checkPassword("start1234567890"), /keyboard/);
});

test("a genuinely strong passphrase is accepted", () => {
  // The rules must not end up refusing the thing they are meant to encourage.
  for (const p of ["correct horse battery staple", "the quayside at dawn 6am", "Tr0ub4dor&3xtra"]) {
    assert.doesNotThrow(() => users.checkPassword(p), `${p} should be accepted`);
  }
});

test("your own name and address are refused", () => {
  assert.throws(() => users.checkPassword("samsamsamsamsam", { email: "sam@x.com" }), /email address/);
  assert.throws(() => users.checkPassword("sam is the name", { name: "Sam Carter" }), /your name/);
});

test("repetition does not pass for length", () => {
  assert.throws(() => users.checkPassword("aaaaaaaaaaaaaaaa"), /repetitive|same character/);
  assert.throws(() => users.checkPassword("abababababababab"), /repetitive/);
});

test("something absurdly long is refused rather than hashed", () => {
  assert.throws(() => users.checkPassword("x".repeat(5000)), /longer than 200/);
});

test("the bootstrap admin is exempt from the name check, but not the floor", () => {
  // Rejecting ADMIN_PASSWORD leaves the deployment with no admin and nobody
  // able to approve a customer, which is worse than the password saying "admin".
  assert.doesNotThrow(() => users.checkPassword("adminpassword1", { name: "Admin", min: 8, contextual: false }));
  assert.throws(() => users.checkPassword("short", { min: 8, contextual: false }), /at least 8/);
});

test("the meter rates length and variety, and zeroes a known-bad one", () => {
  assert.strictEqual(users.strength("").score, 0);
  assert.ok(users.strength("a short one").score < users.strength("a considerably longer passphrase").score);
  assert.strictEqual(users.strength("password123").score, 0);
});

test("a password cannot be changed to the one already in use", () => {
  const u = users.createUser({ email: "pw@example.com", password: "the first long phrase", status: "active" });
  assert.throws(() => users.setPassword(u.id, "the first long phrase"), /already using/);
  assert.doesNotThrow(() => users.setPassword(u.id, "a second long phrase"));
  assert.ok(users.findById(u.id).passwordChangedAt, "the change should be dated");
});

test("the two-factor secret is sealed inside the record as well", () => {
  const u = users.createUser({ email: "tf@example.com", password: "another long phrase", role: "admin", status: "active" });
  const secret = users.newTotpSecret();
  users.enableTotp(u.id, secret);
  const record = users.findById(u.id);
  assert.ok(String(record.totpSecret).startsWith("sealed:"), "a decrypted copy of this file must not hand over the codes");
  assert.ok(!String(record.totpSecret).includes(secret));
  // And it still works.
  assert.strictEqual(users.totpSecretOf(u.id), secret);
  assert.strictEqual(users.verifyTotp(users.totpSecretOf(u.id), users.totpAt(secret, Math.floor(Date.now() / 30000))), true);
});

test("nothing a handler sees carries the hash or the secret", () => {
  const shown = JSON.stringify(users.list());
  assert.ok(!shown.includes("scrypt$"));
  assert.ok(!shown.includes("sealed:"));
  assert.ok(!shown.includes("totpSecret"));
});

// ---- headers and the cross-site check ---------------------------------------
console.log("\nheaders and the cross-site check");

test("the headers OWASP asks for are all there", () => {
  const h = guard.headers(reqFrom({ https: true }), { kind: "html", nonce: "abc" });
  assert.strictEqual(h["X-Content-Type-Options"], "nosniff");
  assert.strictEqual(h["X-Frame-Options"], "DENY");
  assert.strictEqual(h["Referrer-Policy"], "strict-origin-when-cross-origin");
  assert.strictEqual(h["Cross-Origin-Opener-Policy"], "same-origin");
  assert.strictEqual(h["Cross-Origin-Resource-Policy"], "same-site");
  assert.match(h["Permissions-Policy"], /camera=\(\)/);
  assert.match(h["Strict-Transport-Security"], /max-age=63072000/);
});

test("the header browsers removed is deliberately not set", () => {
  // X-XSS-Protection was dropped from browsers and could introduce the hole it
  // claimed to close.
  const h = guard.headers(reqFrom({ https: true }), { kind: "html", nonce: "x" });
  assert.ok(!("X-XSS-Protection" in h));
});

test("HSTS is not sent over plain HTTP", () => {
  // Sending it from a local HTTP server is a way to make localhost unreachable.
  assert.ok(!("Strict-Transport-Security" in guard.headers(reqFrom({ https: false }), { kind: "html", nonce: "x" })));
});

test("nothing sensitive is cacheable", () => {
  assert.match(guard.headers(reqFrom(), { kind: "api" })["Cache-Control"], /no-store/);
  assert.match(guard.headers(reqFrom(), { kind: "html", nonce: "x" })["Cache-Control"], /no-store/);
  assert.match(guard.headers(reqFrom(), { kind: "asset" })["Cache-Control"], /max-age/);
});

test("the content policy denies by default and names what it allows", () => {
  const p = guard.csp("NONCE");
  assert.match(p, /default-src 'none'/);
  assert.match(p, /script-src 'nonce-NONCE'/);
  assert.match(p, /frame-ancestors 'none'/);
  assert.match(p, /object-src 'none'/);
  assert.match(p, /base-uri 'none'/);
  assert.match(p, /connect-src 'self'/);
  // The one that matters most: injected script must not be allowed to run.
  assert.ok(!/script-src[^;]*unsafe-inline/.test(p), "unsafe-inline would make the policy pointless");
  assert.ok(!/script-src[^;]*unsafe-eval/.test(p));
});

test("every nonce is fresh", () => {
  const seen = new Set();
  for (let i = 0; i < 200; i++) seen.add(guard.nonce());
  assert.strictEqual(seen.size, 200);
});

test("the nonce is stamped on the page's own scripts", () => {
  const out = guard.withNonce('<script>a()</script><script src="/x.js"></script>', "N");
  assert.strictEqual(out, '<script nonce="N">a()</script><script nonce="N" src="/x.js"></script>');
});

test("no page carries an inline handler, which cannot be nonced", () => {
  // An onclick="" attribute would force 'unsafe-inline' back into the policy
  // and undo the whole thing.
  const dir = path.join(__dirname, "public");
  for (const f of fs.readdirSync(dir).filter((x) => x.endsWith(".html"))) {
    const html = fs.readFileSync(path.join(dir, f), "utf8");
    const found = html.match(/\son[a-z]+\s*=\s*"/gi) || [];
    assert.strictEqual(found.length, 0, `${f} has an inline handler: ${found.slice(0, 3).join(", ")}`);
  }
});

test("no page loads anything from another origin", () => {
  // connect-src 'self' and the rest only hold if nothing legitimately needs an
  // exception.
  const dir = path.join(__dirname, "public");
  for (const f of fs.readdirSync(dir).filter((x) => x.endsWith(".html"))) {
    const html = fs.readFileSync(path.join(dir, f), "utf8");
    const ext = html.match(/(?:src|href)="https?:\/\/[^"]+"/gi) || [];
    assert.strictEqual(ext.length, 0, `${f} loads ${ext[0]}`);
  }
});

test("a write from another site is refused", () => {
  assert.strictEqual(guard.sameOrigin(reqFrom({ origin: "https://evil.example" })).ok, false);
  assert.strictEqual(guard.sameOrigin(reqFrom({ referer: "https://evil.example/page" })).ok, false);
  assert.strictEqual(guard.sameOrigin(reqFrom({ origin: "null" , referer: "https://evil.example/p" })).ok, false);
});

test("a write from this site is allowed", () => {
  assert.strictEqual(guard.sameOrigin(reqFrom({ origin: "https://app.example.com" })).ok, true);
  assert.strictEqual(guard.sameOrigin(reqFrom({ referer: "https://app.example.com/x" })).ok, true);
});

test("the host a proxy forwards counts as ours", () => {
  // Behind Railway the Host header is the internal name; X-Forwarded-Host is
  // the one the browser used and therefore the one Origin will match.
  assert.strictEqual(guard.sameOrigin(reqFrom({
    host: "internal.railway", xfh: "surfboard.example.com", origin: "https://surfboard.example.com",
  })).ok, true);
});

test("a request with no Origin at all is allowed, deliberately", () => {
  // Forgery needs a browser to attach the cookie, and a browser making a write
  // always names where it came from. A client with no Origin is curl or a test.
  assert.strictEqual(guard.sameOrigin(reqFrom({})).ok, true);
});

test("a read is never refused by the cross-site check", () => {
  assert.strictEqual(guard.sameOrigin(reqFrom({ method: "GET", origin: "https://evil.example" })).ok, true);
});

test("an unparseable Origin is refused rather than waved through", () => {
  assert.strictEqual(guard.sameOrigin(reqFrom({ origin: "not a url" })).ok, false);
});

// ---- retention ---------------------------------------------------------------
console.log("\nthrowing things away on purpose");

test("files past their window go, and recent ones stay", () => {
  const dir = path.join(tmp, "sweepme");
  fs.mkdirSync(dir, { recursive: true });
  const old = path.join(dir, "old.json");
  const fresh = path.join(dir, "fresh.json");
  fs.writeFileSync(old, "x");
  fs.writeFileSync(fresh, "x");
  const ago = Date.now() - 40 * 864e5;
  fs.utimesSync(old, ago / 1000, ago / 1000);
  const gone = retention.sweep(dir, 30, /\.json$/);
  assert.deepStrictEqual(gone, ["old.json"]);
  assert.ok(fs.existsSync(fresh));
});

test("only files matching the pattern are touched", () => {
  const dir = path.join(tmp, "sweepmatch");
  fs.mkdirSync(dir, { recursive: true });
  const keep = path.join(dir, "important.db");
  fs.writeFileSync(keep, "x");
  const ago = Date.now() - 400 * 864e5;
  fs.utimesSync(keep, ago / 1000, ago / 1000);
  assert.deepStrictEqual(retention.sweep(dir, 30, /\.json$/), []);
  assert.ok(fs.existsSync(keep), "a timestamp alone must not be enough to destroy something");
});

test("a window of zero means keep indefinitely", () => {
  const dir = path.join(tmp, "sweepzero");
  fs.mkdirSync(dir, { recursive: true });
  const f = path.join(dir, "a.json");
  fs.writeFileSync(f, "x");
  const ago = Date.now() - 4000 * 864e5;
  fs.utimesSync(f, ago / 1000, ago / 1000);
  assert.deepStrictEqual(retention.sweep(dir, 0, /\.json$/), []);
  assert.ok(fs.existsSync(f));
});

test("a sweep of somewhere that is not there is not an error", () => {
  assert.deepStrictEqual(retention.sweep(path.join(tmp, "never"), 1), []);
});

test("every window has a number and can be overridden", () => {
  for (const [k, v] of Object.entries(retention.WINDOWS)) {
    assert.strictEqual(typeof v, "number", `${k} should be a number of days`);
  }
});

test("a full run reports what it removed and never throws", () => {
  const out = retention.run({ reason: "test" });
  assert.strictEqual(out.ok, true);
  assert.ok(out.windows);
});

test("old audit days are removed whole", () => {
  const stale = path.join(audit.DIR, "2020-01-01.log");
  fs.mkdirSync(audit.DIR, { recursive: true });
  fs.writeFileSync(stale, "x\n");
  assert.ok(audit.purge({ keepDays: 30 }).includes("2020-01-01"));
  assert.ok(!fs.existsSync(stale));
});

test("today's audit day is never removed", () => {
  audit.record("signin.ok", { actor: { id: "keep", email: "k@e.com" } });
  audit.purge({ keepDays: 1 });
  assert.ok(audit.read({ days: 1, limit: 5 }).length, "today's entries must survive a purge");
});

// ---- refusing to start on an unreadable accounts file -----------------------
// The one failure where coming up anyway is worse than staying down: the server
// would show a login page that nobody could get through, having already decided
// there was no admin.
console.log("\na key that does not match the data");

test("the server refuses to start, and does not touch the data", () => {
  const { execFileSync } = require("child_process");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "badkey-"));
  const usersFile = path.join(dir, "users.json");

  const envFor = (key) => ({
    ...process.env,
    DATA_KEY: key, DATA_DIR: dir, KEY_DIR: path.join(dir, "keys"),
    USERS_FILE: usersFile, SESSIONS_FILE: path.join(dir, "s.json"), AUDIT_DIR: path.join(dir, "a"),
    ADMIN_EMAIL: "o@t.com", ADMIN_PASSWORD: "a long admin phrase",
    WA_PREWARM: "0", WORKERS_OFF: "1", RETENTION_OFF: "1", PORT: "4384",
  });
  const run = (key) => {
    try {
      // Started, given a moment to write its accounts, then stopped. A clean
      // start keeps running, so a timeout here is the success case.
      execFileSync(process.execPath, [path.join(__dirname, "server.js")],
        { env: envFor(key), encoding: "utf8", timeout: 6000, stdio: ["ignore", "pipe", "pipe"] });
      return { out: "", died: true };
    } catch (e) {
      return { out: String((e.stdout || "") + (e.stderr || "")), timedOut: e.code === "ETIMEDOUT", status: e.status };
    }
  };

  const first = parseKeyHex();
  const good = run(first);
  assert.ok(good.timedOut, "a matching key should let the server keep running");
  assert.ok(fs.existsSync(usersFile), "it should have written its accounts");
  const before = fs.readFileSync(usersFile);
  assert.ok(crypt.looksEncrypted(before));

  // Now the same data with a different key.
  const bad = run(parseKeyHex());
  assert.ok(!bad.timedOut, "it must not keep running on data it cannot read");
  assert.strictEqual(bad.status, 1, "it should exit non-zero so a host notices");
  assert.match(bad.out, /REFUSING TO START/, bad.out.slice(0, 300));
  assert.match(bad.out, /DATA_KEY was changed/, "the message has to name the likely cause");
  assert.match(bad.out, /Nothing has been changed or overwritten/, "and reassure that the data is intact");

  // And it is intact: byte for byte what it was.
  assert.ok(fs.readFileSync(usersFile).equals(before), "the accounts file must not have been touched");

  try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* ignore */ }
});

function parseKeyHex() { return require("crypto").randomBytes(32).toString("base64url"); }

try { fs.rmSync(tmp, { recursive: true, force: true }); } catch { /* ignore */ }
console.log(`\n${n} tests\n`);
process.exit(process.exitCode || 0);
