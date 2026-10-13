require("dotenv").config();
const http = require("http");
const fs = require("fs");
const path = require("path");
const { buildDigest, buildDigestSummarised, buildDigestRange, datesAvailable } = require("./digest");
const { buildRundown } = require("./c3");
const { matchAll } = require("./c3/match");
const { PROVIDER: C3_PROVIDER } = require("./c3/llm");
const live = require("./live");
const crypto = require("crypto");
const auth = require("./auth");
const authz = require("./authz");
const users = require("./users");
const workers = require("./workers");
const sessions = require("./sessions");
const secrets = require("./secrets");
const audit = require("./audit");
const guard = require("./httpguard");
const crypt = require("./crypt");
const retention = require("./retention");

// Secrets mid-enrolment: held in memory only, so a 2FA setup that is abandoned
// leaves nothing behind.
const pendingTotp = new Map();

const PORT = Number(process.env.PORT || 4321);
const PUBLIC_DIR = path.join(__dirname, "public");

// The WhatsApp sender is loaded lazily -- the dashboard must run even when
// nobody has scanned a QR code yet.
let whatsapp = null;
function getWhatsapp() {
  if (!whatsapp) whatsapp = require("./whatsapp");
  return whatsapp;
}

// Every JSON reply carries the security headers and "no-store". An API response
// here can contain somebody's chat list; it must not sit in a shared cache or
// come back out of the history stack after a sign-out.
function json(res, status, body, extra = {}) {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    ...guard.headers(res.req || { headers: {}, socket: {} }, { kind: "api" }),
    // Says "your session is fine" on every reply made to a signed-in request.
    // The page uses it to tell two very different 401s apart: the session has
    // expired, and the password you just typed into a confirmation box was
    // wrong. Without it, mistyping your current password while changing it
    // signed you out -- which looked exactly like the attack it was protecting
    // against, and lost whatever you were in the middle of.
    ...(res.sessionAlive ? { "X-Session": "alive" } : {}),
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(payload),
    ...extra,
  });
  res.end(payload);
}

// An HTML page, with a fresh nonce stamped onto its own scripts so the content
// policy can refuse every other script on the page. See httpguard.js.
function html(req, res, file, status = 200) {
  const n = guard.nonce();
  let body;
  try { body = fs.readFileSync(file, "utf8"); }
  catch { res.writeHead(404, guard.headers(req, { kind: "api" })).end("Not found"); return; }
  const out = guard.withNonce(body, n);
  res.writeHead(status, {
    ...guard.headers(req, { kind: "html", nonce: n }),
    "Content-Type": "text/html; charset=utf-8",
    "Content-Length": Buffer.byteLength(out),
  });
  res.end(out);
}

// Request bodies are capped. Without this, one request claiming to be a
// gigabyte of JSON is enough to take the process down on a small container.
const BODY_MAX = Number(process.env.BODY_MAX_BYTES || 8 * 1024 * 1024);

function readBody(req) {
  return new Promise((resolve) => {
    let data = "";
    let size = 0;
    let stopped = false;
    req.on("data", (c) => {                      // exports can be several MB
      if (stopped) return;
      size += c.length;
      if (size > BODY_MAX) { stopped = true; data = ""; try { req.destroy(); } catch { /* done */ } return; }
      data += c;
    });
    req.on("end", () => {
      try { resolve(JSON.parse(data || "{}")); } catch { resolve({}); }
    });
    req.on("error", () => resolve({}));
  });
}

// ---- data in, data out -------------------------------------------------------
//
// Two operations that only exist because somebody is entitled to them: take
// everything you hold about me, and destroy everything you hold about me. They
// are easy to honour here because each account's data is in one place -- the
// same isolation that keeps customers apart also means "everything about this
// account" is a directory and a record.

// One JSON document. The account, where it is signed in, what it has done, and
// the broadcast lists it built -- which, being clients' names and numbers, is
// the part that actually matters to whoever asks for it.
async function buildExport(who) {
  const out = {
    exportedAt: new Date().toISOString(),
    note: "Everything Surfboard holds for this account. Phone numbers appear as they were saved.",
    account: users.publicView(users.findById(who.id)) || { email: who.email },
    broadcastLists: [],
    whatsapp: { linked: false },
  };

  // The admin's own lists live in this process; a customer's live in theirs.
  try {
    if (who.role === "admin") {
      out.broadcastLists = live.loadLists();
      out.whatsapp = { linked: live.snapshot().status === "ready" };
    } else {
      const dir = workers.dirFor(who.id);
      const lists = crypt.readJson(path.join(dir, "broadcast-lists.json"), null);
      if (lists) out.broadcastLists = lists;
      out.whatsapp = { linked: fs.existsSync(path.join(dir, "linked.flag")) };
    }
  } catch (e) {
    out.broadcastLists = [];
    out.note += ` (broadcast lists could not be read: ${(e && e.message) || e})`;
  }
  return out;
}

// Everything, for good. The worker is stopped first: a running process holding
// the directory open would otherwise write its state back out after the delete.
async function eraseAccount(who) {
  const done = { worker: false, files: false, account: false };
  try { await workers.stop(who.id); done.worker = true; } catch { /* not running */ }
  try {
    const dir = workers.dirFor(who.id);
    // The WhatsApp browser profile, the lists, the uploads, the linked flag --
    // the whole directory, which is all of it by design.
    fs.rmSync(dir, { recursive: true, force: true });
    done.files = true;
  } catch { /* nothing there, or already gone */ }
  // Not swallowed: a removal that fails after the files have gone leaves an
  // account that can sign in to nothing, and the caller has to know.
  try { users.remove(who.id); done.account = true; }
  catch (e) { done.account = false; done.accountError = String((e && e.message) || e); }
  return done;
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://localhost:${PORT}`);

  // ---- who is asking -------------------------------------------------------
  // Accounts, not one shared password. the owner is the admin and sees everything;
  // everybody else is a customer who gets the broadcast tools and nothing more.
  // authz.js decides, from the path alone, before any handler runs.
  if (url.pathname === "/healthz") return json(res, 200, { ok: true });

  const ip = auth.ipOf(req);

  // Nothing that changes state is accepted from another site. SameSite=Lax on
  // the session cookie already blocks most cross-site writes; this closes the
  // rest, and it runs before the route table so a new POST route cannot forget
  // it. See httpguard.js for why a request with no Origin at all is allowed.
  {
    const origin = guard.sameOrigin(req);
    if (!origin.ok) {
      audit.record("authz.refused", { ip, detail: { path: url.pathname, reason: "cross-site " + origin.why, saw: origin.saw } });
      return json(res, 403, { error: "That request did not come from this site" });
    }
  }

  for (const [route, file] of [["/login", "login.html"], ["/register", "register.html"],
    ["/tutorial", "tutorial.html"], ["/pricing", "pricing.html"], ["/privacy", "privacy.html"],
    ["/terms", "terms.html"], ["/support", "support.html"]]) {
    if (url.pathname !== route) continue;
    if (route === "/login" && !auth.enabled()) { res.writeHead(302, { Location: "/" }).end(); return; }
    const full = path.join(PUBLIC_DIR, file);
    if (!fs.existsSync(full)) break;
    return html(req, res, full);
  }

  if (url.pathname === "/api/login" && req.method === "POST") {
    if (!auth.allowAttempt(ip)) return json(res, 429, { error: "Too many attempts — wait a minute" });
    const { email, password } = await readBody(req);
    // Locked by account, not by address. The address comes from a header the
    // client supplies, so an attacker varies it; the account being guessed at
    // is the thing that cannot be varied.
    const held = auth.lockedFor(email);
    if (held) {
      audit.record("signin.locked", { ip, detail: { account: audit.maskEmail(email), forSeconds: held } });
      return json(res, 429, { error: `Too many attempts on this account — try again in ${auth.waitText(held)}` });
    }
    // The deployed site predates accounts: its sign-in page sends a password and
    // no address. That keeps working -- the password alone signs the admin in --
    // so a deploy does not lock the owner out of his own dashboard.
    const legacy = !String(email || "").trim() && String(process.env.APP_PASSWORD || "").trim();
    const r = legacy
      ? (() => {
        const a = Buffer.from(crypto.createHash("sha256").update(String(password || "")).digest());
        const b = Buffer.from(crypto.createHash("sha256").update(String(process.env.APP_PASSWORD)).digest());
        if (!crypto.timingSafeEqual(a, b)) return { ok: false, reason: "Wrong password" };
        const admin = users.findByEmail(process.env.ADMIN_EMAIL || users.LEGACY_ADMIN_EMAIL);
        return admin ? { ok: true, user: admin } : { ok: false, reason: "No admin account on this server" };
      })()
      : users.authenticate(email, password);
    if (!r.ok) {
      const lockedNow = auth.noteFailure(email);
      const known = Boolean(users.findByEmail(email));
      audit.record(known ? "signin.failed" : "signin.unknown", {
        ip, detail: { account: audit.maskEmail(email), reason: r.reason, lockedForSeconds: lockedNow || 0 },
      });
      // The message does not change when an account is locked out by this
      // attempt: saying so would confirm the address exists.
      return json(res, 401, { error: r.reason });
    }
    auth.clearFailures(email);
    // The admin's password alone is not enough once 2FA is on: it buys a short
    // ticket that only a current code can redeem.
    if (users.needsTotp(r.user)) {
      return json(res, 200, { need2fa: true, ticket: auth.makeTicket(r.user) });
    }
    users.touchLogin(r.user.id);
    const started = auth.sessionCookie(req, r.user);
    audit.record("signin.ok", { actor: r.user, ip, detail: { twoFactor: false, device: sessions.describeDevice(req.headers["user-agent"]) } });
    return json(res, 200, { ok: true, role: r.user.role }, { "Set-Cookie": started.header });
  }

  if (url.pathname === "/api/login/2fa" && req.method === "POST") {
    // Codes are rationed harder than passwords: six digits is a small space.
    if (!auth.allowAttempt(ip, "2fa", 5)) return json(res, 429, { error: "Too many codes — wait a minute" });
    const { ticket, code } = await readBody(req);
    const uid = auth.readTicket(ticket);
    if (!uid) return json(res, 401, { error: "That took too long — sign in again" });
    const u = users.findById(uid);
    if (!u || !users.verifyTotp(users.totpSecretOf(uid), code)) {
      const lockedNow = auth.noteFailure(u ? u.email : uid);
      audit.record("signin.2fa.failed", { actor: u ? users.publicView(u) : null, ip, detail: { lockedForSeconds: lockedNow || 0 } });
      return json(res, 401, { error: "That code is not right" });
    }
    auth.clearFailures(u.email);
    users.touchLogin(u.id);
    const started = auth.sessionCookie(req, u);
    audit.record("signin.ok", { actor: users.publicView(u), ip, detail: { twoFactor: true, device: sessions.describeDevice(req.headers["user-agent"]) } });
    return json(res, 200, { ok: true, role: u.role }, { "Set-Cookie": started.header });
  }

  // Anyone may ask for an account; nobody gets in until the owner approves it.
  if (url.pathname === "/api/register" && req.method === "POST") {
    if (!auth.enabled()) return json(res, 400, { error: "Accounts are not in use on this server" });
    // Five a minute per address: a real person asks once. Raised only by the
    // test suites, which register repeatedly from one address.
    const regLimit = Number(process.env.REGISTER_ATTEMPTS_PER_MIN || 5);
    if (!auth.allowAttempt(ip, "register", regLimit)) return json(res, 429, { error: "Too many attempts — wait a minute" });
    const { email, password, name } = await readBody(req);
    // Approving by hand is the safe default: an account that cannot sign in
    // cannot start a WhatsApp session on this server. OPEN_SIGNUP=1 lets anyone
    // who registers straight in, which is what a trial wants and what a public
    // URL should not be left on.
    const open = process.env.OPEN_SIGNUP === "1";
    try {
      const made = users.createUser({ email, password, name, role: "user", status: open ? "active" : "pending" });
      audit.record("account.registered", { actor: made, ip, detail: { autoApproved: open } });
      return json(res, 200, { ok: true, pending: !open });
    } catch (e) {
      return json(res, 400, { error: e.message });
    }
  }

  if (url.pathname === "/api/logout") {
    // Ended on the server, not just forgotten by the browser. A cookie that is
    // merely cleared is still a working credential to anyone who kept a copy.
    const sid = auth.readCookie(req);
    if (sid) {
      const me = auth.whoami(req);
      sessions.destroy(sid);
      audit.record("signout", { actor: me, ip });
    }
    res.writeHead(302, {
      ...guard.headers(req, { kind: "api" }),
      Location: auth.enabled() ? "/login" : "/",
      "Set-Cookie": auth.clearCookie(req),
      // Asks the browser to drop what it cached for this origin as well.
      "Clear-Site-Data": '"cache", "cookies", "storage"',
    }).end();
    return;
  }

  // The gate. One decision, taken from the path, for every request below.
  const who = auth.whoami(req);
  const verdict = authz.decide(url.pathname, who);
  if (!verdict.allow) {
    const api = url.pathname.startsWith("/api/");
    if (verdict.why === "signin") {
      if (api) return json(res, 401, { error: "Sign in required" });
      res.writeHead(302, { Location: "/login" }).end();
      return;
    }
    if (verdict.why === "inactive") {
      const msg = who && who.status === "pending"
        ? "This account is waiting to be approved"
        : "This account has been suspended";
      if (api) return json(res, 403, { error: msg });
      res.writeHead(302, { Location: "/login?status=" + (who ? who.status : "") }).end();
      return;
    }
    // Forbidden: a customer reaching for something that is not theirs. Nothing
    // about it is described, and it is noted.
    console.warn(`  [authz] ${who ? audit.maskEmail(who.email) : "?"} was refused ${url.pathname}`);
    audit.record("authz.refused", { actor: who, ip, detail: { path: url.pathname } });
    if (api) return json(res, 403, { error: "Not available on this account" });
    res.writeHead(302, { Location: "/" }).end();
    return;
  }
  // Every reply from here on is being made to a request that got past the gate,
  // so if there is an account behind it, the session is alive. See json().
  res.sessionAlive = Boolean(who);

  // A public path passes the gate with nobody signed in, so this must tolerate
  // a null account rather than assume one.
  const isAdmin = Boolean(who && who.role === "admin");

  // A customer's WhatsApp and broadcasting run in their own process, pointed at
  // their own directories. the owner stays in this one, as he always has. This is
  // what makes the separation physical: a customer's requests never reach the
  // live session holding the broker's chats, because they are not handled here.
  if (who && !isAdmin && (url.pathname.startsWith("/api/wa/") || url.pathname.startsWith("/api/broadcast/"))) {
    return workers.proxy(who.id, req, res, url.pathname, url.search);
  }

  if (url.pathname === "/api/session") {
    if (!who) return json(res, 401, { error: "Sign in required" });
    return json(res, 200, {
      auth: auth.enabled(),
      user: { email: who.email, name: who.name, role: who.role, twoFactor: Boolean(who.twoFactor) },
      // What the page may draw. The server has already decided; this only saves
      // the page from rendering a tab that would be refused anyway.
      can: { broadcast: true, accounts: isAdmin, c5: isAdmin, c3: isAdmin, matches: isAdmin, history: isAdmin },
    });
  }

  // Which customers currently have a browser running, and what it is costing.
  if (url.pathname === "/api/admin/workers") {
    const run = workers.running();
    const named = run.map((w) => {
      const u = users.findById(w.id);
      return { ...w, email: u ? u.email : "(deleted)", name: u ? u.name : "" };
    });
    return json(res, 200, {
      running: named,
      // Measured on a linked account: roughly 1.2 GB of memory each.
      estimatedMemoryGb: Math.round(named.length * 1.2 * 10) / 10,
    });
  }

  // ---- accounts, for the admin --------------------------------------------
  if (url.pathname === "/api/users") return json(res, 200, { users: users.list() });

  if (url.pathname === "/api/users/status" && req.method === "POST") {
    const { id, status } = await readBody(req);
    try {
      const target = users.setStatus(id, status);
      audit.record(status === "active" ? "account.approved" : "account.suspended",
        { actor: who, ip, detail: { account: audit.maskEmail(target.email), status } });
      // Suspending somebody must take their open sessions with it, or they keep
      // working until their cookie happens to run out.
      if (status !== "active") sessions.destroyAllFor(id);
      return json(res, 200, { user: target });
    } catch (e) { return json(res, 400, { error: e.message }); }
  }

  if (url.pathname === "/api/users/delete" && req.method === "POST") {
    const { id } = await readBody(req);
    const target = users.findById(id);
    if (!target) return json(res, 400, { error: "No such account" });
    // Checked here and not only inside users.remove(). eraseAccount wipes the
    // files first and tolerates a removal that fails, so without this the
    // admin's own data directory would be destroyed and the account would
    // survive -- the worst of both.
    if (target.role === "admin") return json(res, 400, { error: "The admin account cannot be deleted" });
    try {
      // The same erase the customer can run on themselves: the account record
      // and every file that belongs to it, not just the row in the list.
      const done = await eraseAccount(users.publicView(target));
      audit.record("account.deleted", { actor: who, ip, detail: { account: audit.maskEmail(target.email), ...done, bySelf: false } });
      return json(res, 200, { ok: true, ...done });
    } catch (e) { return json(res, 400, { error: e.message }); }
  }

  // ---- what this account can see about itself ------------------------------
  // Everything on this screen is about the person asking. None of it reads
  // another account, and none of it needs to be admin-only -- a customer being
  // able to check where they are signed in and take their data out is the
  // point, not a concession.
  if (url.pathname === "/api/me/security") {
    return json(res, 200, {
      account: {
        email: who.email, name: who.name, role: who.role,
        twoFactor: Boolean(who.twoFactor),
        createdAt: who.createdAt, lastLoginAt: who.lastLoginAt,
        passwordChangedAt: who.passwordChangedAt || "",
      },
      // Said rather than implied: which encryption mode this deployment is in.
      protection: {
        ...secrets.mode(),
        sessionIdleHours: Math.round(sessions.IDLE_MS / 3600e3),
        sessionMaxDays: Math.round(sessions.ABSOLUTE_MS / 864e5),
        passwordMinimum: users.MIN_PASSWORD,
      },
      retention: retention.WINDOWS,
    });
  }

  // Everything held about this account, as one file. A right somebody has, and
  // cheap to honour when you know where your own data is.
  if (url.pathname === "/api/me/export") {
    const bundle = await buildExport(who);
    const name = `surfboard-export-${new Date().toISOString().slice(0, 10)}.json`;
    audit.record("data.exported", { actor: who, ip, detail: { bytes: Buffer.byteLength(JSON.stringify(bundle)) } });
    return json(res, 200, bundle, {
      "Content-Disposition": `attachment; filename="${name}"`,
    });
  }

  // And the other side of it: take it all away. Typed confirmation, because
  // this is not reversible and a misclick must not be enough.
  if (url.pathname === "/api/me/delete" && req.method === "POST") {
    const { confirm, password } = await readBody(req);
    if (String(confirm || "").trim().toUpperCase() !== "DELETE") {
      return json(res, 400, { error: 'Type DELETE to confirm' });
    }
    // The admin's account is the one that approves everybody else; deleting it
    // would leave the deployment with no owner.
    if (who.role === "admin") {
      return json(res, 400, { error: "The admin account cannot be deleted from here" });
    }
    if (!users.authenticate(who.email, password).ok) {
      return json(res, 401, { error: "That password is not right" });
    }
    const done = await eraseAccount(who);
    audit.record("account.deleted", { actor: who, ip, detail: { ...done, bySelf: true } });
    sessions.destroyAllFor(who.id);
    res.writeHead(200, {
      ...guard.headers(req, { kind: "api" }),
      "Content-Type": "application/json",
      "Set-Cookie": auth.clearCookie(req),
      "Clear-Site-Data": '"cache", "cookies", "storage"',
    });
    res.end(JSON.stringify({ ok: true, ...done }));
    return;
  }

  if (url.pathname === "/api/me/password" && req.method === "POST") {
    const { current, next } = await readBody(req);
    const check = users.authenticate(who.email, current);
    if (!check.ok) return json(res, 401, { error: "Your current password is not right" });
    try {
      users.setPassword(who.id, next);
      // The usual reason to change a password is that somebody might have it,
      // so every other session for this account ends here. The one asking
      // stays, or the act of securing the account would log you out of it.
      const ended = sessions.destroyAllFor(who.id, { except: who.sid || "" });
      audit.record("password.changed", { actor: who, ip, detail: { otherSessionsEnded: ended } });
      return json(res, 200, { ok: true, otherSessionsEnded: ended });
    } catch (e) { return json(res, 400, { error: e.message }); }
  }

  // ---- the admin's second factor ------------------------------------------
  if (url.pathname === "/api/admin/2fa" && req.method === "POST") {
    const { off } = await readBody(req);
    if (off) {
      users.disableTotp(who.id);
      audit.record("2fa.disabled", { actor: who, ip });
      return json(res, 200, { ok: true, twoFactor: false });
    }
    // Handed over once, while enrolling, and never readable again afterwards.
    const secret = users.newTotpSecret();
    pendingTotp.set(who.id, { secret, at: Date.now() });
    return json(res, 200, { secret, uri: users.totpUri(secret, who.email) });
  }

  if (url.pathname === "/api/admin/2fa/confirm" && req.method === "POST") {
    const { code } = await readBody(req);
    const p = pendingTotp.get(who.id);
    if (!p || Date.now() - p.at > 10 * 60_000) return json(res, 400, { error: "Start again — that took too long" });
    if (!users.verifyTotp(p.secret, code)) return json(res, 400, { error: "That code is not right — check the app and try again" });
    users.enableTotp(who.id, p.secret);
    pendingTotp.delete(who.id);
    audit.record("2fa.enabled", { actor: who, ip });
    // Turning on a second factor is also a moment to clear anything already
    // signed in without one.
    const ended = sessions.destroyAllFor(who.id, { except: who.sid || "" });
    return json(res, 200, { ok: true, twoFactor: true, otherSessionsEnded: ended });
  }

  if (url.pathname === "/api/dates") {
    return json(res, 200, { dates: datesAvailable() });
  }

  if (url.pathname === "/api/digest") {
    const dates = datesAvailable();
    const from = url.searchParams.get("from");
    const to = url.searchParams.get("to");

    // Range mode: one payload covering several days.
    if (from && to) {
      const r = await buildDigestRange(from, to, { raw: url.searchParams.get("raw") === "1" });
      return json(res, 200, {
        date: `${r.from} → ${r.to}`,
        // The range asked for, kept separate from the days that had traffic.
        // Collapsing the two made the header contradict the filter above it.
        requestedFrom: r.requestedFrom,
        requestedTo: r.requestedTo,
        from: r.from,
        to: r.to,
        dayCount: r.dayCount,
        capped: r.capped,
        window: r.window,
        source: r.source,
        messagesScanned: r.messagesScanned,
        text: r.text,
        rows: r.rows,
        counts: null,
      });
    }

    const date = url.searchParams.get("date") || dates[dates.length - 1];
    if (!dates.includes(date)) return json(res, 404, { error: `No messages on ${date}` });
    // the owner prefers summaries; raw stays available per row for checking.
    const d = url.searchParams.get("raw") === "1" ? buildDigest(date) : await buildDigestSummarised(date);
    return json(res, 200, {
      date: d.date,
      window: d.window,
      source: d.source,
      messagesScanned: d.messagesScanned,
      text: d.text,
      rows: d.rows,
      counts: Object.fromEntries(
        Object.entries(d.groups).map(([k, v]) => [k, { direct: v.direct.length, indirect: v.indirect.length }])
      ),
    });
  }

  // The consolidated copy-paste block for the C5 accounts. Cached by range so a
  // second view is instant (each build is a set of model calls).
  if (url.pathname === "/api/digest/brief") {
    try {
      const from = url.searchParams.get("from");
      const to = url.searchParams.get("to");
      const sig = `${from}|${to}|${process.env.C5_GROUP || ""}|${process.env.WA_CONNECTED || ""}`;
      global.__briefCache = global.__briefCache || new Map();
      if (!url.searchParams.get("refresh") && global.__briefCache.has(sig)) {
        return json(res, 200, { ...global.__briefCache.get(sig), cached: true });
      }
      const { buildBrief } = require("./brief");
      const { rawGroupsForRange } = require("./digest");
      // Raw groups only -- no per-message summaries -- so the cost is just the
      // three account calls, not one call per update.
      const day = from || url.searchParams.get("date") || datesAvailable().pop();
      const r = rawGroupsForRange(from || day, to || day, {});
      const brief = await buildBrief(r.groups, { from: r.from, to: r.to });
      global.__briefCache.set(sig, brief);
      return json(res, 200, brief);
    } catch (err) {
      return json(res, 500, { error: err.message });
    }
  }

  // Extraction is rate-limited and slow; the UI uses this to prefer warm days.
  // Everything the C3 controls need, derived from the data.
  if (url.pathname === "/api/c3/meta") {
    const c3 = require("./c3");
    const dates = c3.availableDates();
    const today = new Intl.DateTimeFormat("en-CA", { timeZone: "Asia/Dubai" }).format(new Date());
    const asOf = url.searchParams.get("date") || dates[dates.length - 1] || today;
    let suggested = null;
    try {
      suggested = c3.suggestedWindow(asOf);
    } catch {
      /* no ballaster list for that day */
    }
    const dir = c3.cacheDir();
    const cached = fs.existsSync(dir)
      ? fs.readdirSync(dir).filter((f) => /^\d{4}-\d{2}-\d{2}\.json$/.test(f)).map((f) => f.replace(".json", "")).sort()
      : [];
    return json(res, 200, { dates, first: dates[0] || today, last: dates[dates.length - 1] || today, asOf, suggested, cached });
  }

  if (url.pathname === "/api/c3/cached") {
    // Must follow the active provider, or the UI offers days that were only
    // ever extracted by the other one.
    const dir = require("./c3").cacheDir();
    const days = fs.existsSync(dir)
      ? fs.readdirSync(dir).filter((f) => /^\d{4}-\d{2}-\d{2}\.json$/.test(f)).map((f) => f.replace(".json", "")).sort()
      : [];
    return json(res, 200, { days });
  }

  if (url.pathname === "/api/c3") {
    try {
      const out = await buildRundown({
        date: url.searchParams.get("date") || undefined,
        window: url.searchParams.get("window") || undefined,
        windowFrom: url.searchParams.get("windowFrom") || undefined,
        windowTo: url.searchParams.get("windowTo") || undefined,
        lookback: Number(url.searchParams.get("lookback") || 2),
      });
      return json(res, 200, {
        asOf: out.asOf,
        span: out.span,
        ballasterDate: out.ballasterDate,
        source: out.source,
        windowText: out.windowText,
        text: out.text,
        cargo: out.state.cargo,
        tonnage: out.state.tonnage,
        fixtures: out.state.fixtures,
        matches: matchAll(out.state, {
          minScore: Number(url.searchParams.get("minScore") || 40),
          perCargo: Number(url.searchParams.get("perCargo") || 4),
        }),
      });
    } catch (err) {
      return json(res, 500, { error: err.message });
    }
  }

  // ---- live WhatsApp ----
  if (url.pathname === "/api/wa/status") {
    return json(res, 200, live.snapshot());
  }

  if (url.pathname === "/api/wa/start" && req.method === "POST") {
    audit.record("wa.linked", { actor: who, ip, detail: { resume: url.searchParams.get("resume") === "1" } });
    // Connect = always a fresh QR. Pass ?resume=1 to reuse a stored login.
    // ?phone=<digits with country code> links with a code instead of a QR.
    const phone = url.searchParams.get("phone");
    if (phone != null) {
      const digits = phone.replace(/\D/g, "");
      if (digits.length < 8 || digits.length > 15) {
        return json(res, 400, { error: "Enter the number with its country code, digits only — e.g. 971501234567" });
      }
    }
    live.start({ fresh: url.searchParams.get("resume") !== "1", phone: phone || undefined });
    return json(res, 200, live.snapshot());
  }

  if (url.pathname === "/api/wa/watch" && req.method === "POST") {
    const { c5, c3, since } = await readBody(req);
    live.setWatching(c5, c3, since);
    return json(res, 200, live.snapshot());
  }

  if (url.pathname === "/api/wa/debug") {
    try {
      const g = url.searchParams.get("group");
      const groups = live.snapshot().groups;
      const hit = groups.find((x) => x.name === g) || groups[0];
      // Without a group there is nothing to inspect -- but that is exactly the
      // state worth reporting, so describe the page rather than throwing on
      // `hit.name` the way this used to.
      if (!hit) {
        const snap = live.snapshot();
        return json(res, 200, {
          note: "no groups loaded yet — reporting the live page instead",
          status: snap.status, connected: snap.connected, error: snap.error || null,
          page: await live.pageState(),
        });
      }
      // Opening the chat makes WhatsApp load and DECRYPT its messages into
      // Collections.Msg; without it only encrypted raw rows are available.
      if (url.searchParams.get("addressbook") === "1") {
        return json(res, 200, await live.probeAddressBook(Number(url.searchParams.get("limit") || 12)));
      }
      if (url.searchParams.get("names") === "1") {
        return json(res, 200, { chats: await live.probeNames(
          Number(url.searchParams.get("limit") || 12),
          { onlyNumbers: url.searchParams.get("stuck") === "1" }) });
      }
      if (url.searchParams.get("dry")) return json(res, 200, await live.dryRunSend(url.searchParams.get("dry")));
      if (url.searchParams.get("trace")) return json(res, 200, await live.traceSend(url.searchParams.get("trace")));
      if (url.searchParams.get("sendable")) return json(res, 200, await live.checkSendable(url.searchParams.get("sendable")));
      if (url.searchParams.get("lid")) return json(res, 200, await live.probeLid(url.searchParams.get("lid")));
      if (url.searchParams.get("probe") === "1") return json(res, 200, await live.probeModules());
      if (url.searchParams.get("hydrate") === "1") return json(res, 200, await live.tryHydrate(hit.id));
      const openedInfo = await live.openChatByName(hit.name);
      const since = url.searchParams.get("since");
      const sinceUnix = since ? Math.floor(new Date(`${since}T00:00:00+04:00`).getTime() / 1000) : 0;
      const after = await live.inspectAfterOpen(hit.id);
      const r = await live.historySince(hit.id, sinceUnix, 2000);
      return json(res, 200, { group: hit.name, id: hit.id, opened: openedInfo, afterOpen: after, found: r.rows.length, diag: r.diag, sample: r.rows.slice(0, 5) });
    } catch (err) {
      return json(res, 500, { error: err.message });
    }
  }

  if (url.pathname === "/api/wa/groups" && req.method === "POST") {
    try {
      await live.refreshGroups({ retries: 3 });
      return json(res, 200, live.snapshot());
    } catch (err) {
      return json(res, 500, { error: err.message });
    }
  }

  if (url.pathname === "/api/wa/import" && req.method === "POST") {
    const { group, text, since } = await readBody(req);
    try {
      if (!group) throw new Error("No group name given");
      if (!text) throw new Error("No export text received");
      return json(res, 200, live.importExport(group, text, { since }));
    } catch (err) {
      return json(res, 500, { error: err.message });
    }
  }

  if (url.pathname === "/api/wa/sync" && req.method === "POST") {
    try {
      const results = await live.syncAll();
      return json(res, 200, { results, ...live.snapshot() });
    } catch (err) {
      return json(res, 500, { error: err.message });
    }
  }

  if (url.pathname === "/api/wa/backfill" && req.method === "POST") {
    const { group, limit, since } = await readBody(req);
    try {
      return json(res, 200, await live.backfill(group, { since, limit: Number(limit) || 5000 }));
    } catch (err) {
      return json(res, 500, { error: err.message });
    }
  }

  if (url.pathname === "/api/wa/reset" && req.method === "POST") {
    // Keep the login; guarantee the browser and its profile lock are gone so
    // the next Connect cannot hang on a leftover process.
    live.logout({ unlink: false });
    // Killing the profile can block for up to two seconds waiting on the
    // kernel. The caller does not need to wait for that -- logout() has
    // already reset the state the UI reads, and the cleanup is generation
    // guarded, so a Connect pressed in the meantime is not affected by it.
    live.clearStaleProfileLockAsync().catch(() => {});
    return json(res, 200, { ...live.snapshot(), cleared: ["clearing browser profile"] });
  }

  if (url.pathname === "/api/wa/restore" && req.method === "POST") {
    // Unlink archives the capture rather than deleting it; this puts the most
    // recent archive back, merged with anything captured since.
    const r = require("./livestore").restoreLatest();
    // Not spread over live.snapshot(): its own `groups` field (every group on
    // the account) silently replaced the list of groups that were restored.
    const snap = live.snapshot();
    return json(res, 200, { restored: r.restored, restoredGroups: r.groups, status: snap.status, stores: snap.stores });
  }

  if (url.pathname === "/api/wa/logout" && req.method === "POST") {
    audit.record("wa.unlinked", { actor: who, ip, detail: { wipe: url.searchParams.get("wipe") === "1" } });
    // Unlink wipes the stored credentials so the next connect is a clean link.
    // Unlink = disconnect, forget credentials, and delete captured messages.
    await live.logout({ unlink: true, wipe: true, clearData: true });
    return json(res, 200, live.snapshot());
  }

  // ---- broadcast -----------------------------------------------------------
  if (url.pathname === "/api/broadcast/chats") {
    const tagged = live.loadTags();
    try {
      return json(res, 200, { connected: true, chats: await live.listChats(), tagged });
    } catch (e) {
      // Not connected: show the saved tags so they can still be reviewed and
      // untagged, and say why the full list is missing.
      return json(res, 200, { connected: false, reason: e.message, chats: tagged, tagged });
    }
  }
  // Shows the operator exactly how a greeting lands before it is sent.
  if (url.pathname === "/api/broadcast/preview" && req.method === "POST") {
    const { text, listId } = await readBody(req);
    const list = live.getList(listId || "");
    const chats = (list && list.chats) || [];
    return json(res, 200, {
      personalised: live.hasTokens(text),
      samples: chats.slice(0, 3).map((c) => ({ name: c.name, text: live.personalise(text, c) })),
      more: Math.max(0, chats.length - 3),
      // "You sent this exact message to this list 4 minutes ago." A slow send
      // looks like a failed one, and the obvious response is to press Send
      // again -- so the confirmation says so rather than letting it happen.
      alreadySent: live.recentlySent(text, listId || ""),
    });
  }
  if (url.pathname === "/api/broadcast/lists") {
    if (req.method === "POST") {
      const { lists } = await readBody(req);
      return json(res, 200, { lists: live.saveLists(lists) });
    }
    return json(res, 200, { lists: live.loadLists() });
  }
  if (url.pathname === "/api/broadcast/tags" && req.method === "POST") {
    const { tags } = await readBody(req);
    return json(res, 200, { tagged: live.saveTags(tags) });
  }
  // Raw bytes, not multipart: one file at a time, and the name and type come
  // from the query, which keeps the server free of a form-parsing dependency.
  if (url.pathname === "/api/broadcast/upload" && req.method === "POST") {
    try {
      const chunks = [];
      let size = 0;
      for await (const chunk of req) {
        size += chunk.length;
        if (size > 32 * 1024 * 1024) throw new Error("That file is too large");
        chunks.push(chunk);
      }
      return json(res, 200, live.saveUpload(Buffer.concat(chunks), {
        name: url.searchParams.get("name") || "file",
        type: url.searchParams.get("type") || req.headers["content-type"] || "",
      }));
    } catch (e) {
      return json(res, 400, { error: e.message });
    }
  }
  // Stop a send that is part way through. The chat being sent to right now
  // finishes; nothing after it goes.
  if (url.pathname === "/api/broadcast/stop" && req.method === "POST") {
    const out = live.stopBroadcast();
    if (out.ok) audit.record("broadcast.failed", { actor: who, ip, detail: { reason: "stopped by hand", notSent: out.remaining } });
    return json(res, out.ok ? 200 : 400, out.ok ? out : { error: out.reason });
  }

  if (url.pathname === "/api/broadcast/recall" && req.method === "POST") {
    try {
      const out = await live.recallBroadcast({});
      audit.record("broadcast.recalled", { actor: who, ip, detail: { recalled: (out && out.recalled) || 0, failed: (out && out.failed) || 0 } });
      return json(res, 200, out);
    } catch (e) {
      return json(res, 400, { error: e.message });
    }
  }
  if (url.pathname === "/api/broadcast/send" && req.method === "POST") {
    const { text, dryRun, listId, mediaId, mediaIds } = await readBody(req);
    try {
      const out = await live.broadcast(text, { dryRun: Boolean(dryRun), listId: listId || "",
        mediaId: mediaId || "", mediaIds: Array.isArray(mediaIds) ? mediaIds : [] });
      // Counts and lengths, never the message. An audit trail that quotes what
      // was sent is a second copy of the thing it is supposed to be protecting.
      if (!dryRun) {
        audit.record("broadcast.sent", { actor: who, ip, detail: {
          listId: listId || "(default)", recipients: (out && out.results ? out.results.length : 0),
          sent: (out && out.sent) || 0, failed: (out && out.failed) || 0,
          attachments: (Array.isArray(mediaIds) ? mediaIds.length : 0) + (mediaId ? 1 : 0),
          characters: String(text || "").length,
        } });
      }
      return json(res, 200, out);
    } catch (e) {
      if (!dryRun) audit.record("broadcast.failed", { actor: who, ip, detail: { reason: e.message } });
      return json(res, 400, { error: e.message });
    }
  }
  if (url.pathname === "/api/broadcast/relay") {
    if (req.method === "POST") {
      const cfg = await readBody(req);
      return json(res, 200, live.saveRelay(cfg));
    }
    return json(res, 200, live.loadRelay());
  }
  if (url.pathname === "/api/broadcast/status") {
    // Refresh the delivery ticks as the UI polls, throttled inside live.js.
    await live.refreshAcks().catch(() => {});
    return json(res, 200, live.broadcastStatus());
  }

  if (url.pathname === "/api/send" && req.method === "POST") {
    const { date, text, target } = await readBody(req);
    try {
      const payload = text || buildDigest(date).text;
      // Prefer the live-linked session so only one QR scan is ever needed.
      const r = live.snapshot().status === "ready"
        ? await live.send(payload, target)
        : { to: await getWhatsapp().sendToSelf(payload), parts: 1 };
      return json(res, 200, { ok: true, sent: date || "rundown", to: r.to, parts: r.parts });
    } catch (err) {
      return json(res, 500, { ok: false, error: err.message });
    }
  }

  const file = url.pathname === "/" ? "index.html" : url.pathname.replace(/^\/+/, "");
  const full = path.join(PUBLIC_DIR, file);
  if (!full.startsWith(PUBLIC_DIR) || !fs.existsSync(full)) {
    res.writeHead(404).end("Not found");
    return;
  }
  // The dashboard goes through html() so its scripts get the nonce the content
  // policy demands. Without that the policy would block the whole page.
  if (path.extname(full) === ".html") return html(req, res, full);

  const types = { ".css": "text/css", ".js": "text/javascript",
    ".png": "image/png", ".svg": "image/svg+xml", ".webmanifest": "application/manifest+json",
    ".ico": "image/x-icon", ".woff2": "font/woff2", ".json": "application/json" };
  const ext = path.extname(full);
  // Icons and the manifest may be cached; anything else is served fresh. No
  // cache headers at all meant browsers applied heuristic caching to the
  // dashboard: after a code change the page kept serving the old script, so
  // fixes looked like they had not landed and old bugs looked like they had
  // come back.
  const cacheable = [".png", ".svg", ".ico", ".woff2", ".webmanifest"].includes(ext);
  res.writeHead(200, {
    ...guard.headers(req, { kind: cacheable ? "asset" : "api" }),
    "Content-Type": types[ext] || "text/plain; charset=utf-8",
  });
  fs.createReadStream(full).pipe(res);
});

// Tearing down the WhatsApp browser mid-connect makes whatsapp-web.js reject
// from an internal handler that has no catch (Client.js -> Network.getResponseBody),
// which by default takes the whole process down. That crash is what made the
// connect flow look flaky: the server died, so the UI kept showing a stale
// error. Puppeteer teardown noise must never kill the dashboard.
const TEARDOWN_NOISE = /Target closed|Protocol error|Session closed|Execution context was destroyed|Target\.closeTarget/i;

process.on("unhandledRejection", (err) => {
  const msg = (err && err.message) || String(err);
  if (TEARDOWN_NOISE.test(msg)) {
    console.warn(`  (ignored browser teardown error: ${msg.slice(0, 80)})`);
    return;
  }
  console.error("Unhandled rejection:", err);
});

process.on("exit", (code) => {
  if (code !== 0) console.error(`  [node] exiting with code ${code}`);
});

process.on("uncaughtException", (err) => {
  const msg = (err && err.message) || String(err);
  if (TEARDOWN_NOISE.test(msg)) {
    console.warn(`  (ignored browser teardown error: ${msg.slice(0, 80)})`);
    return;
  }
  console.error("Uncaught exception:", err);
});

// A killed server leaves its headless Chrome holding the WhatsApp profile lock,
// which makes the next start fail with "browser is already running".
let stopping = false;
for (const sig of ["SIGINT", "SIGTERM"]) {
  process.on(sig, async () => {
    if (stopping) process.exit(0);   // a second Ctrl-C means now
    stopping = true;
    // Close the browser; do NOT log out. logout() defaults to unlinking the
    // device, which is why stopping the server used to cost a fresh QR scan.
    const capped = new Promise((r) => setTimeout(r, 8000));
    try { await Promise.race([live.shutdown(), capped]); } catch { /* going down */ }
    process.exit(0);
  });
}

// A previous run may have left headless Chrome holding the WhatsApp profile.
// Clearing it at boot means a server restart is always enough to recover -- the
// user should never see "browser is already running".
// A stored WhatsApp profile means an account is linked: never show sample data
// for it, even before the browser is started again.
// A chromium profile on disk is not a login -- showing a QR creates one. Only
// a session that actually authenticated leaves this marker behind.
if (fs.existsSync(process.env.LINKED_FLAG || path.join(secrets.DATA_DIR, "linked.flag"))) process.env.WA_LINKED = "1";

// Re-apply the saved group selection so captured messages are found after a
// restart, without needing the WhatsApp tab to be opened first.
const savedWatch = live.snapshot().watching;
if (savedWatch.c5) process.env.C5_GROUP = savedWatch.c5;
if (savedWatch.c3) process.env.C3_GROUP = savedWatch.c3;

// Only clear leftovers when nobody else is using the profile: the clear is a
// SIGKILL of every Chromium on it, and a second server (a test or dev copy)
// must not take down a live session owned by another instance.
const profileOwner = live.profileOwner();
if (profileOwner) {
  console.log(`  another instance (pid ${profileOwner.pid}) is using the WhatsApp profile — leaving it alone`);
} else {
  try {
    const cleared = live.clearStaleProfileLock();
    if (cleared.length) console.log(`  cleared stale WhatsApp session: ${cleared.join(", ")}`);
  } catch {
    /* nothing to clear */
  }
}

// One-line environment fingerprint: on a container this is what tells you which
// Chromium is in use and how much memory the box actually has.
try {
  const info = live.environmentInfo();
  console.log(`  env: ${info.platform}/${info.arch} · chromium ${info.chromium} · ${info.memory}`);
} catch {
  /* non-fatal */
}

// Before anything opens a port: can this process read its own accounts?
//
// If DATA_KEY has changed, or the volume holding the generated key was replaced,
// the accounts file is encrypted under a key this process does not have. The
// server used to come up anyway -- "sign-in: ON", a login page, and every
// attempt failing with a decryption error -- which is the worst of both: it
// looks alive, nobody can get in, and the bootstrap has already decided there
// is no admin. Refusing to start says what is wrong once, in words that name
// the fix, and leaves the data untouched for somebody to put the key back.
//
// A fast local file read, so this costs nothing against a health check.
{
  let unreadable = null;
  try { users.list(); } catch (e) { unreadable = (e && e.message) || String(e); }
  if (unreadable && /will not decrypt/.test(unreadable)) {
    console.log("");
    console.log("  ╔══════════════════════════════════════════════════════════════════════════╗");
    console.log("  ║  REFUSING TO START — THE ACCOUNTS FILE CANNOT BE DECRYPTED                ║");
    console.log("  ╚══════════════════════════════════════════════════════════════════════════╝");
    console.log(`  ${unreadable}`);
    console.log("");
    console.log("  This is almost always one of two things:");
    console.log("");
    console.log("    DATA_KEY was changed, or was set for the first time on data that was");
    console.log("    already encrypted under a generated key. Put the previous key back.");
    console.log("");
    console.log("    The volume holding the generated key was replaced, so the key that");
    console.log(`    encrypted this data is gone. Look for a copy of ${secrets.KEY_DIR}.`);
    console.log("");
    console.log("  Nothing has been changed or overwritten. The data is still there and is");
    console.log("  readable the moment the right key is back.");
    console.log("");
    console.log("  Starting over instead, and losing every account: move the file aside");
    console.log(`  (${users.USERS_FILE}) and start again. That cannot be undone.`);
    console.log("");
    process.exit(1);
  }
}

server.listen(PORT, "0.0.0.0", () => {
  const dates = datesAvailable();
  console.log(`\n  C5 account monitor  →  http://localhost:${PORT}`);
  // Said plainly at boot: an open deployment looks identical to a protected
  // one until someone opens the URL, and this one can broadcast from the
  // linked WhatsApp account.
  // On a container, anything written outside the mounted volume is lost on the
  // next deploy. WWEBJS_PATH is the dangerous one: its default sits beside the
  // code, not under data/, so forgetting it costs the WhatsApp login every time
  // the service restarts -- and that looks like WhatsApp logging you out.
  {
    const vol = process.env.DATA_VOLUME_PATH || "/app/data";
    const inContainer = fs.existsSync("/.dockerenv") || Boolean(process.env.RAILWAY_ENVIRONMENT) || Boolean(process.env.RENDER);
    if (inContainer && fs.existsSync(vol)) {
      const paths = {
        WWEBJS_PATH: process.env.WWEBJS_PATH || path.join(__dirname, "..", ".wwebjs_auth"),
        USERS_FILE: users.USERS_FILE,
        USERS_DATA_DIR: workers.USERS_DATA,
        LIVE_STORE_DIR: process.env.LIVE_STORE_DIR || path.join(secrets.DATA_DIR, "live"),
        SESSIONS_FILE: sessions.FILE,
        AUDIT_DIR: audit.DIR,
      };
      // Only when the key is actually kept in a file. With DATA_KEY set in the
      // environment there is nothing on disk to lose.
      const keyOnDisk = secrets.mode().dataKeySource === "file";
      if (keyOnDisk) paths.KEY_DIR = secrets.KEY_DIR;

      const wrong = Object.entries(paths)
        .filter(([, v]) => !path.resolve(v).startsWith(path.resolve(vol)));
      if (wrong.length) {
        console.log("");
        console.log(`  ⚠  these are NOT on the persistent volume (${vol}) and will be lost on the next deploy:`);
        for (const [k, v] of wrong) console.log(`       ${k} = ${v}`);
        console.log("     Set them to paths under the volume. A lost WWEBJS_PATH means re-scanning the QR every deploy.");
        console.log("");
      }

      // Its own warning, in its own words, because this one is not an
      // inconvenience. The encryption key is generated on first boot and kept
      // in a file; if that file is on the container's own filesystem rather
      // than the volume, the next deploy makes a fresh one -- and everything
      // written under the old key becomes permanently unreadable. Not "sign in
      // again": gone. Setting DATA_KEY in the environment removes the problem
      // entirely, which is why that is what this says to do.
      if (keyOnDisk && !path.resolve(secrets.KEY_DIR).startsWith(path.resolve(vol))) {
        console.log("  ╔══════════════════════════════════════════════════════════════════════════╗");
        console.log("  ║  STOP — THE ENCRYPTION KEY IS NOT ON THE PERSISTENT VOLUME                ║");
        console.log("  ║                                                                          ║");
        console.log("  ║  Everything written from now on is encrypted with a key that this         ║");
        console.log("  ║  deploy will throw away. After the next deploy it CANNOT BE RECOVERED:    ║");
        console.log("  ║  accounts, broadcast lists and the audit log would all be unreadable.     ║");
        console.log("  ║                                                                          ║");
        console.log("  ║  Fix it now, before anyone uses this. Either set DATA_KEY in the          ║");
        console.log("  ║  environment (best — the key then lives outside the disk it protects),    ║");
        console.log("  ║  or point KEY_DIR at a folder under the volume.                           ║");
        console.log("  ║                                                                          ║");
        console.log("  ║    node -e \"console.log(require('crypto').randomBytes(32).toString('base64url'))\"");
        console.log("  ╚══════════════════════════════════════════════════════════════════════════╝");
        console.log("");
      }
    }
  }

  // What the protection actually is on this deployment, rather than what it is
  // assumed to be. Both of these have silently been wrong before.
  for (const line of secrets.describe()) console.log(`  ${line}`);

  // Old data directories were written before any of this existed. Bringing them
  // under encryption on the way up means nobody has to run a migration, and a
  // file left in the clear is not left in the clear for months.
  {
    const legacy = [users.USERS_FILE];
    const moved = legacy.filter((f) => { try { return crypt.encryptInPlace(f); } catch { return false; } });
    if (moved.length) console.log(`  encrypted ${moved.length} file${moved.length === 1 ? "" : "s"} that were still in the clear`);
  }

  // Data nobody needs any more is removed on a schedule rather than kept
  // forever by default. See retention.js for the windows.
  retention.schedule();

  // The admin exists from the first boot, so the site is never up without an
  // owner who could approve accounts.
  let admin = null;
  try { admin = users.ensureAdmin(); } catch (e) { console.error("  could not create the admin account:", e.message); }
  if (auth.enabled()) {
    const all = users.list();
    const waiting = all.filter((u) => u.status === "pending").length;
    console.log(`  sign-in: ON · ${all.length} account${all.length === 1 ? "" : "s"}` +
      (waiting ? ` · ${waiting} waiting for approval` : ""));
    if (admin) {
      console.log(`  admin: ${admin.email}${admin.twoFactor ? " · 2FA on" : " · 2FA off (turn it on from the app)"}`);
      if (users.adminPasswordIsWeak()) {
        console.log(`  ⚠  the admin password from the environment is under ${users.MIN_PASSWORD} characters — change it in Security`);
      }
      if (process.env.OPEN_SIGNUP === "1") {
        console.log("  ⚠  OPEN_SIGNUP=1 — anyone who registers is let straight in");
      }
    } else if (!String(process.env.ADMIN_EMAIL || "").trim()) {
      console.log("  no ADMIN_EMAIL set — nobody can approve new accounts until one exists");
    }
  } else {
    console.log("  sign-in: OFF — anyone with the URL can read the chats and broadcast.");
    console.log("  set ADMIN_EMAIL and ADMIN_PASSWORD to turn accounts on.");
  }
  console.log(`  ${dates.length} days loaded (${dates[0]} .. ${dates[dates.length - 1]})\n`);
});

// Only once the port is answering. Starting Chrome before this made the host
// wait through a browser launch and a history pull before its first health
// check, which on a slow deploy reads as a failed one.
setTimeout(() => {
  if (profileOwner) {
    console.log("  not starting WhatsApp here — the profile belongs to another instance");
    return;
  }
  // Ready before anyone presses Connect, so the QR is already waiting.
  try { live.prewarm(); } catch { /* non-fatal */ }
}, Number(process.env.PREWARM_DELAY_MS || 1500));

