// The Security & privacy screen, in a real browser.
//
// The point of the screen is that somebody can read it and know where they
// stand: what their account reaches, what it does not, how the data is held,
// and what they can do about it. So the checks here are about what it actually
// says -- not that the elements exist, but that a customer is told "no" where
// the answer is no, and that the controls do what they claim.
//
// Needs a running server with accounts on and WORKERS_OFF=1. The flag matters:
// this suite signs several accounts in, and without it each one starts its own
// Chromium for its own WhatsApp -- about 1.2 GB each -- which starves the
// browser running the test until the page stops responding. Nothing here is
// about a customer's WhatsApp session, so there is nothing to lose by it.
// test-ui-accounts.js is the suite that does need real workers, which is why it
// runs against its own server on its own port.
const puppeteer = require("puppeteer");
const BASE = process.env.UI_TEST_URL || "http://localhost:4329";
const ADMIN = { email: process.env.TEST_ADMIN_EMAIL || "owner@test.com", password: process.env.TEST_ADMIN_PASSWORD || "a long admin phrase" };
const CUST = { email: "broker@test.com", password: "a quiet harbour 11" };

let pass = 0, fail = 0;
const ok = (n, c, d = "") => { c ? (pass++, console.log(`  ok   ${n}`)) : (fail++, console.log(`  FAIL ${n}${d ? "\n       " + d : ""}`)); };
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

(async () => {
  const b = await puppeteer.launch({ headless: true, args: ["--no-sandbox"] });

  async function fresh() {
    const ctx = await b.createBrowserContext();
    const p = await ctx.newPage();
    await p.setViewport({ width: 1440, height: 1000 });
    const errs = [];
    p.on("pageerror", (e) => errs.push(e.message));
    p.on("console", (m) => {
      if (m.type() !== "error") return;
      const t = m.text();
      if (/Failed to load resource/i.test(t)) return;
      errs.push(t);
    });
    return { ctx, p, errs };
  }

  async function signIn(p, who) {
    await p.goto(BASE + "/login", { waitUntil: "networkidle0" });
    await p.type("#email", who.email);
    await p.type("#pw", who.password);
    await p.click("#go");
    await wait(2000);
  }

  // Seeds what the later checks need rather than depending on another suite
  // having run first: a customer account, registered and approved.
  {
    const post = (path, body, cookie) => fetch(BASE + path, {
      method: "POST", redirect: "manual",
      headers: { "Content-Type": "application/json", ...(cookie ? { cookie } : {}) },
      body: JSON.stringify(body || {}),
    });
    await post("/api/register", { email: CUST.email, password: CUST.password, name: "A Customer" });
    const signin = await post("/api/login", ADMIN);
    const cookie = String(signin.headers.get("set-cookie") || "").split(";")[0];
    const list = await (await fetch(BASE + "/api/users", { headers: { cookie } })).json();
    const u = (list.users || []).find((x) => x.email === CUST.email);
    if (u && u.status !== "active") await post("/api/users/status", { id: u.id, status: "active" }, cookie);
  }

  // A row of the access table, by the data it names.
  const accessRow = (p, label) => p.evaluate((l) => {
    const tr = [...document.querySelectorAll("#seAccess tr")].find((r) => r.children[0].textContent.includes(l));
    return tr ? { answer: tr.children[1].textContent, cls: tr.children[1].className, why: tr.children[2].textContent } : null;
  }, label);

  // ---- the admin ------------------------------------------------------------
  {
    console.log("\nSecurity, as the administrator");
    const { ctx, p, errs } = await fresh();
    await signIn(p, ADMIN);

    ok("the Security tab is there", await p.$eval("#tab-se", (e) => !e.hidden));
    await p.click("#tab-se");
    await wait(2000);

    const meta = await p.$eval("#seMeta", (e) => e.textContent);
    ok("it says which kind of account this is", /Administrator/.test(meta), meta);


    // The broker's own tools are deliberately not listed here any more: a
    // privacy table is not the place for somebody to learn they exist.
    for (const gone of ["C5 account reading", "C3 cargo", "vessel matches", "Chat history", "The inbox", "Account approval"]) {
      ok(`"${gone}" is not listed at all`, (await accessRow(p, gone)) === null, gone);
    }
    const other = await accessRow(p, "Anyone else's");
    ok("nobody reaches another account's data, admin included",
      other && other.answer === "No", JSON.stringify(other));

    const prot = await p.$eval("#seProtect", (e) => e.innerText);
    ok("it says the data on disk is encrypted", /encrypted/i.test(prot), prot.slice(0, 80));
    ok("it names the algorithm rather than just saying 'secure'", /AES-256-GCM/.test(prot));
    ok("it says a copied cookie stops working", /copied elsewhere stops working/.test(prot));
    ok("it is honest about where the key is",
      /key is held outside|key is stored on the server/.test(prot), prot.slice(0, 200));

    const ret = await p.$eval("#seRetention", (e) => e.innerText);
    ok("how long things are kept is stated", /removed automatically after/.test(ret), ret.slice(0, 120));

    // ---- the password meter and the server's rules -------------------------
    await p.type("#pwNew", "short");
    await wait(250);
    ok("the meter appears once there is something to measure", await p.$eval("#pwMeter", (e) => !e.hidden));
    ok("it says how much further to go",
      /more characters? needed/.test(await p.$eval("#pwMsg", (e) => e.textContent)));

    await p.$eval("#pwNew", (e) => { e.value = ""; });
    await p.type("#pwNew", "a considerably longer passphrase");
    await wait(250);
    const strongClass = await p.$eval("#pwMeter", (e) => e.className);
    ok("a long passphrase rates well", /s[45]/.test(strongClass), strongClass);

    // A known-bad password is refused by the server, with its reason shown.
    await p.$eval("#pwNew", (e) => { e.value = ""; });
    await p.type("#pwCur", ADMIN.password);
    await p.type("#pwNew", "password123!");
    await p.click("#pwSave");
    await wait(1200);
    ok("a padded common password is refused, with the reason",
      /anybody tries|commonly used/.test(await p.$eval("#pwMsg", (e) => e.textContent)),
      await p.$eval("#pwMsg", (e) => e.textContent));

    // ---- the one admin-only card that is left ------------------------------
    ok("the admin-only section is shown to the admin", await p.$eval("#seAdmin", (e) => !e.hidden));
    ok("it reports what the customers' sessions are costing",
      (await p.$eval("#acWorkers", (e) => e.innerText)).length > 0);
    ok("the screen no longer carries a deployment or advice panel",
      await p.evaluate(() => !document.querySelector("#seDeploy") && !document.querySelector("#seAdvice")));

    // ---- export and the danger zone ---------------------------------------
    const exported = await p.evaluate(async () => {
      const r = await fetch("/api/me/export");
      if (!r.ok) return { ok: false };
      const d = await r.json();
      return { ok: true, keys: Object.keys(d), hasAccount: Boolean(d.account) };
    });
    ok("an export comes back with the account in it", exported.ok && exported.hasAccount, JSON.stringify(exported));
    ok("the export carries the broadcast lists",
      exported.keys.includes("broadcastLists"), JSON.stringify(exported.keys));
    ok("the export no longer carries a session list or an activity trail",
      !exported.keys.includes("signedInOn") && !exported.keys.includes("activity"),
      JSON.stringify(exported.keys));

    await p.click("#seDelete");
    await wait(600);
    ok("deleting needs the word typed",
      /Type DELETE/.test(await p.$eval("#seDelMsg", (e) => e.textContent)));

    ok("no page errors anywhere on the screen", errs.length === 0, errs.join(" | "));
    await ctx.close();
  }

  // ---- a customer -----------------------------------------------------------
  {
    console.log("\nSecurity, as a customer");
    const { ctx, p, errs } = await fresh();
    await signIn(p, CUST);

    ok("a customer gets the Security tab too", await p.$eval("#tab-se", (e) => !e.hidden));
    await p.click("#tab-se");
    await wait(2000);

    const meta = await p.$eval("#seMeta", (e) => e.textContent);
    ok("it does not call them an administrator", /Broadcast account/.test(meta), meta);

    ok("they are told the no rows are unreachable, not merely hidden",
      /unreachable/.test(await p.$eval("#seRoleLine", (e) => e.textContent)));

    for (const [label, want] of [
      ["Your broadcast lists", "Yes"],
      ["Your own linked WhatsApp", "Yes"],
      ["Your broadcast history", "Yes"],
      ["Your sign-in and your password", "Yes"],
      ["Anyone else's", "No"],
    ]) {
      const row = await accessRow(p, label);
      ok(`"${label}" says ${want}`, row && row.answer === want, JSON.stringify(row));
    }
    // And nothing about the broker's own tools is mentioned to a customer.
    const table = await p.$eval("#seAccess", (e) => e.innerText);
    for (const word of ["C5", "C3", "vessel", "inbox", "history export", "approval", "audit"]) {
      ok(`a customer is never shown "${word}"`, !new RegExp(word, "i").test(table), table.slice(0, 200));
    }

    ok("the deployment section is not theirs to see", await p.$eval("#seAdmin", (e) => e.hidden));
    ok("two-factor is not offered to a customer", await p.$eval("#seTfBlock", (e) => e.hidden));


    // The admin's views must refuse them even though the tab is shared.
    const refused = await p.evaluate(async () => {
      const out = {};
      for (const path of ["/api/users", "/api/dates", "/api/digest"]) {
        out[path] = (await fetch(path)).status;
      }
      return out;
    });
    for (const [path, status] of Object.entries(refused)) {
      ok(`${path} is refused for a customer`, status === 403, String(status));
    }

    // Their own data, though, is theirs.
    const mine = await p.evaluate(async () => ({
      security: (await fetch("/api/me/security")).status,
      exportable: (await fetch("/api/me/export")).status,
    }));
    ok("their own security view is allowed", mine.security === 200, JSON.stringify(mine));
    ok("their own export is allowed", mine.exportable === 200, JSON.stringify(mine));

    ok("no page errors for a customer", errs.length === 0, errs.join(" | "));
    await ctx.close();
  }

  // ---- deleting an account, for real ---------------------------------------
  {
    console.log("\ndeleting an account");
    const email = `doomed${Date.now()}@test.com`;
    const password = "a quiet harbour 13";
    const { ctx, p, errs } = await fresh();

    // Register and approve, so there is something to delete that nothing else
    // in the suite depends on.
    await p.goto(BASE + "/login", { waitUntil: "networkidle0" });
    const registered = await p.evaluate(async (e, pw) => {
      const r = await fetch("/api/register", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: e, password: pw, name: "Doomed" }) });
      return { status: r.status, body: await r.text() };
    }, email, password);
    ok("a throwaway account can be registered", registered.status === 200, JSON.stringify(registered));

    const { ctx: actx, p: ap } = await fresh();
    await signIn(ap, ADMIN);
    const approved = await ap.evaluate(async (e) => {
      const list = await (await fetch("/api/users")).json();
      const u = (list.users || []).find((x) => x.email === e);
      if (!u) return { found: false };
      const r = await fetch("/api/users/status", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id: u.id, status: "active" }) });
      return { found: true, status: r.status };
    }, email);
    ok("and approved", approved.found && approved.status === 200, JSON.stringify(approved));

    await signIn(p, { email, password });
    ok("the throwaway account signs in", await p.$("#tab-se") !== null, p.url());
    await p.click("#tab-se");
    await wait(1800);

    await p.type("#seDelPw", "the wrong password here");
    await p.type("#seDelConfirm", "DELETE");
    await p.click("#seDelete");
    await wait(500);
    // The confirmation sheet, then the refusal.
    await p.evaluate(() => { const b = document.querySelector(".sheet .btn.danger, .sheet .primary"); if (b) b.click(); });
    await wait(1200);
    ok("the wrong password does not delete anything",
      /not right/.test(await p.$eval("#seDelMsg", (e) => e.textContent)),
      await p.$eval("#seDelMsg", (e) => e.textContent));

    await p.$eval("#seDelPw", (e) => { e.value = ""; });
    await p.type("#seDelPw", password);
    await p.click("#seDelete");
    await wait(500);
    await p.evaluate(() => { const b = document.querySelector(".sheet .btn.danger, .sheet .primary"); if (b) b.click(); });

    // The page sends them to the sign-in screen once the delete comes back.
    // Polled rather than slept through, so a slow run does not read the URL
    // while the navigation is still in flight.
    for (let i = 0; i < 40 && !/\/login/.test(p.url()); i++) await wait(250);
    ok("after deleting, they are signed out", /\/login/.test(p.url()), p.url());

    const gone = await ap.evaluate(async (e) => {
      const list = await (await fetch("/api/users")).json();
      return !list.users.some((x) => x.email === e);
    }, email);
    ok("the account is gone from the list", gone);

    const cannotSignIn = await ap.evaluate(async (e, pw) => {
      const r = await fetch("/api/login", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: e, password: pw }) });
      return r.status;
    }, email, password);
    ok("and it cannot sign in any more", cannotSignIn === 401, String(cannotSignIn));

    ok("no page errors while deleting", errs.length === 0, errs.join(" | "));
    await ctx.close(); await actx.close();
  }

  await b.close();
  console.log(`\n${pass} passed, ${fail} failed\n`);
  process.exit(fail ? 1 : 0);
})();
