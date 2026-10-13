// The broadcast screen's new parts, in a real browser.
//
// Three things, each of which exists because of a way the screen could cost
// somebody something real:
//
//   Stopping. A send to two hundred chats takes eight minutes. Spotting a
//   mistake at chat three used to mean watching the other 197 go out.
//
//   The draft. A long message lost to a refresh, a phone locking, or a tab the
//   browser decided to discard.
//
//   The duplicate warning. A slow send looks like a failed one, and the obvious
//   response is to press Send again.
//
// The WhatsApp side is answered from a fixture, so nothing is ever sent and the
// test does not need a linked phone. Run against a server with sign-in off.
const puppeteer = require("puppeteer");
const BASE = process.env.UI_TEST_URL || "http://localhost:4372";

let pass = 0, fail = 0;
const ok = (n, c, d = "") => { c ? (pass++, console.log(`  ok   ${n}`)) : (fail++, console.log(`  FAIL ${n}${d ? "\n       " + d : ""}`)); };
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

const CHATS = [
  { id: "1@c.us", name: "Meridian Shipping", isGroup: false },
  { id: "2@c.us", name: "Pacific Bulk", isGroup: false },
  { id: "3@c.us", name: "Oldendorff Desk", isGroup: false },
];
const LIST = { id: "l1", name: "Morning list", chats: CHATS.map(({ id, name }) => ({ id, name })) };

// The state the page polls. Mutated by the test to play out a send.
let status = { running: false, results: [] };
let stopped = false;
let alreadySent = null;

(async () => {
  const b = await puppeteer.launch({ headless: true, args: ["--no-sandbox"] });
  const p = await b.newPage();
  await p.setViewport({ width: 1440, height: 1000 });

  const errs = [];
  p.on("pageerror", (e) => errs.push(e.message));
  p.on("console", (m) => { if (m.type() === "error" && !/Failed to load resource/i.test(m.text())) errs.push(m.text()); });

  await p.setRequestInterception(true);
  p.on("request", (req) => {
    const u = new URL(req.url());
    const reply = (body, code = 200) => req.respond({ status: code, contentType: "application/json", body: JSON.stringify(body) });
    switch (u.pathname) {
      case "/api/broadcast/chats": return reply({ connected: true, chats: CHATS, tagged: LIST.chats });
      case "/api/broadcast/lists": return reply({ lists: [LIST] });
      case "/api/broadcast/status": return reply(status);
      case "/api/broadcast/relay": return reply({ enabled: false, sourceId: "", sourceName: "", listId: "" });
      case "/api/broadcast/preview": return reply({ personalised: false, samples: [], more: 0, alreadySent });
      case "/api/broadcast/stop":
        stopped = true;
        status = { ...status, stopping: true };
        return reply({ ok: true, remaining: 2, droppedQueued: 0 });
      case "/api/wa/status": return reply({ status: "ready", connected: true, me: "Tester", groups: [], watching: {}, captured: 0 });
      default: return req.continue();
    }
  });

  await p.goto(BASE, { waitUntil: "networkidle0" });
  await p.click("#tab-bc");
  await wait(1200);

  // ---- the draft -----------------------------------------------------------
  console.log("\nthe draft that survives a refresh");

  const longMessage = "Morning all. Looking for a Capesize, 180,000 dwt, laycan 12-18 November, " +
    "Richards Bay to Qingdao. Please revert with your best indications by close of business.";
  await p.type("#bcText", longMessage);
  await wait(900);   // the save is debounced

  ok("the draft is kept in this browser and nowhere else", await p.evaluate(() => {
    try { return (localStorage.getItem("bcDraft") || "").length > 50; } catch { return false; }
  }));

  await p.reload({ waitUntil: "networkidle0" });
  await p.click("#tab-bc");
  await wait(1400);

  ok("it comes back after a refresh",
    (await p.$eval("#bcText", (e) => e.value)) === longMessage,
    (await p.$eval("#bcText", (e) => e.value)).slice(0, 60));
  ok("and the page says it restored it rather than doing it silently",
    await p.$eval("#bcDraftNote", (e) => !e.hidden));

  await p.click("#bcDraftDrop");
  await wait(500);
  ok("discarding it clears the box", (await p.$eval("#bcText", (e) => e.value)) === "");
  ok("and clears what was stored", await p.evaluate(() => {
    try { return localStorage.getItem("bcDraft") === null; } catch { return true; }
  }));
  ok("and the note goes away", await p.$eval("#bcDraftNote", (e) => e.hidden));

  // ---- stopping ------------------------------------------------------------
  console.log("\nstopping a send");

  ok("there is nothing to stop before a send starts", await p.$eval("#bcStop", (e) => e.hidden));

  // A send in progress: one gone, one going, one waiting.
  status = {
    running: true, total: 3, done: 1, sent: 1, failed: 0,
    listId: "l1", listName: "Morning list", startedAt: new Date().toISOString(),
    results: [
      { id: "1@c.us", name: "Meridian Shipping", state: "sent", ack: 2, messageId: "m1" },
      { id: "2@c.us", name: "Pacific Bulk", state: "sending" },
      { id: "3@c.us", name: "Oldendorff Desk", state: "waiting" },
    ],
  };
  // The idle pulse is every four seconds, so give the page time to notice the
  // send rather than racing it.
  await wait(5200);

  ok("Stop appears while a send is running", await p.$eval("#bcStop", (e) => !e.hidden));
  ok("Recall is not offered mid-send", await p.$eval("#bcRecall", (e) => e.hidden));
  const progress = await p.$eval("#bcProgress", (e) => e.innerText);
  ok("the progress says how far it has got", /Sending… 1 of 3/.test(progress), progress.slice(0, 80));

  await p.click("#bcStop");
  await wait(600);
  const sheetText = await p.evaluate(() => { const s = document.querySelector(".sheet"); return s ? s.innerText : ""; });
  ok("it asks first", /Stop this broadcast/.test(sheetText), sheetText.slice(0, 120));
  ok("it says how many will not be sent", /1 chat has not been sent to/.test(sheetText), sheetText.slice(0, 200));
  ok("it is honest that the one in flight will finish",
    /being sent to right now will finish/.test(sheetText), sheetText.slice(0, 260));
  ok("it points at Recall for what has already gone", /Recall/.test(sheetText));

  await p.evaluate(() => { const btn = document.querySelector(".sheet .btn.danger, .sheet .primary"); if (btn) btn.click(); });
  await wait(1400);
  ok("the stop actually reached the server", stopped);
  ok("the button says it is stopping, and cannot be pressed twice",
    await p.$eval("#bcStop", (e) => /Stopping/.test(e.textContent) && e.disabled));

  // Now the send finishes, part sent and part stopped.
  status = {
    running: false, stopping: false, total: 3, done: 3, sent: 1, failed: 0,
    listId: "l1", listName: "Morning list",
    startedAt: new Date().toISOString(), finishedAt: new Date().toISOString(),
    results: [
      { id: "1@c.us", name: "Meridian Shipping", state: "sent", ack: 2, messageId: "m1" },
      { id: "2@c.us", name: "Pacific Bulk", state: "sent", ack: 1, messageId: "m2" },
      { id: "3@c.us", name: "Oldendorff Desk", state: "stopped" },
    ],
  };
  await wait(5200);

  const after = await p.$eval("#bcProgress", (e) => e.innerText);
  ok("the result says what was stopped", /1 stopped/.test(after), after.slice(0, 120));
  ok("a stopped chat is not shown as a failure", !/failed/i.test(after), after.slice(0, 120));
  ok("the stopped chat is still listed, so it is clear where it got to",
    /Oldendorff Desk/.test(after), after.slice(0, 200));
  ok("Stop goes away once it has finished", await p.$eval("#bcStop", (e) => e.hidden));
  ok("Recall is offered now, for what did go out", await p.$eval("#bcRecall", (e) => !e.hidden));

  // ---- the duplicate warning ----------------------------------------------
  console.log("\nsending the same thing twice");

  alreadySent = { at: new Date(Date.now() - 4 * 60e3).toISOString(), sent: 3, listName: "Morning list", minutesAgo: 4 };
  await p.$eval("#bcText", (e) => { e.value = ""; });
  await p.type("#bcText", "Same message as before");
  await wait(700);
  await p.click("#bcSend");
  await wait(1000);

  const dupe = await p.evaluate(() => { const s = document.querySelector(".sheet"); return s ? s.innerText : ""; });
  ok("the confirmation says it has gone before", /already sent this/i.test(dupe), dupe.slice(0, 200));
  ok("it says when, and how many it reached",
    /4 minutes ago/.test(dupe) && /3 chats/.test(dupe), dupe.slice(0, 400));
  ok("it says plainly what pressing on will do",
    /will send it twice/.test(dupe), dupe.slice(0, 400));
  ok("and the button no longer just says Send",
    /again anyway/i.test(dupe), dupe.slice(0, 500));

  // Backing out of it must send nothing.
  await p.evaluate(() => {
    const btns = [...document.querySelectorAll(".sheet button")];
    const cancel = btns.find((x) => /cancel/i.test(x.textContent));
    if (cancel) cancel.click();
  });
  await wait(600);
  ok("backing out leaves the message where it was",
    (await p.$eval("#bcText", (e) => e.value)) === "Same message as before");

  // With no recent send, the warning is not shown at all.
  alreadySent = null;
  await p.click("#bcSend");
  await wait(1000);
  const plain = await p.evaluate(() => { const s = document.querySelector(".sheet"); return s ? s.innerText : ""; });
  ok("an ordinary send is not nagged about", !/already sent this/i.test(plain), plain.slice(0, 160));
  ok("and its button is the ordinary one", /Send now/.test(plain), plain.slice(0, 200));
  await p.evaluate(() => {
    const cancel = [...document.querySelectorAll(".sheet button")].find((x) => /cancel/i.test(x.textContent));
    if (cancel) cancel.click();
  });
  await wait(400);

  ok("no JavaScript faults in any of that", errs.length === 0, errs.join(" | "));

  await b.close();
  console.log(`\n${pass} passed, ${fail} failed\n`);
  process.exit(fail ? 1 : 0);
})();
