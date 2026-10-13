// The Inbox tab in a real browser, with the WhatsApp side stubbed.
//
// Written after two things broke at once and both were reported as "the inbox":
// the chat list showing phone numbers instead of names, and a chat losing its
// history when it was opened a second time. The first lives in live.js and is
// covered by test-inbox.js. The second lived here, in the page, and nothing was
// watching the page -- so this file watches it.
//
// The /api/inbox/* calls are answered from a fixture rather than from WhatsApp,
// so the test is about the screen and never needs a linked phone.
const puppeteer = require("puppeteer");
// Not named URL: this file needs the global URL parser to read request paths.
const BASE = process.env.UI_TEST_URL || "http://localhost:4321";

let pass = 0, fail = 0;
const ok = (n, c, d = "") => { c ? (pass++, console.log(`  ok   ${n}`)) : (fail++, console.log(`  FAIL ${n}${d ? "\n       " + d : ""}`)); };
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

const CHATS = [
  { id: "88887777@lid", name: "Meridian Shipping", isGroup: false },
  { id: "919000000001@c.us", name: "Sam Carter", isGroup: false },
  { id: "12345-67@g.us", name: "C5 Fixtures", isGroup: true },
  { id: "919000000099@c.us", name: "+91 90000 00099", isGroup: false },
];

const thread = (id) => ({
  id, isGroup: /@g\.us$/.test(id), name: (CHATS.find((c) => c.id === id) || {}).name || id,
  inMemory: id === "919000000099@c.us" ? 0 : 3,
  loader: "ok+3",
  messages: id === "919000000099@c.us" ? [] : [
    { id: "m1", fromMe: false, who: "", at: 1760000000, type: "chat", body: "Looking for a Cape end Oct", label: "", ack: 0 },
    { id: "m2", fromMe: true, who: "", at: 1760000100, type: "chat", body: "Will revert shortly", label: "", ack: 3 },
    { id: "m3", fromMe: false, who: "", at: 1760000200, type: "call_log", body: "", label: "missed call", ack: 0 },
  ],
});

(async () => {
  const b = await puppeteer.launch({ headless: true, args: ["--no-sandbox"] });
  const p = await b.newPage();
  await p.setViewport({ width: 1440, height: 900 });

  const errs = [];
  p.on("pageerror", (e) => errs.push(e.message));
  p.on("console", (m) => { if (m.type() === "error" && !/Failed to load resource/i.test(m.text())) errs.push(m.text()); });

  // Count what the page asks for, so "it redrew" can be told from "it cached".
  let sent = null, messageCalls = 0;
  await p.setRequestInterception(true);
  p.on("request", (req) => {
    const u = new URL(req.url());
    const reply = (body) => req.respond({ status: 200, contentType: "application/json", body: JSON.stringify(body) });
    if (u.pathname === "/api/inbox/chats") return reply({ connected: true, chats: CHATS });
    if (u.pathname === "/api/inbox/messages") { messageCalls++; return reply(thread(u.searchParams.get("id") || "")); }
    if (u.pathname === "/api/inbox/send") {
      sent = JSON.parse(req.postData() || "{}");
      return reply({ ok: true, id: "sent1" });
    }
    return req.continue();
  });

  console.log("\nthe Inbox tab");

  await p.goto(BASE, { waitUntil: "networkidle0" });
  await wait(600);

  const tabShown = await p.$eval("#tab-in", (e) => !e.hidden);
  ok("the Inbox tab is there for the owner", tabShown);

  await p.click("#tab-in");
  await wait(700);

  const meta = await p.$eval("#inMeta", (e) => e.textContent.trim());
  ok("it says how many chats there are", /4 chats/.test(meta), meta);

  const names = await p.$$eval("#inChats .inrow .nm", (ns) => ns.map((n) => n.textContent));
  ok("names are shown, not numbers", names.includes("Meridian Shipping") && names.includes("Sam Carter"), names.join(" | "));
  ok("a group is marked as one", names.includes("👥 C5 Fixtures"), names.join(" | "));
  ok("a chat with no name anywhere still appears, as its number",
    names.includes("+91 90000 00099"), names.join(" | "));

  // ---- opening a chat --------------------------------------------------------
  await p.evaluate(() => [...document.querySelectorAll("#inChats .inrow")]
    .find((b) => b.textContent.includes("Meridian Shipping")).click());
  await wait(700);

  const head = await p.$eval("#inHead", (e) => e.textContent.trim());
  ok("the header names the chat that was opened", head === "Meridian Shipping", head);

  const read = () => p.$$eval("#inMsgs .bub", (bs) => bs.map((x) => x.textContent));
  let bubbles = await read();
  ok("the conversation is on screen", bubbles.length === 3, JSON.stringify(bubbles));
  ok("their message reads back", /Looking for a Cape end Oct/.test(bubbles[0] || ""), bubbles[0]);
  ok("a missed call is named rather than dropped", /\[missed call\]/.test(bubbles[2] || ""), bubbles[2]);

  const sides = await p.$$eval("#inMsgs .bub", (bs) => bs.map((x) => x.className));
  ok("his own message sits on his side", /\bme\b/.test(sides[1]) && /\bthem\b/.test(sides[0]), sides.join(" | "));

  const ticks = await p.$$eval("#inMsgs .bub .when", (ws) => ws.map((w) => w.textContent));
  ok("only what he sent carries ticks", /✓/.test(ticks[1]) && !/✓/.test(ticks[0]) && !/✓/.test(ticks[2]),
    ticks.join(" | "));

  // ---- the regression --------------------------------------------------------
  // Re-opening a chat used to wipe the thread to "opening…" and then skip the
  // redraw, because the signature of what was drawn had not changed.
  await p.evaluate(() => [...document.querySelectorAll("#inChats .inrow")]
    .find((b) => b.textContent.includes("Meridian Shipping")).click());
  await wait(900);
  bubbles = await read();
  ok("opening the same chat again still shows its history", bubbles.length === 3, JSON.stringify(bubbles));
  ok("it is not left sitting on 'opening…'", !(await p.$eval("#inMsgs", (e) => /opening/.test(e.textContent))));

  // And again, after visiting another chat and coming back.
  await p.evaluate(() => [...document.querySelectorAll("#inChats .inrow")]
    .find((b) => b.textContent.includes("Sam Carter")).click());
  await wait(800);
  await p.evaluate(() => [...document.querySelectorAll("#inChats .inrow")]
    .find((b) => b.textContent.includes("Meridian Shipping")).click());
  await wait(800);
  bubbles = await read();
  ok("history survives going away and coming back", bubbles.length === 3, JSON.stringify(bubbles));

  // ---- an empty thread explains itself ---------------------------------------
  await p.evaluate(() => [...document.querySelectorAll("#inChats .inrow")]
    .find((b) => b.textContent.includes("+91 90000 00099")).click());
  await wait(800);
  const emptyText = await p.$eval("#inMsgs", (e) => e.textContent.trim());
  ok("an unloaded chat says why it is empty rather than looking empty",
    /has not loaded this chat/i.test(emptyText), emptyText);

  // ---- search ----------------------------------------------------------------
  await p.type("#inSearch", "merid");
  await wait(300);
  const filtered = await p.$$eval("#inChats .inrow .nm", (ns) => ns.map((n) => n.textContent));
  ok("searching filters by name", filtered.length === 1 && /Meridian/.test(filtered[0]), filtered.join(" | "));

  await p.$eval("#inSearch", (e) => { e.value = "nothing here"; e.dispatchEvent(new Event("input")); });
  await wait(300);
  ok("a search with no hits says so", await p.$eval("#inChats", (e) => /No chat matches/.test(e.textContent)));

  await p.$eval("#inSearch", (e) => { e.value = ""; e.dispatchEvent(new Event("input")); });
  await wait(300);

  // ---- replying --------------------------------------------------------------
  await p.evaluate(() => [...document.querySelectorAll("#inChats .inrow")]
    .find((b) => b.textContent.includes("Sam Carter")).click());
  await wait(800);

  ok("Send is off until something is typed", await p.$eval("#inSend", (e) => e.disabled));
  await p.type("#inText", "Noted, reverting with a list");
  await wait(250);
  ok("Send comes on once there is text", !(await p.$eval("#inSend", (e) => e.disabled)));

  const before = messageCalls;
  await p.click("#inSend");
  await wait(900);
  ok("the reply goes to the chat that is open", sent && sent.id === "919000000001@c.us", JSON.stringify(sent));
  ok("the reply text is sent as typed", sent && sent.text === "Noted, reverting with a list", JSON.stringify(sent));
  ok("the box is cleared after sending", (await p.$eval("#inText", (e) => e.value)) === "");
  ok("the thread is reloaded after sending", messageCalls > before, `${before} -> ${messageCalls}`);

  // Enter sends, Shift+Enter does not.
  await p.type("#inText", "second line");
  await p.keyboard.down("Shift"); await p.keyboard.press("Enter"); await p.keyboard.up("Shift");
  await wait(200);
  ok("Shift+Enter keeps the message open for another line",
    /second line/.test(await p.$eval("#inText", (e) => e.value)));
  await p.keyboard.press("Enter");
  await wait(800);
  ok("Enter sends", sent && /second line/.test(sent.text), JSON.stringify(sent));

  ok("no JavaScript faults anywhere in that", errs.length === 0, errs.join(" | "));

  await b.close();
  console.log(`\n${pass} passed, ${fail} failed\n`);
  process.exit(fail ? 1 : 0);
})();
