// Broadcast: one message to every tagged chat. These run the real send loop in
// dry-run mode, so nothing is ever sent to anyone.
const assert = require("assert");
const fs = require("fs");
const os = require("os");
const path = require("path");

let n = 0;
async function test(name, fn) {
  n++;
  try { await fn(); console.log(`  ok   ${name}`); }
  catch (e) { console.log(`  FAIL ${name}\n       ${e.message}`); process.exitCode = 1; }
}
const rejects = async (p, re) => {
  try { await p; } catch (e) { assert.match(e.message, re); return; }
  throw new Error("expected it to refuse");
};

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "bc-test-"));
process.env.BROADCAST_FILE = path.join(tmp, "tags.json");
process.env.BROADCAST_MAX = "3";
process.env.RELAY_FILE = path.join(tmp, "relay.json");
process.env.LISTS_FILE = path.join(tmp, "lists.json");
process.env.UPLOAD_DIR = path.join(tmp, "uploads");
process.env.LAST_BROADCAST_FILE = path.join(tmp, "last-broadcast.json");
// Photos sent together are gathered for this long; kept short so tests are quick.
process.env.RELAY_ALBUM_MS = "80";
const live = require("./live");
const waitDone = async () => { for (let i = 0; i < 200 && live.broadcastStatus().running; i++) await new Promise((r) => setTimeout(r, 10)); };

(async () => {
  console.log("\nbroadcast");

  await test("refuses when the list is empty", () => rejects(live.broadcast("hi", { dryRun: true }), /No chats in/));

  await test("tags are saved by id, de-duplicated, and groups recognised", () => {
    const saved = live.saveTags([
      { id: "111@g.us", name: "Brokers" },
      { id: "111@g.us", name: "Brokers again" },
      { id: "971500000000@c.us", name: "Priya" },
      { name: "no id" },
    ]);
    assert.strictEqual(saved.length, 2);
    assert.strictEqual(saved[0].isGroup, true);
    assert.strictEqual(saved[1].isGroup, false);
    assert.strictEqual(live.loadTags().length, 2, "persisted to disk");
  });

  await test("refuses an empty message", () => rejects(live.broadcast("   ", { dryRun: true }), /Type a message/));

  await test("refuses to really send while WhatsApp is not connected", () =>
    rejects(live.broadcast("hi"), /not connected/));

  await test("sends to every tagged chat, one at a time", async () => {
    const st = await live.broadcast("Morning — C5 update attached", { dryRun: true });
    assert.strictEqual(st.total, 2);
    await waitDone();
    const done = live.broadcastStatus();
    assert.strictEqual(done.running, false);
    assert.deepStrictEqual([done.sent, done.failed], [2, 0]);
    assert.deepStrictEqual(done.results.map((r) => r.state), ["sent", "sent"]);
  });

  await test("a second broadcast cannot start while one is sending", async () => {
    live.saveTags([{ id: "a@g.us", name: "A" }, { id: "b@g.us", name: "B" }, { id: "c@g.us", name: "C" }]);
    const first = live.broadcast("one", { dryRun: true });
    await first;
    await rejects(live.broadcast("two", { dryRun: true }), /already sending/);
    await waitDone();
  });

  await test("refuses more chats than the per-broadcast limit", async () => {
    live.saveTags([1, 2, 3, 4].map((i) => ({ id: `${i}@g.us`, name: `G${i}` })));
    await rejects(live.broadcast("hi", { dryRun: true }), /limit is 3/);
  });

  console.log("\nbroadcast group (a message sent in one group goes to every tagged chat)");
  const SRC = "999@g.us";
  const now = () => Math.floor(Date.now() / 1000);
  const ev = (over = {}) => ({ chatId: SRC, fromMe: true, body: "Morning update", timestamp: now(), id: `m${Math.random()}`, kind: "new", ...over });
  const dry = { dryRun: true };

  await test("does nothing until a group is chosen and enabled", async () => {
    live.saveRelay({ sourceId: SRC, sourceName: "📣 Broadcast", enabled: false });
    assert.strictEqual(await live.maybeRelay(ev(), dry), "not-relay");
    assert.strictEqual(live.saveRelay({ sourceId: "", enabled: true }).enabled, false, "no group, cannot be enabled");
  });

  live.saveRelay({ sourceId: SRC, sourceName: "📣 Broadcast", enabled: true });
  live.saveTags([{ id: "a@g.us", name: "A" }, { id: SRC, name: "📣 Broadcast" }, { id: "b@g.us", name: "B" }]);

  await test("messages in other chats are ignored", async () =>
    assert.strictEqual(await live.maybeRelay(ev({ chatId: "a@g.us" }), dry), "not-relay"));
  await test("someone else posting in the group cannot broadcast from this account", async () =>
    assert.strictEqual(await live.maybeRelay(ev({ fromMe: false }), dry), "not-owner"));
  await test("editing a message does not send it again", async () =>
    assert.strictEqual(await live.maybeRelay(ev({ kind: "edit" }), dry), "edit"));
  await test("the app's own confirmations never trigger a broadcast", async () =>
    assert.strictEqual(await live.maybeRelay(ev({ body: "✅ Broadcast sent to 2 chats" }), dry), "own-reply"));
  await test("a message delivered late after a reconnect is not broadcast", async () =>
    assert.strictEqual(await live.maybeRelay(ev({ timestamp: now() - 3600 }), dry), "stale"));

  await test("the owner's message is broadcast — to every tagged chat except the group itself", async () => {
    assert.strictEqual(await live.maybeRelay(ev(), dry), "sent");
    const st = live.broadcastStatus();
    assert.strictEqual(st.origin, "group");
    assert.deepStrictEqual(st.results.map((r) => r.name), ["A", "B"], "the broadcast group is never a target");
    await waitDone();
  });

  await test("the same message seen twice is broadcast once", async () => {
    const e = ev();
    assert.strictEqual(await live.maybeRelay(e, dry), "sent");
    assert.strictEqual(await live.maybeRelay(e, dry), "duplicate");
    await waitDone();
  });

  await test("a second message while one is sending is queued, not dropped", async () => {
    assert.strictEqual(await live.maybeRelay(ev({ body: "first" }), dry), "sent");
    assert.strictEqual(await live.maybeRelay(ev({ body: "second" }), dry), "queued");
    await waitDone();
    for (let i = 0; i < 100 && live.broadcastStatus().text !== "second"; i++) await new Promise((r) => setTimeout(r, 10));
    await waitDone();
    assert.strictEqual(live.broadcastStatus().text, "second", "the queued message went out after the first");
  });

  console.log("\nphotos and documents posted in the broadcast group");
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const fetched = [];
  // Stands in for WhatsApp: hands back a small JPEG, optionally slowly or failing.
  const fakeFetch = ({ delay = 0, fail = () => false } = {}) => async (e) => {
    fetched.push(e.id);
    await sleep(delay);
    if (fail(e)) throw new Error("the download did not finish (error_too_old)");
    return { buffer: Buffer.from(String(e.id)), mimetype: "image/jpeg", filename: "" };
  };
  const photo = (over = {}) => ev({ type: "image", body: "", mimetype: "image/jpeg", ...over });
  const withFetch = (o) => ({ ...dry, fetchMedia: fakeFetch(o) });
  const uploads = () => { try { return fs.readdirSync(process.env.UPLOAD_DIR); } catch { return []; } };
  // Every broadcast that starts from here on, in order, until `count` have
  // started and finished or the time runs out.
  async function watch(count, ms = 3000) {
    const seen = [];
    let last = live.broadcastStatus().id;
    const t0 = Date.now();
    while (Date.now() - t0 < ms) {
      const st = live.broadcastStatus();
      if (st.id !== last) { last = st.id; seen.push({ text: st.text, mediaIds: st.mediaIds || [], origin: st.origin }); }
      if (seen.length >= count && !st.running) break;
      await sleep(2);
    }
    return seen;
  }
  live.saveTags([{ id: "a@g.us", name: "A" }, { id: SRC, name: "📣 Broadcast" }, { id: "b@g.us", name: "B" }]);

  await test("a photo with a caption goes out as the photo, captioned", async () => {
    const w = watch(1);
    assert.strictEqual(await live.maybeRelay(photo({ body: "C5 chart for today" }), withFetch()), "collecting");
    const [b] = await w;
    assert.ok(b, "nothing was broadcast");
    assert.strictEqual(b.origin, "group");
    assert.strictEqual(b.text, "C5 chart for today");
    assert.strictEqual(b.mediaIds.length, 1);
    assert.ok(b.mediaIds[0].endsWith(".jpg"), `stored as ${b.mediaIds[0]}`);
    assert.deepStrictEqual(live.broadcastStatus().results.map((r) => r.name), ["A", "B"], "never back into the group itself");
  });

  await test("a photo on its own, with no caption, is broadcast — it used to be ignored", async () => {
    const w = watch(1);
    assert.strictEqual(await live.maybeRelay(photo(), withFetch()), "collecting");
    const [b] = await w;
    assert.ok(b, "nothing was broadcast");
    assert.strictEqual(b.text, "");
    assert.strictEqual(b.mediaIds.length, 1);
  });

  await test("a document is broadcast as a document", async () => {
    const pdf = async () => ({ buffer: Buffer.from("%PDF-1.4"), mimetype: "application/pdf", filename: "Positions 8 Dec.pdf" });
    const w = watch(1);
    assert.strictEqual(await live.maybeRelay(ev({ type: "document", body: "", mimetype: "application/pdf" }),
      { ...dry, fetchMedia: pdf }), "collecting");
    const [b] = await w;
    assert.ok(b && b.mediaIds[0].endsWith(".pdf"), "the file keeps its type");
  });

  await test("photos sent together go out as one broadcast, in the order they were sent", async () => {
    const w = watch(1);
    const evs = [photo({ body: "Morning" }), photo(), photo({ body: "BHP fixture" })];
    // The first is slowest to fetch: the order must still be the order sent.
    const slow = { delay: 0 };
    for (const [i, e] of evs.entries()) {
      slow.delay = 60 - i * 25;
      assert.strictEqual(await live.maybeRelay(e, withFetch({ ...slow })), "collecting");
      await sleep(20); // they arrive a moment apart, as they do from a phone
    }
    const seen = await w;
    assert.strictEqual(seen.length, 1, `expected one broadcast, got ${seen.length}`);
    assert.strictEqual(seen[0].mediaIds.length, 3);
    assert.strictEqual(seen[0].text, "Morning\n\nBHP fixture", "every caption kept, on the first photo");
    // Each fake photo's bytes are its message id, so the files show the order.
    const order = seen[0].mediaIds.map((id) => fs.readFileSync(path.join(process.env.UPLOAD_DIR, id), "utf8"));
    assert.deepStrictEqual(order, evs.map((e) => e.id), "the photos were reordered");
  });

  await test("text typed straight after a photo does not overtake it", async () => {
    const w = watch(2);
    assert.strictEqual(await live.maybeRelay(photo({ body: "chart" }), withFetch({ delay: 120 })), "collecting");
    await live.maybeRelay(ev({ body: "see the chart above" }), dry);
    const seen = await w;
    assert.deepStrictEqual(seen.map((b) => [b.text, b.mediaIds.length]),
      [["chart", 1], ["see the chart above", 0]]);
  });

  await test("more photos than one broadcast can carry go out as several, in order", async () => {
    const w = watch(2, 5000);
    for (let i = 0; i < 12; i++) {
      assert.strictEqual(await live.maybeRelay(photo({ body: i === 0 ? "the lot" : "" }), withFetch()), "collecting");
    }
    const seen = await w;
    assert.deepStrictEqual(seen.map((b) => [b.text, b.mediaIds.length]), [["the lot", 10], ["", 2]]);
  });

  await test("if one photo cannot be fetched, none of them are sent", async () => {
    const before = uploads().length;
    const w = watch(1, 600);
    const bad = photo();
    await live.maybeRelay(photo({ body: "pair" }), withFetch());
    await live.maybeRelay(bad, withFetch({ fail: (e) => e.id === bad.id }));
    assert.deepStrictEqual(await w, [], "half an album went out");
    assert.strictEqual(uploads().length, before, "the photo that did arrive is not left on disk");
  });

  await test("a photo over the size limit is refused without fetching it", async () => {
    fetched.length = 0;
    const w = watch(1, 500);
    const big = photo({ size: 40 * 1024 * 1024 });
    assert.strictEqual(await live.maybeRelay(big, withFetch()), "collecting");
    assert.deepStrictEqual(await w, []);
    assert.ok(!fetched.includes(big.id), "a 40 MB file should not be downloaded just to be refused");
  });

  await test("with WhatsApp not connected the photo is not sent, and nothing breaks", async () => {
    const w = watch(1, 500);
    assert.strictEqual(await live.maybeRelay(photo({ body: "no fetcher" }), dry), "collecting");
    assert.deepStrictEqual(await w, []);
  });

  await test("a video is refused out loud, not sent as its caption alone", async () => {
    const w = watch(1, 400);
    assert.strictEqual(await live.maybeRelay(ev({ type: "video", body: "watch this" }), dry), "unsupported");
    assert.strictEqual(await live.maybeRelay(ev({ type: "sticker", body: "" }), dry), "unsupported");
    assert.strictEqual(await live.maybeRelay(ev({ type: "ptt", body: "" }), dry), "unsupported");
    assert.deepStrictEqual(await w, []);
  });

  await test("the same guards hold for photos: other people, edits, duplicates, late arrivals", async () => {
    const w = watch(1, 400);
    assert.strictEqual(await live.maybeRelay(photo({ fromMe: false }), withFetch()), "not-owner");
    assert.strictEqual(await live.maybeRelay(photo({ kind: "edit", body: "new caption" }), withFetch()), "edit");
    assert.strictEqual(await live.maybeRelay(photo({ timestamp: now() - 3600 }), withFetch()), "stale");
    assert.strictEqual(await live.maybeRelay(photo({ chatId: "a@g.us" }), withFetch()), "not-relay");
    assert.deepStrictEqual(await w, []);
    const p = photo();
    assert.strictEqual(await live.maybeRelay(p, withFetch()), "collecting");
    assert.strictEqual(await live.maybeRelay(p, withFetch()), "duplicate");
    const seen = await watch(1);
    assert.strictEqual(seen.length, 1);
    assert.strictEqual(seen[0].mediaIds.length, 1, "seen twice, sent once");
  });

  // An HD photo arrives as two messages: the ordinary copy, then the HD copy
  // pointing back at it (WhatsApp's HD_IMAGE_DUAL_UPLOAD). Seen on a real phone.
  const sid = (e) => e.id.split("_")[2];
  const realId = () => `true_${SRC}_3A${Math.random().toString(16).slice(2, 18).toUpperCase()}_217845153677395@lid`;

  await test("an HD photo goes out once, as the HD copy", async () => {
    const w = watch(2, 800);
    const plain = photo({ id: realId(), body: "HD chart" });
    const hd = photo({ id: realId(), hdOf: sid(plain) });
    assert.strictEqual(await live.maybeRelay(plain, withFetch()), "collecting");
    await sleep(20);
    assert.strictEqual(await live.maybeRelay(hd, withFetch()), "hd-upgrade");
    const seen = await w;
    assert.strictEqual(seen.length, 1, `sent ${seen.length} times`);
    assert.strictEqual(seen[0].mediaIds.length, 1, "the photo went out twice in one broadcast");
    assert.strictEqual(seen[0].text, "HD chart", "the caption on the ordinary copy is kept");
    assert.strictEqual(fs.readFileSync(path.join(process.env.UPLOAD_DIR, seen[0].mediaIds[0]), "utf8"), hd.id,
      "the HD copy is the one sent");
  });

  await test("an HD copy arriving after its photo has gone is not sent again", async () => {
    const plain = photo({ id: realId() });
    await live.maybeRelay(plain, withFetch());
    await watch(1);
    const w = watch(1, 400);
    assert.strictEqual(await live.maybeRelay(photo({ id: realId(), hdOf: sid(plain) }), withFetch()), "hd-copy");
    assert.deepStrictEqual(await w, []);
  });

  await test("if the HD copy comes first, the ordinary copy is not sent as well", async () => {
    const plain = photo({ id: realId() });
    const hd = photo({ id: realId(), hdOf: sid(plain) });
    const w = watch(2, 800);
    assert.strictEqual(await live.maybeRelay(hd, withFetch()), "collecting");
    assert.strictEqual(await live.maybeRelay(plain, withFetch()), "hd-copy");
    const seen = await w;
    assert.deepStrictEqual(seen.map((b) => b.mediaIds.length), [1]);
  });

  await test("an HD copy whose ordinary copy never arrived is still sent", async () => {
    const w = watch(1);
    assert.strictEqual(await live.maybeRelay(photo({ id: realId(), hdOf: "3ANEVERSEEN000000000" }), withFetch()), "collecting");
    assert.strictEqual((await w).length, 1);
  });

  await test("photos in an album are not mistaken for HD copies of each other", async () => {
    const w = watch(1);
    for (let i = 0; i < 3; i++) await live.maybeRelay(photo({ id: realId() }), withFetch());
    const seen = await w;
    assert.strictEqual(seen[0].mediaIds.length, 3);
  });

  await test("the file type is passed when fetching — current WhatsApp refuses to decrypt without it", () => {
    const src = fs.readFileSync(path.join(__dirname, "live.js"), "utf8");
    const fn = src.slice(src.indexOf("async function downloadRelayMedia"), src.indexOf("function tooBigText"));
    assert.match(fn, /downloadAndMaybeDecrypt\(\{[\s\S]*?mimetype: msg\.mimetype/);
  });

  await test("other kinds of message with no text are still ignored quietly", async () =>
    assert.strictEqual(await live.maybeRelay(ev({ type: "location", body: "" }), dry), "empty"));

  await test("stopping a broadcast also drops photos still waiting to go", async () => {
    const w = watch(2, 800);
    await live.maybeRelay(ev({ body: "long one" }), dry);
    await live.maybeRelay(photo({ body: "not this" }), withFetch());
    assert.strictEqual(live.stopBroadcast().ok, true);
    const seen = await w;
    assert.deepStrictEqual(seen.map((b) => b.text), ["long one"], "the photo went out after Stop");
  });

  await test("the stopped-broadcast reply is never taken for a new message", async () =>
    assert.strictEqual(await live.maybeRelay(ev({ body: "⏹ Broadcast stopped after 1 of 2 chats — 1 not sent" }), dry), "own-reply"));

  await test("the page listener reads a photo's caption, never its thumbnail", () => {
    // WhatsApp keeps a base64 thumbnail in a photo's body. Reading that as the
    // text would broadcast a wall of gibberish.
    const src = fs.readFileSync(path.join(__dirname, "live.js"), "utf8");
    const fn = src.slice(src.indexOf("async function installPageListener"), src.indexOf("C.Msg.on(\"add\""));
    assert.match(fn, /body: isMedia \? \(m\.caption \|\| ""\)/);
    assert.match(fn, /type: m\.type/, "the type is passed on, or a photo cannot be told from text");
  });

  console.log("\nsaved lists");

  await test("the old single list is migrated, never lost", () => {
    const lists = live.loadLists();
    assert.ok(lists.length >= 1);
    assert.ok(lists[0].chats.length, "the chats tagged before lists existed are still there");
  });

  await test("lists are kept apart, and a chat can sit in both", () => {
    const owners = { id: "own@g.us", name: "Owners" };
    const shared = { id: "both@g.us", name: "Shared" };
    live.saveLists([
      { id: "main", name: "Main list", chats: [shared] },
      { id: "l2", name: "Owners", chats: [owners, shared] },
    ]);
    const after = live.loadLists();
    assert.deepStrictEqual(after.map((l) => l.name), ["Main list", "Owners"]);
    assert.strictEqual(after[1].chats.length, 2);
    assert.strictEqual(live.getList("l2").name, "Owners");
  });

  await test("an unknown list id falls back to the first, it never sends nowhere", () =>
    assert.strictEqual(live.getList("does-not-exist").id, "main"));

  await test("a broadcast goes to the list it was asked for", async () => {
    const st = await live.broadcast("owners only", { dryRun: true, listId: "l2" });
    assert.strictEqual(st.listName, "Owners");
    assert.strictEqual(st.total, 2);
    await waitDone();
    assert.deepStrictEqual(live.broadcastStatus().results.map((r) => r.name), ["Owners", "Shared"]);
  });

  await test("deleting every list is refused — there is always one to send to", () => {
    live.saveLists([]);
    assert.ok(live.loadLists().length >= 1);
    live.saveLists([{ id: "main", name: "Main list", chats: [{ id: "a@g.us", name: "A" }, { id: "b@g.us", name: "B" }] }]);
  });

  console.log("\nattachments");

  await test("an image is stored and reported as an image", () => {
    const up = live.saveUpload(Buffer.from("89504e470d0a1a0a", "hex"), { name: "C5 chart.png", type: "image/png" });
    assert.strictEqual(up.isImage, true);
    assert.strictEqual(up.name, "C5 chart.png");
    assert.ok(up.mediaId.endsWith(".png"));
  });

  await test("an empty file is refused", () =>
    assert.throws(() => live.saveUpload(Buffer.alloc(0), { name: "x.png" }), /Empty/));

  await test("a file past the size cap is refused", () =>
    assert.throws(() => live.saveUpload(Buffer.alloc(17 * 1024 * 1024), { name: "big.png", type: "image/png" }), /the limit is/));

  await test("a stale or made-up attachment id is refused, not sent as nothing", () =>
    rejects(live.broadcast("see chart", { dryRun: true, mediaId: "../../etc/passwd" }), /no longer available/));

  await test("an attachment alone, with no text, is a valid broadcast", async () => {
    const up = live.saveUpload(Buffer.from("x"), { name: "note.pdf", type: "application/pdf" });
    const st = await live.broadcast("", { dryRun: true, mediaId: up.mediaId });
    assert.strictEqual(st.mediaId, up.mediaId);
    await waitDone();
  });

  console.log("\nseveral attachments");

  await test("every attachment is checked before a single chat is sent to", async () => {
    const good = live.saveUpload(Buffer.from("a"), { name: "one.png", type: "image/png" });
    await rejects(live.broadcast("see these", { dryRun: true, mediaIds: [good.mediaId, "not-a-real-id"] }),
      /no longer available/);
  });

  await test("more attachments than the cap is refused", async () => {
    const ids = [];
    for (let i = 0; i < 11; i++) ids.push(live.saveUpload(Buffer.from("x"), { name: `p${i}.png`, type: "image/png" }).mediaId);
    await rejects(live.broadcast("lots", { dryRun: true, mediaIds: ids }), /the limit is 10/);
  });

  await test("the order they were picked in is the order they go out", async () => {
    const a = live.saveUpload(Buffer.from("a"), { name: "first.png", type: "image/png" });
    const b = live.saveUpload(Buffer.from("b"), { name: "second.png", type: "image/png" });
    const st = await live.broadcast("morning", { dryRun: true, mediaIds: [a.mediaId, b.mediaId] });
    assert.deepStrictEqual(st.mediaIds, [a.mediaId, b.mediaId]);
    assert.strictEqual(st.mediaId, a.mediaId, "the first is still reported on its own for older callers");
    await waitDone();
  });

  await test("a single attachment still works the old way", async () => {
    const one = live.saveUpload(Buffer.from("z"), { name: "solo.png", type: "image/png" });
    const st = await live.broadcast("", { dryRun: true, mediaId: one.mediaId });
    assert.deepStrictEqual(st.mediaIds, [one.mediaId]);
    await waitDone();
  });

  console.log("\nrecall");

  await test("recalling a dry run refuses — nothing real was ever sent", () =>
    rejects(live.recallBroadcast({ dryRun: true }), /Nothing left to recall/));

  // Recall is meant to survive a server restart, so this runs it the way it
  // really happens: a fresh process reading the last broadcast back off disk.
  await test("after a restart the last broadcast can still be recalled, once", () => {
    const lastFile = path.join(tmp, "last-broadcast.json");
    fs.writeFileSync(lastFile, JSON.stringify({
      id: 1, dryRun: false, origin: "app", text: "sent before the restart",
      listName: "Main list", total: 2, done: 2, sent: 2, failed: 0,
      results: [
        { id: "a@g.us", name: "A", state: "sent", messageId: "false_a" },
        { id: "b@g.us", name: "B", state: "sent", messageId: "false_b" },
      ],
    }));
    const child = `const l=require(${JSON.stringify(path.join(__dirname, "live.js"))});(async()=>{
      const a=await l.recallBroadcast({dryRun:true});
      let second="";
      try{ await l.recallBroadcast({dryRun:true}); }catch(e){ second=e.message; }
      console.log(JSON.stringify({states:a.results.map(r=>r.state),count:a.recalledCount,second}));
      process.exit(0);})()`;
    const out = require("child_process").execFileSync(process.execPath, ["-e", child], {
      env: { ...process.env, LAST_BROADCAST_FILE: lastFile }, encoding: "utf8",
    });
    const d = JSON.parse(out.trim().split("\n").pop());
    assert.deepStrictEqual(d.states, ["recalled", "recalled"], "every chat shows as recalled");
    assert.strictEqual(d.count, 2);
    assert.match(d.second, /already deleted/, "a second recall finds nothing left");
    // A dry run must leave the saved record alone, or a rehearsal would make
    // the real Recall button think the work was already done.
    assert.doesNotMatch(fs.readFileSync(lastFile, "utf8"), /recalled/, "a dry run does not touch the saved record");
  });

  console.log("\ngreeting each chat by name");

  const who = (name, isGroup) => ({ id: "x@c.us", name, isGroup: Boolean(isGroup) });
  const greet = (name, isGroup) => live.personalise("Good morning {name}", who(name, isGroup));

  await test("a plain first name is used as it is", () =>
    assert.strictEqual(greet("Priya"), "Good morning Priya"));

  await test("the company falls away", () => {
    assert.strictEqual(greet("Meridian Shipping Pte Ltd"), "Good morning Meridian");
    assert.strictEqual(greet("Dalton — Northwind"), "Good morning Dalton");
    assert.strictEqual(greet("Ali (Charterers)"), "Good morning Ali");
    assert.strictEqual(greet("Meera | Fednav"), "Good morning Meera");
  });

  await test("a SHOUTED contact is not shouted back at", () =>
    assert.strictEqual(greet("HARGREAVES"), "Good morning Hargreaves"));

  await test("a group is greeted by its own name, not one member's", () =>
    assert.strictEqual(greet("C5 Owners", true), "Good morning C5 Owners"));

  // Greeting someone by their phone number is worse than not greeting them.
  await test("a chat saved as a number is greeted with no name at all", () => {
    assert.strictEqual(greet("+91 00000 00000"), "Good morning");
    assert.strictEqual(greet("910000000000"), "Good morning");
    assert.strictEqual(greet(""), "Good morning");
  });

  await test("no dangling comma when there is no name", () =>
    assert.strictEqual(live.personalise("Hi {name}, C5 is firm today", who("+971 50 123 4567")),
      "Hi, C5 is firm today"));

  await test("the message is untouched when it asks for no name", () => {
    const plain = "C5 fixed at 24.50, BHP/RIO steady";
    assert.strictEqual(live.personalise(plain, who("Priya")), plain);
    assert.strictEqual(live.hasTokens(plain), false);
  });

  await test("{fullname} gives the name exactly as it is saved", () =>
    assert.strictEqual(live.personalise("To {fullname}:", who("Meridian Shipping Pte Ltd")),
      "To Meridian Shipping Pte Ltd:"));

  await test("spacing and case in the token do not matter", () => {
    for (const tok of ["{name}", "{ name }", "{Name}", "{firstname}", "{first_name}"]) {
      assert.strictEqual(live.personalise(`Hi ${tok}`, who("Priya")), "Hi Priya", tok);
    }
  });

  await test("the same name is used more than once when asked for twice", () =>
    assert.strictEqual(live.personalise("{name}, morning. Thanks {name}.", who("Priya")),
      "Priya, morning. Thanks Priya."));

  await test("every chat in a send gets its own name", async () => {
    live.saveLists([{ id: "main", name: "Main list", chats: [
      { id: "a@c.us", name: "Meridian Shipping Pte Ltd" },
      { id: "b@c.us", name: "Dalton — Northwind" },
    ] }]);
    const st = await live.broadcast("Good morning {name}", { dryRun: true });
    assert.strictEqual(st.personalised, true);
    await waitDone();
    assert.deepStrictEqual(live.broadcastStatus().results.map((r) => r.text),
      ["Good morning Meridian", "Good morning Dalton"]);
  });

  await test("a name is data, never a template of its own", () => {
    // A contact could be saved as "{fullname}". Substituting must happen once,
    // so a name can never expand into anything else.
    const out = live.personalise("Hi {name}", who("{name} {fullname}"));
    assert.ok(!out.includes("{"), `a token survived into the message: ${out}`);
    assert.strictEqual(out, "Hi Name");
  });

  console.log("\nwhat a failed chat says");

  await test("WhatsApp's internal wording never reaches the screen", () => {
    const real = "Data passed to getter must include an id property (it's how we memoize) but got undefined s (https://static.whatsapp.net/rsrc.php/v4/yy/r/UQbmAgZct11.js:85:180)";
    const said = live.sendErrorText(new Error(real));
    assert.ok(!/memoize|getter|rsrc\.php/.test(said), `still quoting WhatsApp: ${said}`);
    assert.match(said, /untick and tick it again/, "and it says what to do about it");
  });

  await test("an ordinary failure is still reported as it happened", () => {
    const said = live.sendErrorText(new Error("Phone is disconnected"));
    assert.strictEqual(said, "Phone is disconnected");
  });

  await test("a runaway message is trimmed, not pasted whole", () =>
    assert.ok(live.sendErrorText(new Error("x".repeat(500))).length <= 160));

  await test("a chat's messages are taken back together, not one at a time", () => {
    // Revoking them one by one reported success for each while only the first
    // actually went, so two pictures left one behind in the chat.
    const src = fs.readFileSync(path.join(__dirname, "live.js"), "utf8");
    const fn = src.slice(src.indexOf("async function recallViaPage"), src.indexOf("async function recallBroadcast"));
    assert.match(fn, /sendRevokeMsgs\(chat,\s*\{\s*list:\s*allowed/, "every message goes in one call");
    assert.ok(!/for \(const mid of all\)/.test(src), "nothing should loop a revoke per message any more");
    assert.match(fn, /isRevoked/, "the result is checked, not assumed");
  });

  console.log("\ncaps and pacing");

  await test("a list longer than the cap is refused before a single message goes out", async () => {
    live.saveLists([{ id: "main", name: "Main list", chats:
      [1, 2, 3, 4].map((i) => ({ id: `cap${i}@g.us`, name: "Cap " + i })) }]);
    await rejects(live.broadcast("too many", { dryRun: true }), /the limit is 3/);
  });

  await test("chats are sent one at a time, with a gap between them", async () => {
    live.saveLists([{ id: "main", name: "Main list", chats:
      [1, 2, 3].map((i) => ({ id: `p${i}@g.us`, name: "P" + i })) }]);
    const t0 = Date.now();
    await live.broadcast("paced", { dryRun: true });
    const seen = [];
    while (live.broadcastStatus().running) {
      seen.push(live.broadcastStatus().results.filter((r) => r.state === "sending").length);
      await new Promise((r) => setTimeout(r, 5));
    }
    assert.ok(Math.max(...seen, 0) <= 1, "never two in flight at once");
    assert.ok(Date.now() - t0 >= 20, "there is a pause between chats");
  });

  // ---- stopping part way through ------------------------------------------
  // A broadcast to two hundred chats takes eight minutes. Spotting a mistake at
  // chat three used to mean watching the other 197 go out.
  console.log("\nstopping a broadcast");

  await test("nothing to stop says so, rather than pretending", () => {
    const out = live.stopBroadcast();
    assert.strictEqual(out.ok, false);
    assert.match(out.reason, /Nothing is sending/);
  });

  await test("stopping leaves what was sent sent, and the rest not sent", async () => {
    live.saveLists([{ id: "stop1", name: "Stop test", chats: [
      { id: "1@c.us", name: "One" }, { id: "2@c.us", name: "Two" }, { id: "3@c.us", name: "Three" },
    ] }]);
    const running = live.broadcast("stop me", { dryRun: true, listId: "stop1" });
    await running;
    // Stop as soon as the first chat has been dealt with.
    for (let i = 0; i < 200 && live.broadcastStatus().done < 1; i++) await new Promise((r) => setTimeout(r, 5));
    const out = live.stopBroadcast();
    assert.strictEqual(out.ok, true);
    await waitDone();

    const st = live.broadcastStatus();
    assert.strictEqual(st.running, false);
    const states = st.results.map((r) => r.state);
    assert.ok(states.includes("stopped"), `expected something stopped, got ${states.join(",")}`);
    assert.ok(st.sent >= 1, "whatever had already gone should still count as sent");
    // Every chat is accounted for: none left dangling in "waiting".
    assert.ok(!states.includes("waiting"), `a chat was left waiting: ${states.join(",")}`);
    assert.strictEqual(st.done, st.total, "done should cover every chat, sent or not");
  });

  await test("a stopped chat is not counted as a failure", () => {
    const st = live.broadcastStatus();
    const stopped = st.results.filter((r) => r.state === "stopped").length;
    assert.ok(stopped > 0);
    // Nothing was attempted for those, so calling them failures would be wrong
    // and would make a deliberate stop look like a broken send.
    assert.strictEqual(st.failed, 0, "stopping is not failing");
    assert.strictEqual(st.sent + st.failed + stopped, st.total);
  });

  await test("the stop flag is cleared, so the next broadcast runs", async () => {
    const st = await live.broadcast("next one", { dryRun: true, listId: "stop1" });
    assert.strictEqual(st.running, true);
    await waitDone();
    const done = live.broadcastStatus();
    assert.strictEqual(done.sent, 3, "all three should go this time");
    assert.ok(!done.results.some((r) => r.state === "stopped"));
  });

  // ---- sending the same thing twice ---------------------------------------
  console.log("\nsending the same thing twice");

  // recentlySent takes the record to compare against, so these check the
  // decision itself rather than whatever the last test happened to leave behind.
  const sentRecord = (over = {}) => ({
    text: "next one", listId: "stop1", listName: "Stop test", sent: 3,
    dryRun: false, finishedAt: new Date(Date.now() - 4 * 60e3).toISOString(), ...over,
  });

  await test("the same message to the same list is noticed", () => {
    const again = live.recentlySent("next one", "stop1", sentRecord());
    assert.ok(again, "it should recognise the message that just went");
    assert.strictEqual(again.sent, 3);
    assert.strictEqual(again.listName, "Stop test");
    assert.strictEqual(again.minutesAgo, 4);
  });

  await test("whitespace either side does not hide a duplicate", () => {
    assert.ok(live.recentlySent("  next one  ", "stop1", sentRecord()));
  });

  await test("a different message is not", () => {
    assert.strictEqual(live.recentlySent("something else entirely", "stop1", sentRecord()), null);
  });

  await test("the same message to a different list is not", () => {
    assert.strictEqual(live.recentlySent("next one", "other", sentRecord()), null);
  });

  await test("an empty message is never a duplicate", () => {
    assert.strictEqual(live.recentlySent("", "stop1", sentRecord()), null);
    assert.strictEqual(live.recentlySent("   ", "stop1", sentRecord()), null);
  });

  await test("a rehearsal is not a send, so it never raises the warning", () => {
    assert.strictEqual(live.recentlySent("next one", "stop1", sentRecord({ dryRun: true })), null);
  });

  await test("it stops warning once the window has passed", () => {
    const old = sentRecord({ finishedAt: new Date(Date.now() - 3 * 3600e3).toISOString() });
    assert.strictEqual(live.recentlySent("next one", "stop1", old), null);
  });

  await test("a broadcast that never finished is not a duplicate", () => {
    assert.strictEqual(live.recentlySent("next one", "stop1", sentRecord({ finishedAt: null })), null);
    assert.strictEqual(live.recentlySent("next one", "stop1", {}), null);
  });

  await test("the live record is used when none is given", () => {
    // Everything above ran dry, so asking about the live record must say no --
    // which is exactly the rehearsal rule, applied to the real state.
    assert.strictEqual(live.broadcastStatus().dryRun, true);
    assert.strictEqual(live.recentlySent("next one", "stop1"), null);
  });

  // ---- what is encrypted on disk ------------------------------------------
  // The broadcast lists are clients' names and phone numbers, and the
  // last-broadcast record holds the text that went out. Those are the two most
  // sensitive files this app writes, and both were in the clear until now.
  console.log("\nencryption at rest");

  const crypt = require("./crypt");

  await test("the broadcast lists are encrypted, names and numbers unreadable", () => {
    live.saveLists([{ id: "enc", name: "Encrypted list", chats: [
      { id: "919000012345@c.us", name: "Meridian Shipping" },
    ] }]);
    const raw = fs.readFileSync(process.env.LISTS_FILE);
    assert.ok(crypt.looksEncrypted(raw), "the lists file should be encrypted");
    const flat = raw.toString("latin1");
    assert.ok(!flat.includes("Meridian Shipping"), "a client's name is readable in the file");
    assert.ok(!flat.includes("919000012345"), "a client's number is readable in the file");
    // And it still reads back.
    assert.strictEqual(live.getList("enc").chats[0].name, "Meridian Shipping");
  });

  await test("the last-broadcast record is only ever written encrypted", () => {
    // It holds the text that went out and every recipient's name, so it is the
    // one file here where a plaintext write would be worst. Asserted against
    // the source, because these tests never have a WhatsApp to send through and
    // so never produce a real record of their own.
    const src = fs.readFileSync(path.join(__dirname, "live.js"), "utf8");
    const writes = src.match(/[a-zA-Z.]+\(LAST_BROADCAST_FILE[^\n]*/g) || [];
    const writers = writes.filter((w) => !/readJson/.test(w));
    assert.ok(writers.length >= 1, "expected the record to be written somewhere");
    for (const w of writers) {
      assert.match(w, /^crypt\.writeJson\(/, `a plaintext write is left: ${w.slice(0, 80)}`);
    }
  });

  await test("a record written before encryption existed is still read back", () => {
    // Every existing deployment has a plaintext one of these, and Recall has to
    // keep working across the upgrade.
    const legacy = { id: 1, dryRun: false, text: "from before the upgrade", listName: "Main list",
      total: 1, done: 1, sent: 1, failed: 0,
      results: [{ id: "a@g.us", name: "A", state: "sent", messageId: "false_a" }] };
    fs.writeFileSync(process.env.LAST_BROADCAST_FILE, JSON.stringify(legacy, null, 2));
    const got = live.broadcastStatus();
    assert.ok(got, "it should still load");
  });

  await test("the relay configuration is encrypted", () => {
    live.saveRelay({ enabled: true, sourceId: "12345-67@g.us", sourceName: "Broadcast group", listId: "enc" });
    const raw = fs.readFileSync(process.env.RELAY_FILE);
    assert.ok(crypt.looksEncrypted(raw));
    assert.ok(!raw.toString("latin1").includes("12345-67"));
    assert.strictEqual(live.loadRelay().sourceName, "Broadcast group");
  });

  await test("a list written before encryption existed is still read", () => {
    // Every existing deployment has one of these. It must keep working, and
    // move under encryption on the next save rather than needing a migration.
    fs.writeFileSync(process.env.LISTS_FILE,
      JSON.stringify([{ id: "legacy", name: "Old list", chats: [{ id: "9@c.us", name: "Legacy Contact" }] }]));
    assert.strictEqual(live.getList("legacy").chats[0].name, "Legacy Contact");
    live.saveLists(live.loadLists());
    assert.ok(crypt.looksEncrypted(fs.readFileSync(process.env.LISTS_FILE)), "saving should encrypt it");
    assert.strictEqual(live.getList("legacy").chats[0].name, "Legacy Contact");
  });

  try { fs.rmSync(tmp, { recursive: true, force: true }); } catch { /* ignore */ }
  console.log(`\n${n} tests\n`);
  process.exit(process.exitCode || 0);
})();
