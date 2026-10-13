// The chat list and the inbox reader, run outside a browser.
//
// Both of these live as JavaScript strings because they execute inside the
// WhatsApp Web page. That made them untestable, and twice in a row a change to
// them was shipped on a guess about WhatsApp's field names -- which is how the
// chat list came to show phone numbers instead of names, and how the inbox came
// to show an empty thread for every chat.
//
// So the strings are exported now, and this file runs them against a stand-in
// for WhatsApp's collections: chats WhatsApp has moved to a linked id, contacts
// whose name sits under the phone number rather than the lid, getters that
// throw, housekeeping rows, and a message loader that only answers to the one
// call shape the real one answers to.
const assert = require("assert");

process.env.WA_PREWARM = "0";
const live = require("./live");

let n = 0;
const test = (name, fn) => {
  n++;
  try { fn(); console.log(`  ok   ${name}`); }
  catch (e) { console.log(`  FAIL ${name}\n       ${e.message}`); process.exitCode = 1; }
};
const atest = async (name, fn) => {
  n++;
  try { await fn(); console.log(`  ok   ${name}`); }
  catch (e) { console.log(`  FAIL ${name}\n       ${e.message}`); process.exitCode = 1; }
};

// Compile the page code the same way the page does.
const listChats = new Function("C", "M", "WF", `${live.LIST_CHATS_JS}\nreturn __listChats(C, M, WF);`);
const inbox = new Function("req", "chatId", "limit", `${live.INBOX_JS}\nreturn __inbox(req, chatId, limit);`);

// ---- stand-ins ---------------------------------------------------------------
const wid = (s) => ({ _serialized: s, toString: () => s });

// Only the parts of WhatsApp's models that the code under test reads.
const collections = ({ chats = [], contacts = {} }) => ({
  Chat: {
    getModelsArray: () => chats,
    get: (id) => chats.find((c) => String((c.id && c.id._serialized) || "") === String((id && id._serialized) || id)) || null,
  },
  Contact: { get: (id) => contacts[String((id && id._serialized) || id)] || null },
});

console.log("\nthe chat list");

test("a name in the address book wins over the display title", () => {
  const rows = listChats(collections({
    chats: [{ id: wid("919000000001@c.us"), formattedTitle: "+91 90000 00001", contact: { name: "Sam Carter" } }],
  }), null, null);
  assert.deepStrictEqual(rows, [{ id: "919000000001@c.us", name: "Sam Carter", isGroup: false }]);
});

test("a chat moved to a linked id takes its name from the contact under the number", () => {
  // This is the case that made 770 of 1102 chats show as digits: the contact
  // filed under the lid has no name, and nothing ever looked under the number.
  const rows = listChats(collections({
    chats: [{
      id: wid("88887777@lid"),
      formattedTitle: "+91 90000 00002",
      contact: { phoneNumber: wid("919000000002@c.us") },
    }],
    contacts: { "919000000002@c.us": { name: "Meridian Shipping" } },
  }), null, null);
  assert.strictEqual(rows[0].name, "Meridian Shipping");
});

test("the lid migration helper is used to resolve the number when it exists", () => {
  const rows = listChats(collections({
    chats: [{ id: wid("55554444@lid"), formattedTitle: "+971 50 123 4567", contact: {} }],
    contacts: { "971501234567@c.us": { pushname: "Rahul (Oldendorff)" } },
  }), { toPn: () => wid("971501234567@c.us") }, null);
  assert.strictEqual(rows[0].name, "Rahul (Oldendorff)");
});

test("historyChatId is the last way it tries to find the number", () => {
  const rows = listChats(collections({
    chats: [{ id: wid("33332222@lid"), formattedTitle: "+65 8123 4567", contact: {}, historyChatId: wid("6581234567@c.us") }],
    contacts: { "6581234567@c.us": { verifiedName: "Pacific Bulk Pte" } },
  }), null, null);
  assert.strictEqual(rows[0].name, "Pacific Bulk Pte");
});

test("a Contact collection keyed by Wid rather than string is still reached", () => {
  const byWid = {
    Chat: { getModelsArray: () => [{ id: wid("11112222@lid"), formattedTitle: "+44 7700 900111", contact: { phoneNumber: wid("447700900111@c.us") } }], get: () => null },
    // Only answers when handed a real Wid, as WhatsApp's own collections do.
    Contact: { get: (id) => (id && id.__isWid ? { name: "Clarksons Desk" } : null) },
  };
  const rows = listChats(byWid, null, { createWid: (s) => ({ _serialized: s, __isWid: true }) });
  assert.strictEqual(rows[0].name, "Clarksons Desk");
});

test("the number is still shown when nothing anywhere holds a name", () => {
  // The old behaviour, preserved on purpose: a number beats a blank row.
  const rows = listChats(collections({
    chats: [{ id: wid("919000000003@c.us"), formattedTitle: "+91 90000 00003", contact: {} }],
  }), null, null);
  assert.strictEqual(rows[0].name, "+91 90000 00003");
});

test("a chat with no title at all falls back to its digits", () => {
  const rows = listChats(collections({ chats: [{ id: wid("919000000004@c.us") }] }), null, null);
  assert.strictEqual(rows[0].name, "919000000004");
});

test("a display title that is a real name is used", () => {
  const rows = listChats(collections({
    chats: [{ id: wid("919000000005@c.us"), formattedTitle: "Capesize Desk" }],
  }), null, null);
  assert.strictEqual(rows[0].name, "Capesize Desk");
});

test("names that look odd are not mistaken for phone numbers", () => {
  // Real entries from the broker's list. A name is anything that is not purely
  // digits and punctuation, and these must survive.
  const odd = [".", "#drsfc23", "#Tissue Production", "C5 2024", "MV 7 Seas", "A1"];
  const rows = listChats(collections({
    chats: odd.map((t, i) => ({ id: wid(`9190000001${i}@c.us`), formattedTitle: t })),
  }), null, null);
  assert.deepStrictEqual(rows.map((r) => r.name), odd);
});

test("a formatted phone number is recognised as a number in every shape seen", () => {
  const numbers = ["+1 (206) 640-9886", "+91 90000 00001", "919000000001", "+971 50 123 4567",
    "+65 8123 4567", "+44 7700 900111", "1 206 640 9886", "(206) 640‑9886"];
  for (const num of numbers) {
    const rows = listChats(collections({
      chats: [{ id: wid("919000000099@c.us"), formattedTitle: num, contact: { name: "Real Name" } }],
    }), null, null);
    assert.strictEqual(rows[0].name, "Real Name", `${num} should not beat a real name`);
  }
});

test("a getter that throws costs one field, not the whole list", () => {
  const rows = listChats(collections({
    chats: [
      { id: wid("919000000006@c.us"), get contact() { throw new Error("detached model"); }, formattedTitle: "Still Here" },
      { id: wid("919000000007@c.us"), contact: { name: "Also Here" } },
    ],
  }), null, null);
  assert.deepStrictEqual(rows.map((r) => r.name), ["Still Here", "Also Here"]);
});

test("a lid resolver that throws does not stop the row", () => {
  const rows = listChats(collections({
    chats: [{ id: wid("99998888@lid"), formattedTitle: "Named Anyway", contact: {} }],
  }), { toPn: () => { throw new Error("not migrated"); } }, null);
  assert.strictEqual(rows[0].name, "Named Anyway");
});

test("groups, broadcasts and newsletters are left out -- groups come from elsewhere", () => {
  const rows = listChats(collections({
    chats: [
      { id: wid("12345-67@g.us"), formattedTitle: "C5 Group" },
      { id: wid("status@broadcast"), formattedTitle: "Status" },
      { id: wid("12345@newsletter"), formattedTitle: "Channel" },
      { id: wid("919000000008@c.us"), contact: { name: "Keep" } },
    ],
  }), null, null);
  assert.deepStrictEqual(rows.map((r) => r.name), ["Keep"]);
});

test("ids are returned exactly as WhatsApp keys them", () => {
  // Rewriting a lid to its number used to let a second, unnamed chat under the
  // bare number win the de-duplication and erase the name.
  const rows = listChats(collections({
    chats: [{ id: wid("88887777@lid"), contact: { phoneNumber: wid("919000000002@c.us") } }],
    contacts: { "919000000002@c.us": { name: "Meridian Shipping" } },
  }), null, null);
  assert.strictEqual(rows[0].id, "88887777@lid");
});

// ---- the inbox reader --------------------------------------------------------
console.log("\nreading one chat");

// A chat whose messages are not in memory until the loader is called with the
// shape WhatsApp actually accepts.
function chatWithLazyMessages(rows, { accepts = "object" } = {}) {
  let models = [];
  const chat = {
    id: wid("919000000001@c.us"),
    formattedTitle: "Sam Carter",
    isGroup: false,
    msgs: { getModelsArray: () => models },
  };
  // loadEarlierMsgs walks backwards: the first call hands over the newest page,
  // each one after it an older page. The fake does the same, so a test about
  // which message ends up last is testing the real ordering.
  const take = () => {
    if (models.length >= rows.length) return [];
    const end = rows.length - models.length;
    const next = rows.slice(Math.max(0, end - 25), end);
    models = next.concat(models);
    return next;
  };
  const check = (arg) => {
    if (accepts === "object") {
      // The real one reads arg.chat. Handed a bare chat it throws, which is the
      // bug this whole file exists to catch.
      if (!arg || !arg.chat) throw new Error("Cannot read properties of undefined (reading 'msgs')");
    } else if (arg !== chat) throw new Error("expected the chat itself");
  };
  return {
    chat,
    loader: {
      loadEarlierMsgs: async (arg) => { check(arg); return take(); },
      loadRecentMsgs: async (arg) => { check(arg); return take(); },
    },
  };
}

const msg = (over = {}) => ({
  id: wid("false_919000000001@c.us_" + (over.k || Math.random().toString(36).slice(2))),
  type: "chat", t: 1700000000, body: "hello", ack: 3, ...over,
});

const reqFor = (C, loader) => (name) => {
  if (name === "WAWebCollections") return C;
  if (name === "WAWebChatLoadMessages") return loader;
  throw new Error("no such module: " + name);
};

(async () => {
  await atest("messages are loaded with the call shape WhatsApp accepts", async () => {
    const rows = [msg({ k: "a", body: "first", t: 1 }), msg({ k: "b", body: "second", t: 2 })];
    const { chat, loader } = chatWithLazyMessages(rows);
    const out = await inbox(reqFor(collections({ chats: [chat] }), loader), "919000000001@c.us", 40);
    assert.deepStrictEqual(out.messages.map((m) => m.body), ["first", "second"],
      "an empty thread here means the loader was called the wrong way");
  });

  await atest("a thread that comes back empty says why", async () => {
    const chat = { id: wid("919000000001@c.us"), isGroup: false, msgs: { getModelsArray: () => [] } };
    const out = await inbox(reqFor(collections({ chats: [chat] }), null), "919000000001@c.us", 40);
    assert.strictEqual(out.messages.length, 0);
    assert.strictEqual(out.inMemory, 0, "the UI uses this to explain an empty thread");
  });

  await atest("a build whose loader wants the chat itself is still handled", async () => {
    const { chat, loader } = chatWithLazyMessages([msg({ k: "c", body: "older build" })], { accepts: "chat" });
    delete loader.loadRecentMsgs;
    chat.loadEarlierMsgs = () => loader.loadEarlierMsgs(chat);
    const out = await inbox(reqFor(collections({ chats: [chat] }), {}), "919000000001@c.us", 40);
    assert.deepStrictEqual(out.messages.map((m) => m.body), ["older build"]);
  });

  await atest("it pages back until it has a screenful", async () => {
    const many = Array.from({ length: 60 }, (_, i) => msg({ k: "m" + i, body: "m" + i, t: i + 1 }));
    const { chat, loader } = chatWithLazyMessages(many);
    const out = await inbox(reqFor(collections({ chats: [chat] }), loader), "919000000001@c.us", 40);
    assert.strictEqual(out.messages.length, 40);
    assert.strictEqual(out.messages[39].body, "m59", "the newest message must be the last one");
  });

  await atest("a loader that throws every way still returns what was in memory", async () => {
    const chat = { id: wid("919000000001@c.us"), isGroup: false, msgs: { getModelsArray: () => [msg({ k: "d", body: "cached" })] } };
    const loader = { loadEarlierMsgs: () => { throw new Error("nope"); }, loadRecentMsgs: () => { throw new Error("nope"); } };
    const out = await inbox(reqFor(collections({ chats: [chat] }), loader), "919000000001@c.us", 40);
    assert.deepStrictEqual(out.messages.map((m) => m.body), ["cached"]);
  });

  await atest("housekeeping rows are hidden, real messages are not", async () => {
    const rows = [
      msg({ k: "n1", type: "e2e_notification", body: "" }),
      msg({ k: "n2", type: "protocol", body: "" }),
      msg({ k: "n3", type: "gp2_notification", body: "" }),
      msg({ k: "r1", body: "a real one" }),
      msg({ k: "r2", type: "image", body: "", caption: "the cargo" }),
      msg({ k: "r3", type: "ptt", body: "" }),
    ];
    const { chat, loader } = chatWithLazyMessages(rows);
    const out = await inbox(reqFor(collections({ chats: [chat] }), loader), "919000000001@c.us", 40);
    assert.deepStrictEqual(out.messages.map((m) => m.label), ["", "image", "voice note"]);
    assert.strictEqual(out.messages[1].body, "the cargo", "a caption counts as the body");
  });

  await atest("an unknown type is labelled, never dropped", async () => {
    const { chat, loader } = chatWithLazyMessages([msg({ k: "u", type: "poll_creation", body: "" })]);
    const out = await inbox(reqFor(collections({ chats: [chat] }), loader), "919000000001@c.us", 40);
    assert.strictEqual(out.messages[0].label, "poll_creation");
  });

  await atest("a call says whether it was missed and how long it ran", async () => {
    const { chat, loader } = chatWithLazyMessages([
      msg({ k: "c1", type: "call_log", body: "", subtype: "miss_audio", duration: 0, t: 1 }),
      msg({ k: "c2", type: "call_log", body: "", subtype: "audio", duration: 65, t: 2 }),
      msg({ k: "c3", type: "call_log", body: "", subtype: "miss_video", duration: 0, t: 3 }),
    ]);
    const out = await inbox(reqFor(collections({ chats: [chat] }), loader), "919000000001@c.us", 40);
    assert.deepStrictEqual(out.messages.map((m) => m.label),
      ["missed call", "call · 1:05", "missed video call"]);
  });

  await atest("messages come back oldest first whatever order they were in", async () => {
    const { chat, loader } = chatWithLazyMessages([
      msg({ k: "s3", body: "third", t: 300 }), msg({ k: "s1", body: "first", t: 100 }), msg({ k: "s2", body: "second", t: 200 }),
    ]);
    const out = await inbox(reqFor(collections({ chats: [chat] }), loader), "919000000001@c.us", 40);
    assert.deepStrictEqual(out.messages.map((m) => m.body), ["first", "second", "third"]);
  });

  await atest("a chat WhatsApp filed under a linked id is found by its number", async () => {
    const { chat, loader } = chatWithLazyMessages([msg({ k: "l", body: "via lid" })]);
    chat.id = wid("88887777@lid");
    chat.contact = { phoneNumber: wid("919000000001@c.us") };
    const C = collections({ chats: [chat] });
    const out = await inbox(reqFor(C, loader), "919000000001@c.us", 40);
    assert.strictEqual(out.id, "88887777@lid");
    assert.deepStrictEqual(out.messages.map((m) => m.body), ["via lid"]);
  });

  await atest("asking for a chat that is not on this device says so", async () => {
    await assert.rejects(
      () => inbox(reqFor(collections({ chats: [] }), null), "919000000009@c.us", 40),
      /not on this device/);
  });

  await atest("in a group the sender is named", async () => {
    const { chat, loader } = chatWithLazyMessages([
      msg({ k: "g1", body: "from a member", senderObj: { pushname: "Rahul" } }),
    ]);
    chat.isGroup = true;
    const out = await inbox(reqFor(collections({ chats: [chat] }), loader), "919000000001@c.us", 40);
    assert.strictEqual(out.messages[0].who, "Rahul");
  });

  // ---- the two bugs this round fixed, pinned so they cannot come back -------
  console.log("\nthe regressions, pinned");

  test("the inbox never calls the loader with a bare chat", () => {
    // Load.loadEarlierMsgs({ chat }) is the shape the history export has used
    // since it was written; the bare form throws and the throw was swallowed.
    assert.ok(!/load(Earlier|Recent)Msgs\(chat\)/.test(live.INBOX_JS),
      "loadEarlierMsgs(chat) throws on this build -- it must be ({ chat })");
    assert.ok(/loadEarlierMsgs\(\{ chat: chat \}\)/.test(live.INBOX_JS));
  });

  test("opening a chat clears the drawn signature", () => {
    const html = require("fs").readFileSync(require("path").join(__dirname, "public", "index.html"), "utf8");
    const open = html.slice(html.indexOf("async function openChat("), html.indexOf("async function refreshThread("));
    assert.ok(/delete \$\("#inMsgs"\)\.dataset\.sig/.test(open),
      "without this, re-opening a chat leaves it stuck on 'opening…'");
  });

  test("the page code compiles -- a stray backtick breaks the whole file", () => {
    assert.doesNotThrow(() => new Function("req", "chatId", "limit", live.INBOX_JS));
    assert.doesNotThrow(() => new Function("C", "M", "WF", live.LIST_CHATS_JS));
  });

  test("neither block contains a backtick", () => {
    // Both are sent to the page inside a template literal.
    assert.ok(!live.INBOX_JS.includes("`"), "a backtick here ends the literal early");
    assert.ok(!live.LIST_CHATS_JS.includes("`"));
  });

  console.log(`\n${n} tests\n`);
  process.exit(process.exitCode || 0);
})();
