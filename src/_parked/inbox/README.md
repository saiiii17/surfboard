# The inbox, parked

Reading and replying to one WhatsApp conversation inside the dashboard. Built as
a proof of concept, working, and taken out of the app until the client approves
it. Nothing here is broken — it was removed because it had not been agreed, not
because it failed.

## What it did

One screen: the chat list on the left, the last 40 messages of the selected
chat on the right, and a box to reply. Text only. Admin-only, because it reads
private conversations.

## Putting it back

Four fragments, each lifted whole out of the file it belongs to:

| Fragment | Goes back into | Where |
|---|---|---|
| `live-js.fragment.txt` | `src/live.js` | before `// ---- Broadcast group ---` |
| `server-js.fragment.txt` | `src/server.js` | routes before `/api/wa/debug`; the `noteInboxOpen` helper before `http.createServer` |
| `index-html.fragment.txt` | `src/public/index.html` | four pieces, in order: the CSS block, the `tab-in` button, the `v-in` section, the JS block (before `// ---- Security & privacy ---`) |

Then re-wire four lines that were removed:

```js
// applyRole() — the inbox reads private conversations, so: his account only
show("#tab-in", CAN.c5);

// show() — add to the tab table
["in","#tab-in","#v-in"],

// show() — load it when opened
if (v==="in") loadInbox();

// beside the other tab handlers
$("#tab-in").onclick=()=>show("in");
```

And re-export from `live.js`:

```js
inboxMessages, sendToChat, INBOX_JS,
```

## Also restore

- `src/_parked/inbox/test-inbox.js` → `src/test-inbox.js`, and add
  `&& node src/test-inbox.js` to the `test` script
- `src/_parked/inbox/test-ui-inbox.js` → `src/test-ui-inbox.js`, and add
  `"test:ui:inbox": "node src/test-ui-inbox.js"`
- Two audit events in `src/audit.js`:
  ```js
  "inbox.opened": "A conversation was opened",
  "inbox.replied": "A reply was sent",
  ```
- The access-table row and the privacy-page row, if you want the inbox named
  there again. Both were deliberately removed so a customer is not told the
  feature exists.

## Two things it depends on

`FIND_CHAT_JS` lives in the live.js fragment and is used only by the inbox —
`sendViaPage` has its own copy of that lookup, so nothing else needs it.

`loadEarlierMsgs({ chat })` is the call shape this build accepts. Handed a bare
chat it throws, and the throw used to be swallowed, which made every thread come
back empty on a freshly loaded page. The fragment has the working form; do not
"simplify" it.
