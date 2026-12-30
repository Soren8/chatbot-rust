# OpenCode remote control

A running OpenCode TUI attaches its current session to a chatbot account. The
chat UI (including voice mode) then sends prompts to that session and renders
its replies. OpenCode always dials out; the chatbot never connects to the
user's machine, and no URLs or credentials are configured on either side.

## Pairing

1. The logged-in user opens **Connect OpenCode** in the web UI. The browser
   calls `POST /remote/pair` (CSRF) and receives `{code, expires_in}`; the UI
   shows the pairing string `<location.origin><base path>/<code>`, for example
   `https://dev.chat.example.com/K7QP-4M2X`.
   Codes are 8 characters from an unambiguous alphabet shown as `XXXX-XXXX`,
   single use, valid for 5 minutes, held in memory only.
2. In OpenCode the user runs `/remote-control` and enters the pairing string.
   OpenCode splits it at the last `/`: the left part is the server base URL
   (`https://` is assumed when no scheme is given), the right part is the code
   (case-insensitive, hyphen optional).
3. OpenCode calls `POST <base>/remote/claim` with
   `{code, device_name, remember}` (no cookie, no CSRF). The server answers
   `{token, device_id}`. The token is 32 random bytes, base64url; the server
   stores only its SHA-256 hash with the owner, device id, device name, creation
   time and `remember`.
   - `remember: true`: the token survives restarts until revoked.
   - `remember: false`: the token is deleted when its WebSocket closes and
     cannot be reused.
4. OpenCode opens the socket. With `remember: true` it saves
   `{base, token, device_id, label}` (label defaults to the host name of `base`)
   in `<Global.Path.data>/remote-control.json`, mode 0600. Later runs of
   `/remote-control` offer the remembered servers plus **Pair with a code…**
   and **Forget a server…**.

`GET /remote/devices` lists the user's devices; `DELETE /remote/devices/{id}`
(CSRF) revokes one and closes its socket with close code 4401. A request with
a revoked or unknown token gets 401. A failed WebSocket upgrade does not expose
its status to the client, so after one OpenCode calls `GET <base>/remote/token`
with the bearer token: 204 means the token is valid (keep retrying), 401 means
it was revoked. On 401 or close code 4401 OpenCode stops reconnecting, drops
the remembered entry and tells the user to pair again.

## Socket

`GET <base>/remote/ws` with `Authorization: Bearer <token>`, upgraded to a
WebSocket. Frames are JSON text. One socket carries one remote session: the
OpenCode session currently open in that TUI.

OpenCode → server:

| Frame | Meaning |
|---|---|
| `{"type":"hello","session_id":S\|null,"title":T,"directory":D,"host":H,"version":V}` | First frame. `session_id` is null on the TUI home screen; the first prompt then creates a session and the TUI opens it. |
| `{"type":"session","session_id":S,"title":T,"directory":D}` | The TUI switched session or the title changed. |
| `{"type":"delta","id":P,"part":R,"channel":"answer"\|"thinking","text":X}` | Text for part `R` of the reply to prompt `P`. |
| `{"type":"thought","id":P,"part":R,"ms":N}` | Thinking part `R` ended after `N` ms. |
| `{"type":"tool","id":P,"part":R,"name":N,"title":T,"status":"running"\|"completed"\|"error","command"?:C,"output"?:O}` | A tool call. Sent again with the same `part` whenever it changes. `command` is set for shell calls; `output` is the output, diff or error. |
| `{"type":"permission","id":P,"request_id":R,"title":T,"kind":K,"detail":X}` | OpenCode is waiting for an approval. |
| `{"type":"done","id":P}` | The session went idle after prompt `P`. |
| `{"type":"error","id":P\|null,"message":M}` | The prompt failed. |
| `{"type":"history","id":Q,"session_id":S\|null,"messages":[{"role":"user"\|"assistant","text":X,"parts"?:[…],"running"?:true}]}` | Answer to a `history` request, oldest first. Assistant `parts` are, in order, `{"type":"text","id",text}`, `{"type":"thinking","id",text,"running"?,"ms"?}` and `{"type":"tool","id",name,title,status,"command"?,"output"?}`; `text` is the text parts with each tool call as a `› <title>` line. `running` marks the last message while OpenCode is busy. |
| `{"type":"changed","session_id":S}` | The bound session's transcript changed through something other than a chat prompt (a turn typed in the TUI, its reply growing, a revert). Sent at most twice a second with a trailing send after the last change, and once when such a turn goes idle. Not sent for the parts of a chat-initiated prompt, which travel as `delta`/`tool`. |

Server → OpenCode:

| Frame | Meaning |
|---|---|
| `{"type":"prompt","id":P,"text":X}` | Send `X` to the bound session (`prompt_async`). |
| `{"type":"abort","id":P}` | Abort the bound session. |
| `{"type":"permission_reply","request_id":R,"reply":"once"\|"always"\|"reject"}` | Answer a pending approval. |
| `{"type":"history","id":Q,"limit":N}` | Return the last `N` user/assistant messages. |
| `{"type":"new_session"}` | Create a new OpenCode session with the TUI's current agent and model, open it in the TUI, and send `session` for it. |

Both sides send WebSocket pings every 20 s and close a socket silent for 60 s.
OpenCode reconnects with exponential backoff (1 s doubling to 30 s) while
remote control is on.

## Chat side

A connected OpenCode session is a conversation, picked where saved chats are picked, not a model.

- `GET /remote/sessions` lists the user's connected sessions:
  `{id, opencode_session_id, title, directory, host, device_name, busy}`.
  `id` is the server's id for the socket, not the OpenCode session id.
- The set selector shows them in an **OpenCode** group above the saved
  chats, refreshed every 5 s and on resume. Each entry shows the OpenCode
  session title (or the device name before one exists) and the device name.
- Opening one switches the main view to that session: no saved set is
  selected, the header shows the OpenCode title, and the transcript comes from
  `GET /remote/sessions/{id}/history` (last 50 messages). Opening a saved chat
  leaves the remote view.
- A page refresh reopens the session that was open. The tab remembers it in
  `sessionStorage` and finds it again by `id`, or by OpenCode session id if
  OpenCode reconnected. If it is no longer connected, the last saved chat
  opens instead.
- On resume (the app regains focus, becomes visible or comes back online) the
  browser refreshes the list, reopens the event stream and reloads the
  transcript. If OpenCode reconnected meanwhile, the view moves to the new
  socket. If the server cannot be reached, the next 5 s poll tries again.
- While a remote session is open the browser holds
  `GET /remote/sessions/{id}/events`, a server-sent event stream:
  - `session` `{session_id, title, directory}`: OpenCode switched session or
    renamed it. A changed `session_id` reloads the transcript; a new title
    updates the header and the selector entry.
  - `changed` `{session_id}`: reload the transcript, unless a chat prompt is
    streaming (then reload once it ends). The server also sends it, at most
    every 500 ms for text, while a chat prompt is being answered but its
    response stream is gone, so a refreshed or resumed page shows the reply
    as it grows.
  - `closed`: the socket went away; the view shows the session as
    disconnected and the entry leaves the selector on the next refresh.
- Sending calls `POST /remote/sessions/{id}/prompt` (CSRF) with `{message}`.
  The response is newline-delimited JSON, one event per line:
  `{"type":"text"|"thinking","id","delta"}`, `{"type":"thinking","id","ms"}`,
  `{"type":"tool","id",name,title,status,command,output}`,
  `{"type":"permission","id",title,detail}` and `{"type":"error","message"}`,
  where `id` is the part (empty for OpenCode builds that do not send one). It
  ends when OpenCode reports `done` or `error`, or the socket closes. One
  prompt per session at a time; a second gets 409. A reply with no parts shows
  an empty-reply notice. The transcript reloads after the stream ends so it
  matches OpenCode exactly.
- A reply is drawn as blocks in the order OpenCode produced them
  (`static/remote-parts.js`): prose as markdown, each stretch of thinking and
  each tool call as its own collapsed block that opens to its content. Shell
  calls are command panels showing `$ command`; edits open to a coloured diff;
  failures are red. Running blocks show a spinner, and an indicator above the
  input shows while OpenCode is busy, whether the turn came from the chat or
  the TUI.
- Only prose is spoken. Thinking, commands, their output, permission requests
  and errors never reach speech.
- Transcript reloads fetch first, update replies that share a part id in place
  (opened blocks stay open) and replace only the bubbles from the first
  difference onward; turns that dropped out of the last 50 messages stay on
  screen. An answer older than a later fetch, or for a session no
  longer open, is dropped. A streamed reply that matches OpenCode's
  stays in place, so speech in progress is not cut off.
- **New** inside a remote view calls `POST /remote/sessions/{id}/new`
  (CSRF), which sends `new_session`; the `session` event then loads the empty
  transcript.
- Stopping calls `POST /remote/sessions/{id}/abort` (CSRF).
- Voice mode works in the remote view like in any chat: replies to chat
  prompts are spoken; transcript reloads are not.
- Speech-to-text from the remote view sends `remote_session_id` instead of
  `set_id`. `/stt` (and `/stt/stream`) checks that the user owns that live session and admits the
  audio at the session's `non_private` level, so STT works whatever the STT
  destination's privacy level. Another user's or an unknown session is a
  404; sending both bindings is a 400.
- Remote turns are not saved to chatbot history: the OpenCode session is the
  record.
- A remote conversation is not a saved set and no saved-set content is sent
  to it, so set privacy levels do not gate it. Guests cannot pair.

## Deployment

The reverse proxy in front of the chatbot must forward WebSocket upgrades on
`/remote/ws` and must not buffer `/remote/sessions/{id}/events`.
