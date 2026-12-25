# Inject Reflect Finder

A single-file **Jython** extension for Burp Suite (Professional or Community) that
confirms **stored / persistent XSS** by correlating two separate HTTP requests:

- an **injection** request that plants a payload, and
- a **reflection** request that retrieves the page where the stored content renders.

It sends both in sequence (off the Swing EDT, so Burp never freezes) and reports
whether the planted canary surfaces in the reflection response — and in what
**encoding** and **HTML context**.

This uses the **legacy Burp Extender API** (not Montoya, which is Java-only) and
runs on Jython 2.7. No external packages, no Gradle.

## Before it loads

1. **Extender → Options → Python Environment** → set the **Jython standalone JAR**
   (download `jython-standalone-2.7.x.jar` from jython.org if you don't have it).
2. **Extender → Extensions → Add** → Extension type: **Python** →
   select `InjectReflectFinder.py`.

A new suite tab named **Inject Reflect Finder** appears, plus two context-menu
items in any request/response view.

## Usage (3 lines)

1. Right-click the request that *stores* input → **Send to Inject Reflect Finder
   → Injection slot**. Right-click the page that *renders* stored content →
   **→ Reflection slot**. Mark **where** input goes in the injection request with
   **Add §CANARY§** (see *Marking the injection position* below).
2. Click **Send sequence** — it sends the injection, optionally waits, then fetches
   the reflection (with optional retries for async content).
3. Read the **verdict / encoding / context** in the results table. Double-click a
   row to reload that run's requests and responses into the editors.

## Marking the injection position (the `§CANARY§` marker)

The **Injection** request needs **one** marker that tells the tool *where* to
inject: **`§CANARY§`**. It marks the single position the tool tracks — the
**canary** is the unique random tracer (e.g. `cx8fA2b0Qz`) that the tool then
hunts for in the reflection response, which is exactly why the marker is named
after it.

*What gets injected at the marker is decided by the controls below it — not by the
marker itself:*

| Control state | What is injected at `§CANARY§` |
| --- | --- |
| **Use payload wordlist** OFF | a single bare, unique canary token (tests whether raw input reflects, no attack vector) |
| **Use payload wordlist** ON | each XSS payload from the selected set in turn (one request per payload), each with a fresh canary token embedded inside for correlation |

Click **Add §CANARY§** at the top-right of the **Injection** panel — it works like
Burp Intruder's *Add §*:
- select the value you want to attack (e.g. the current value of a `comment=` or
  `name=` parameter) and click to **replace the selection** with the marker, **or**
- place the caret where the value should go and click to **insert** the marker, **or**
- with nothing selected it **appends** the marker to the end of the request.

You can also type it by hand, including the ASCII-safe alias `{{CANARY}}`.
(`§PAYLOAD§` / `{{PAYLOAD}}` are still accepted as a backward-compatible alias for
the same position, so older saved requests keep working.)

If you'd rather not use a marker at all, use **literal mode**: click **Copy** to
grab the current token, paste it into your own payload text in the request, and the
tool will search the reflection for that exact token.

## Payload wordlist (XSS payloads + bypasses)

The **canary** is always the thing tracked. With **Use payload wordlist** on, that
canary rides inside a real XSS payload (from a built-in set or your own file, at the
payload's `{{CANARY}}` slot) so the vector can fire while staying uniquely
correlatable; with it off, the bare canary is injected on its own.

Tick **Use payload wordlist** and click **Send sequence** to inject every payload
in the selected set at the `§CANARY§` marker, one request each, fetching and
analysing the reflection after every payload. A results row is produced per
payload; **Burp issues are de-duplicated per sink** (see below), and **each payload
gets its own fresh embedded token**.

### Choosing payloads: context (where) + evasion (how)

Payloads are organised on **two independent axes**, because "evasion" is a
*modifier* — not a location. You combine them freely:

**1. Context** — the `Context` drop-down selects the set tuned to *where the input
lands*:

| Context | Use when the reflection point is… |
| --- | --- |
| **All contexts** | unsure / want everything (all contexts combined) |
| **HTML body / text** | between tags in the page body (needs its own element) |
| **Tag attribute** | inside an attribute value (`value="…"`) — breaks out of quotes/tag |
| **Script / JS string** | inside a `<script>` block or a JS string literal |
| **URL / href / src** | a link/`src`/`action` value (`javascript:` & `data:` URIs) |
| **Form field** | inside `textarea`/`select`/`title`/`style` etc. — closes the container |

**2. Payload mode** — the `Payloads` drop-down picks *how* the standard and
evasion sets combine for the chosen context. Because evasion is a modifier (not a
location), you get three options — and picking **Evasion only** cuts the request
count when you already know a filter is in play:

| Mode | Sends | Use when |
| --- | --- | --- |
| **Standard** | plain vectors only | first pass, no filtering observed |
| **Evasion / WAF bypass** | *only* the bypass variants (case, nesting, whitespace, entity/URL encoding, obfuscated JS, polyglots) | a filter/WAF is stripping the obvious payloads — **fewest requests** |
| **Standard + Evasion** | both sets, **deduplicated** | thorough sweep |

So `Tag attribute` + *Evasion* sends attribute-breakout bypasses only,
`URL / href / src` + *Evasion* sends encoded-`javascript:` scheme bypasses, etc.

### Reducing the number of requests

- **Smart probe (prune)** — before a wordlist run, send **one** fingerprint
  request that tests which special characters (`< > " ' \` ( ) / ; =`) survive
  verbatim at the injection point, then **skip payloads that can't possibly work
  there** (e.g. if `<` is stripped, every tag-based payload is dropped). Most
  effective with Evasion sets: it turns dozens of doomed requests into a handful.
  If the probe is inconclusive (nothing reflects) the full set is kept, so it
  never hides a real bug.
- **Evasion only** mode skips the standard vectors entirely.
- **Standard + Evasion** is **deduplicated**, and the whole run list is deduped
  again before sending, so no payload is ever requested twice.
- **Stop on first hit** — tick this to halt the wordlist as soon as a reflection
  is confirmed, instead of exhausting the list.
- **Delay (ms)** throttles; **Reflection retries** only re-fetch until the token
  appears (they stop early on success).

- **Load wordlist...** picks a custom file (one payload per line; blank lines and
  `#` comments are ignored). It appears in the drop-down as `Custom file: <name>`
  and the path is remembered across restarts. (Custom files ignore the context /
  payload-mode controls — they're used verbatim, but still deduplicated.)
- **Reset payloads** clears any custom file and returns to **All contexts**.
- Custom-file payloads may embed `{{CANARY}}` where the token should go; if a
  payload has no slot the token is appended so the reflection stays correlatable.
- Wordlist mode requires a `§CANARY§` marker (`§PAYLOAD§` still accepted as an
  alias) in the injection request to mark where payloads are injected.

## Injection modes

- **Auto-insert** — place a `§CANARY§` marker (or the `{{CANARY}}` alias; legacy
  `§PAYLOAD§`/`{{PAYLOAD}}` also work) in the request. A fresh random token
  (`cx` + 8 alphanumerics) is generated at send time, so cached pages or prior
  runs can't produce false positives. Content-Length is recomputed automatically
  for the injection.
- **Literal** — paste a full payload directly. Click **Copy** to grab the active
  token and embed it in your payload first; the tool searches for that exact token.

## Verdicts

- `VULNERABLE (raw, <context>)` — token appears with its payload delimiters
  unencoded → likely exploitable stored XSS.
- `Reflected but encoded (HTML-encoded, <context>)` — present but neutralized.
- `Reflected, partially encoded / modified (<context>)` — surfaced but altered.
- `Not reflected` — the payload did not persist or surface.

**Context** is one of: HTML text, tag attribute (quoted/unquoted, with `/ URL`
note for `href`/`src`/`action`), `<script>` block, HTML comment, or response
header.

## Reporting to Burp's Issues tab

Tick **Report issues** to raise a Burp Scanner issue whenever a reflection is
confirmed. The **canary** is the single indicator of the finding — it's the value
we track in the reflection — so issues are titled after it:

- **Reflected XSS payload confirmed via canary (`<context>`)** — a wordlist payload
  landed at the sink (attack vector present).
- **Reflected input confirmed via canary (`<context>`)** — the bare canary reflected
  (data-flow proof, no vector).

Each issue records the canary, the injected payload/value, verdict, encoding,
context, and both the injection and reflection request/response (with the canary
highlighted in the response).

**De-duplication (one issue per sink).** Findings are keyed by
**reflection URL + context + encoding** — *not* by the random canary (which changes
every request/run). So a wordlist that confirms the same sink with 20 payloads
raises **one** issue, not 20; a genuinely different sink, context (attribute vs
script vs body), or encoding (raw vs HTML-encoded) stays a separate issue.
Severity/confidence follow the encoding: `raw → High/Firm`,
`partially-encoded → Low/Firm`, `modified → Low/Tentative`,
`html-encoded → Information/Firm`. **Clear all** resets the reported-sink memory so
a fresh run can report again.

## Validating stored DOM-based XSS

The reflection analysis inspects the **static HTTP response** shown in each panel's
Response tab. That catches server-reflected stored XSS, but it **cannot** see
*stored DOM-based* XSS, where the stored value only reaches the page after
client-side JavaScript writes it into the DOM (e.g. `innerHTML = data` from an
XHR/`fetch`). In those cases the token is absent from the raw response and only
appears in the **rendered DOM**.

To validate that case, load the reflection page in **Burp's built-in browser**
(*Proxy → Intercept → Open browser*) or a browser proxied through Burp — JavaScript
then executes, the traffic (initial load **and** JS-driven XHR/`fetch` calls) lands
in **Proxy → HTTP history**, and your session is reused. Search the rendered page /
DevTools / Proxy history for the unique **canary token** (each payload embeds its
own): if it surfaces in the DOM but not in the static response, you've confirmed a
stored DOM-based sink; if the payload fires, it's exploitable.

Every fetched reflection is also added to Burp's **Target → Site map** (saved and
passively scanned) for follow-up.

## Notes

- The **raw request bytes are authoritative** for method/path/headers/body; the
  URL field only defines scheme/host/port for the connection.
- Requests are sent **as-is** — cookies, auth headers, and CSRF tokens you pasted
  are preserved. Injection and reflection may target **different hosts**.
- A run is cancelable mid-flight; all network work happens off the EDT.
- The last-used URLs and requests persist via Burp extension settings.
