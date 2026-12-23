# Email Header & Phishing Analyser

**Author:** Ayomide Titus Alonge — Ibadan, Nigeria
**Status:** Portfolio lab project. All built-in sample messages are **synthetic**,
invented for this lab with fictional brands on reserved `.example` domains.
No real message, mailbox, brand or person is reproduced.

Paste raw email headers (or a full `.eml` message) and get a 0–100 risk score,
a verdict band, and — most importantly — a plain-English explanation of every
warning signal found, with the exact evidence. Built for the person who has to
decide *"is this email safe to act on?"* without being a mail administrator.

## The problem

Phishing succeeds on presentation: a familiar display name, a lookalike
domain, urgent language, a link whose text lies about its destination. The
evidence that exposes it — SPF/DKIM/DMARC results, Reply-To and Return-Path
mismatches, the Received chain, Message-ID domain — sits in headers most users
never see and could not interpret if they did. This tool parses that evidence
and explains it.

## How it works

```
paste headers / .eml ──► parseMessage()      unfold folded lines, decode
                                             encoded-words, split body
                      ──► analyse()          auth results, address/domain
                                             checks, lookalike detection,
                                             language signals, URL analysis
                      ──► score + verdict    0–100, banded, every point
                                             explained with evidence
                      ──► (optional) DNS     SPF/DMARC TXT lookup, OFF by
                                             default, injected resolver
```

- **Zero dependencies.** Node.js built-ins only (`node:http`, `node:url`,
  `node:dns/promises`, `node:test`). No CDN in the UI.
- **No network by default.** Analysis is pure local computation. The optional
  DNS enrichment only runs when a client explicitly sends `checkDns: true`,
  and tests inject a mock resolver — the test suite makes no external calls.
- **Never claims certainty.** Every result carries a disclaimer: the score
  summarises signals in the material provided; it is not proof.

## Signals

| Signal | Points | What it catches |
|---|---:|---|
| SPF fail / softfail / none | 20 / 12 / 8 | Sending server not authorised for the domain |
| DKIM fail / none | 15 / 6 | Signature missing or does not verify |
| DMARC fail / none | 20 / 8 | Visible From domain not authenticated (strongest spoof signal) |
| No Authentication-Results | 10 | Nothing was verified, or headers are below the trust boundary |
| Reply-To domain mismatch | 15 | Replies are routed to the attacker |
| Return-Path domain mismatch | 12 | Envelope sender dressed up as another domain |
| Display name contains a different email | 18 | Phone shows the fake address, hides the real one |
| Display name claims brand, domain differs | 15 | Anyone can type any display name |
| Official role on a free mailbox | 12 | "Finance Director" writing from Gmail |
| Lookalike domain (From/Reply-To/Return-Path) | 20 | Homoglyphs (`harbour-b00ks`), typosquats, brand-plus-words, brand-as-subdomain |
| Punycode domain | 12 | `xn--…` domains rendering as familiar names |
| Message-ID domain mismatch / missing | 8 / 5 | Message minted under another domain, or by a script |
| Missing Date / Subject / Received chain | 4 / 3 / 8 | Scripted sender, stripped headers |
| Future Date, >24h hop delay | 6 / 5 | Forged or misconfigured sending infrastructure |
| Urgency / secrecy language | up to 15 | Pressure to act before thinking |
| Payment language | up to 21 | Wire transfers, gift cards, changed bank details |
| Credential request language | up to 18 | "Verify your password", billing-detail updates |
| Urgency + payment together | +10 | The BEC (business email compromise) pattern |
| Link text ≠ link destination | 20 | Anchor says one domain, href goes elsewhere |
| IP-literal link | 15 | Bare IP hides the destination owner |
| Shortened link | 10 | Destination hidden until clicked |
| Punycode / lookalike / `@`-trick link | 12 / 15 / 15 | Encoded, impersonating or authority-spoofed URLs |
| Executable or disguised attachment | 20 | `invoice.pdf.exe` and friends |

Lookalike detection combines homoglyph normalisation (`0→o`, `1→l`, `rn→m`,
`vv→w`, …), Levenshtein distance ≤ 2, brand-substring and
brand-as-subdomain checks, against an optional **claimed brand / claimed
domain** the user supplies ("this claims to be Harbour Books,
harbour-books.example"). The same domain appearing in several headers is
counted once — it is one fact, not three signals.

**Verdict bands:** 0–24 *likely legitimate* · 25–54 *suspicious* ·
55–100 *likely phishing*.

## Built-in synthetic samples (actual scores from the test run)

| Sample | Score | Verdict | Teaching point |
|---|---:|---|---|
| Legitimate order confirmation | 0 | likely legitimate | Aligned auth, matching domains, honest link |
| Spoofed sender | 100 | likely phishing | SPF/DKIM/DMARC all fail; Reply-To and link betray it |
| Lookalike domain | 56 | likely phishing | **Auth passes** — the attacker owns the fake domain; only lookalike/brand checks catch it |
| Urgent payment (BEC style) | 100 | likely phishing | Free mailbox + urgency + wire/gift-card language |
| Punycode + shortener | 99 | likely phishing | Encoded domain, softfail SPF, hidden link destination |

## Run it

```bash
node server.js            # http://localhost:4174  (PORT env to change)
npm test                  # 28 tests, node:test, no network
```

API:

```bash
curl -s localhost:4174/api/health
curl -s localhost:4174/api/samples
curl -s -X POST localhost:4174/api/analyse -H 'Content-Type: application/json' -d '{
  "raw": "From: Harbour Books <billing@harbour-b00ks.example>\nSubject: Payment failed\n\nUpdate your billing details",
  "claimedBrand": "Harbour Books",
  "claimedDomain": "harbour-books.example"
}'
# add "checkDns": true to also fetch live SPF/DMARC TXT records (off by default)
```

Request bodies are capped at 256 KB; responses carry `nosniff`, frame-denial
and a self-only Content-Security-Policy. Pasted content is HTML-escaped in
the UI before rendering.

## Tests

28 tests, all passing (`npm test`), covering: folded-header unfolding,
encoded-word decoding, address parsing, registrable-domain rules (including
`co.uk`-style suffixes), Authentication-Results parsing, Received-chain
ordering and hop delays, homoglyph/typosquat/subdomain lookalikes, URL
extraction and every URL flag, each signal firing on crafted input, a clean
baseline scoring 0, all five samples landing in their expected bands, score
capping at 100, DNS enrichment against a **mocked** resolver, and the HTTP
API end to end on localhost (health, samples, analyse, validation, 404,
DNS-off-by-default).

## Limitations — read before trusting it

- **Headers below the trust boundary can be forged.** Only the
  Authentication-Results and Received lines stamped by *your own* provider
  are trustworthy; everything earlier in the chain is sender-supplied text.
  This tool cannot tell you where that boundary is for a pasted message.
- **No live verification by default.** SPF/DKIM/DMARC are read from the
  Authentication-Results header, not re-evaluated; DKIM signatures are not
  cryptographically checked, and DNS policy lookup is opt-in.
- **Language signals are heuristics.** Legitimate mail can be urgent;
  careful phishing can be calm. Points are judgement calls, tuned so a clean
  aligned message scores 0 and classic attacks score high — they are not
  probabilities.
- **Not a mail gateway.** No attachment detonation, no URL fetching or
  reputation feeds, no sender-history or ML model. It explains one message
  at a time, for a human decision.
- Lookalike checks need the claimed brand/domain; without them, a
  well-authenticated lookalike can score deceptively low — which is itself
  the lesson of the lookalike sample.

## Production next steps

1. Trust-boundary awareness: identify the receiving provider's
   Authentication-Results by authserv-id and ignore sender-forged ones below it.
2. Real DKIM verification and DMARC policy evaluation (alignment, `p=`/`sp=`,
   organisational-domain rules) instead of header transcription.
3. URL detonation in a sandbox + domain-age/reputation lookups, with caching.
4. Attachment hashing and type verification beyond filename patterns.
5. Feedback loop: labelled outcomes to calibrate points into measured
   precision/recall instead of hand-tuned weights.
6. Mailbox integration (report-phish button → analyse → SOC queue).

## Interview talking points

- Why DMARC fail outranks SPF fail: alignment with the *visible* From is what
  the user actually trusts.
- Why the lookalike sample passes SPF/DKIM/DMARC — authentication proves
  control of a domain, not that the domain is the brand.
- Deduplicating the same domain across headers so correlated evidence is not
  triple-counted; the same reasoning applies to SIEM correlation rules.
- Keeping DNS behind dependency injection: testability, no surprise network
  calls, and a clear privacy story for pasted mail.
- Explaining signals instead of emitting a bare score — analysts and users
  act on reasons, and a score without evidence cannot be challenged.
