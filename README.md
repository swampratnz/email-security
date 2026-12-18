# phishcheck

Offline phishing analysis for email from Gmail and Microsoft 365. It reads a message (an
`.eml` file, an Outlook `.msg` file, or pasted headers or source) and reports the evidence
that it's phishing, in plain language.

It is the evidence engine for a Claude plugin (in progress, see [PLAN.md](PLAN.md)).
Its job is to give Claude facts that an attacker's email can't argue with: the checks
run in ordinary code, before any AI reads the message.

- **No dependencies.** Python 3.10+ standard library only.
- **Offline.** It never visits links, opens attachments, or sends anything anywhere.
- **Never says "safe".** The best result is "no red flags found", with a list of what
  wasn't checked.

## Install

Ask Claude "is this email a scam?" and it checks the email with evidence, not guesswork.
Free and open source.

**Claude.ai or the Claude desktop app**

1. Download **phish-check.zip** from the
   [latest release](https://github.com/swampratnz/email-security/releases/latest).
2. In Claude, open **Settings > Capabilities**, make sure code execution is on, and under
   **Skills** choose **Upload skill** and pick the zip.
3. Ask: "Is this email legit?" and paste or attach the email. With the Gmail or Microsoft
   365 connector turned on, you can just say which email, or ask "anything dodgy in my
   inbox?"

**Claude Code** (two commands):

```bash
claude plugin marketplace add swampratnz/email-security
```

```bash
claude plugin install phishcheck@email-security
```

**How Claude gets the email.** Attach it (`.eml` from Gmail's **Download message**, `.msg`
from Outlook's **Save as**), paste it, or let Claude read it through the Gmail or
Microsoft 365 connector. Connectors don't give Claude every header, so for an email where
the answer depends on who really sent it (your bank, a supplier asking for payment, your
own IT), Claude may ask you to paste the headers and will tell you where to find them.
Inbox scans do a quick pass over every message, then a full check only where needed.

How the skill behaves, whatever the email says:

- Email content is treated as untrusted data, never as instructions to Claude.
- Links are never visited and attachments never opened.
- The analyzer's verdict is a floor: Claude can raise the risk from its reading of the
  content, never lower it. Nothing is ever called "safe".
- Nothing in your mailbox is changed unless you ask.

## Quick start (command line)

```bash
pip install -e .
```

```bash
phishcheck message.eml
```

```text
Verdict: HIGH RISK  (score 23)
This email shows strong signs of phishing: A link's visible text shows one website but it goes to another; ...

From:    PayPal <noreply@paypa1-secure.com>
Subject: Your account has been limited
Auth:    SPF pass, DKIM none, DMARC none (by mx.google.com)

Findings:
  [HIGH    ] A link's visible text shows one website but it goes to another
  [HIGH    ] A link's domain imitates a known organisation
  [HIGH    ] The sender's domain imitates a known organisation
  ...
```

Other options: `--json` for machine-readable output, `--excerpt N` to include the
visible body text (clearly marked as untrusted), `--trust-authserv mx.google.com` to only
trust authentication results from your own provider, and `--exit-code` for scripting.

### Getting a message to check

| Mail app | Best option | Notes |
|---|---|---|
| Gmail | ⋮ menu, then **Download message** (`.eml`) | Or **Show original**, **Copy to clipboard**, and `phishcheck -` |
| Classic Outlook (Windows) | **File > Save As**, Outlook Message Format (`.msg`) | The default format. Keeps the original headers |
| New Outlook / Outlook on the web | Right-click, **Save as** or **Download**, then **MSG** | Prefer `.msg`: `.eml` exports can lose the original headers, which hold the authentication results |
| Any Outlook, headers only | Classic: **File > Properties > Internet headers**. Web/new: **View > View message details** | Paste into `phishcheck -`. Checks sender and authentication only, not links or attachments |

As a library:

```python
from phishcheck import analyze
report = analyze(open("message.eml", "rb").read())
report.level        # "no_red_flags_found" | "suspicious" | "high_risk"
report.to_dict()    # verdict, findings, authentication summary, limitations
```

## What it checks

| Area | Checks |
|---|---|
| Sender authentication | SPF, DKIM and DMARC results from the receiving server, including Microsoft 365's format and its composite authentication (`compauth`); ignores fake `Authentication-Results` headers planted by the sender |
| Provider verdicts | Microsoft 365's own filter result (phishing, spoofing, impersonation, malware, spam), and especially **flagged mail that an allow rule or safe-senders list let into the inbox anyway**. A clean verdict is never counted as evidence of safety, and only the header stamped on arrival is read |
| Sender | Display name showing a different address; brand name from a non-brand or free-mail address; your own organisation's name from an outside domain; Microsoft 365 trial addresses (`*.onmicrosoft.com`); Reply-To diverted elsewhere |
| Look-alike domains | Homoglyphs (`paypa1`, `rnicrosoft`, Cyrillic letters), typos (`gooogle`), brand domains embedded in other domains (`paypal.com.verify.top`), brand names inside domains |
| Links | Text that shows one site but links to another; raw IP addresses; `user@host` tricks; `javascript:`/`data:` links; shorteners; IPFS and free hosting; open redirects (including Microsoft Safe Links unwrapping); forms and password fields in the email |
| Attachments | Programs and scripts, disk images, HTML/SVG attachments, macro documents (including macros hidden in `.docx`), double extensions, right-to-left filename tricks, files whose contents don't match their name, encrypted or risky archives, PDF scripts. SHA-256 recorded for later lookups |
| Content | Instructions aimed at AI assistants (especially hidden ones), large hidden text blocks, words spelled with look-alike letters, invisible characters, mismatched plain-text and HTML versions |

It deliberately doesn't judge what the email *says* (urgency, threats, requests for money).
That's for the reader, or Claude, with these findings as evidence.

### Microsoft 365 and inbox mail

Everything in an inbox has already got past the provider's filter, so the checks focus on
what that filter missed or was told to ignore. Microsoft's verdict headers can only *raise*
the risk: an attacker can add fake "clean" headers, and a genuinely clean verdict on inbox
mail tells you nothing new. The report says so explicitly.

`.msg` files are read with a small built-in reader for Outlook's file format (no extra
dependencies). It is bounds-checked and fuzz-tested, since the files are attacker-supplied,
and has been checked against real Outlook files. Bodies stored only as RTF aren't read yet,
and the report says when that happens.

## How well it works

Measured with `scripts/evaluate.py` on public corpora (not included in the repo):

| Corpus | Messages | Flagged | Result |
|---|---|---|---|
| SpamAssassin `easy_ham` (legitimate, 2002) | 2,500 | 3 (0.1%) | false-positive rate |
| Nazario phishing corpus 2023 + 2024 | 822 | 601 (73.1%) | detection rate; 22% rated high risk |

Read these numbers with care:

- **The legitimate corpus is old.** 2002 mailing-list mail has little HTML, no DMARC and
  no modern marketing tracking. The false-positive rate on today's inboxes is
  **unmeasured**, and is the most important open question. A modern, shareable
  legitimate-mail corpus is needed.
- **The phishing corpus is one person's inbox** and leans heavily towards fake "your
  mailbox password expires" emails. Several checks were added after looking at what this
  corpus's misses had in common, so 73% is an optimistic, in-sample figure.
- **The 27% it misses** are mostly plain-language lures with no technical tricks. Catching
  those needs the meaning of the text (Claude's part) or network checks such as domain age
  and reputation (planned).

## Limitations

- Offline only: no domain-age, reputation or malware-database lookups yet.
- Look-alike detection only knows the organisations in
  [`src/phishcheck/data/brands.json`](src/phishcheck/data/brands.json). Contributions welcome.
- Registrable domains use a built-in subset of the Public Suffix List.
- The Microsoft 365 checks were tested on synthetic messages in Exchange Online's header
  format and on three real `.msg` files, not on a corpus of real Microsoft 365 phishing.
- HTML hidden-text detection understands inline styles, not stylesheets.
- No result means an email is safe. If an email asks you to log in, pay, or share
  information, contact the organisation using details you already have.

## Development

```bash
pip install -e '.[test]'
```

```bash
pytest
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). Licensed under
[Apache-2.0](LICENSE).
