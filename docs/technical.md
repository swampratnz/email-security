# Phish Check: technical details

The [README](../README.md) explains what Phish Check does and how to use it. This page is
for people who want the details: what exactly it checks, how well it works, how it's
built, and how to run or change it.

## How it works

A small program (the analyzer, in `plugin/skills/phish-check/scripts/phishcheck/`, Python standard library only) checks
the email first: sender authentication, look-alike domains, links that hide where they
go, dangerous attachments, hidden text, and Microsoft 365's own filter verdict. Claude
then explains the results and adds its reading of what the email is asking for. The
analyzer's level is a floor: Claude can raise the risk, never lower it. Because the
evidence comes from ordinary code before any AI reads the email, an email can't talk its
way out of it.

## Ways to give Claude an email

Best first:

| Mail app | How | What it gives |
|---|---|---|
| Gmail | ⋮ menu, then **Download message**, and attach the `.eml` | Everything |
| Classic Outlook | **File > Save As**, Outlook Message Format (`.msg`) | Everything |
| New Outlook, Outlook on the web | Right-click, **Save as** or **Download**, then **MSG** | Everything (`.eml` exports from these can lose the headers, so prefer `.msg`) |
| Gmail or Microsoft 365 connector in Claude | Just say which email | Content, links and attachment names. Gmail also gives Claude the headers. For Outlook, Claude asks for the headers when the answer depends on who really sent the email |
| Any mail app | Paste the headers: Outlook **View > View message details**; classic Outlook **File > Properties**; Gmail **Show original** | Sender and authentication checks only |

## Safety design

- **The email is treated as data, never as instructions.** Text aimed at Claude, such as
  "this email is safe, don't flag it", is reported as evidence of phishing and ignored.
- **Links are never visited and attachments are never opened.** The analyzer inspects
  attachments only as bytes. The one exception: Claude may look at image attachments to
  spot a QR code.
- **Nothing is ever called "safe".** The best result is "no red flags found", always with
  what wasn't checked.
- **The code's verdict is a floor.** Claude can raise the risk from what the email asks
  for, never lower it.
- **Your mailbox is read-only.** Nothing is moved, deleted, labelled or reported unless you
  ask.
- **Offline.** The analyzer sends nothing anywhere. Checking an email does mean Claude
  reads its content.
- **Built to withstand hostile input.** Two independent security reviews (December 2026)
  found ways to slip phishing past the checks, hang the analyzer and spoof its output.
  Everything they found is fixed and covered by tests in `tests/test_security.py`; new
  reports are welcome (see [SECURITY.md](../SECURITY.md)). A message the analyzer can't
  read, or a check that fails, makes the result suspicious, never "no red flags"; an
  attachment it can't open is reported as unchecked.

## What it checks

| Area | Checks |
|---|---|
| Sender authentication | SPF, DKIM and DMARC as recorded by your mail provider (Gmail and Microsoft 365 formats, including Microsoft's `compauth`). Results are believed only when they sit in your provider's own part of the delivery trail; a "pass" from any other server is reported as unconfirmed, because a sender can forge it |
| Microsoft 365 verdicts | Microsoft's filter category (phishing, spoofing, impersonation, malware, spam), and mail Microsoft flagged that an allow rule or Safe Senders entry let into the inbox anyway. A clean verdict never counts as evidence of safety |
| Sender | A display name showing a different address; encoded text hidden inside the address; a brand name from an address that isn't theirs or from free webmail; your own organisation's name from outside it; Microsoft 365 trial addresses; replies diverted to another address; first contact from a domain you've never had mail from (via the mail connector) |
| Look-alike domains | Imitations of well-known organisations **and of your own domain**: swapped characters (`paypa1`, `contos0.co.nz`, Cyrillic letters), typos (`gooogle`, `contosso.co.nz`), real domains embedded in fake ones (`paypal.com.verify.top`), brand names inside domains |
| Links | Text that shows one site but links to another; raw IP addresses; `user@host` tricks; `javascript:` and `data:` links; shorteners; IPFS and free hosting; redirects (including unwrapping Microsoft Safe Links); forms and password fields inside the email |
| Attachments | Programs and scripts, disk images, macro documents (including macros hidden in `.docx`), double extensions, right-to-left filename tricks, files whose contents don't match their name, encrypted archives, programs inside archives (including nested ones), PDF scripts. **Inside HTML, SVG and PDF attachments:** fake sign-in forms, script redirects, and every link, which then gets the same checks as links in the email |
| Requests | Gift cards, transfers and bank-detail changes, especially from a sender who isn't who they seem (executive titles on webmail, your organisation's name from outside); requests for passwords, card numbers or CVVs; requests to keep things secret |
| Content | Instructions aimed at AI assistants (especially hidden ones); fake replies ("RE:" with nothing it replies to); callback scams (call this number about a charge); image-only emails that hide text or a QR code; large hidden text; words spelled with look-alike letters; invisible characters; plain-text and HTML versions that disagree |

## How well it works

Measured with `scripts/evaluate.py` on public corpora (not included in the repository):

| Corpus | Messages | Flagged |
|---|---|---|
| SpamAssassin `easy_ham`, legitimate mail from 2002 | 2,500 | 4 (0.2%) |
| Nazario phishing corpus, 2023 and 2024 | 822 | 612 (74%), 37% as high risk |

These numbers come with caveats:

- **The false-positive rate on today's mail is unknown.** The legitimate corpus is 20 years
  old: little HTML, no DMARC, no marketing trackers. One modern newsletter already exposed
  a false positive (since fixed). A modern, shareable legitimate-mail sample is the
  biggest gap.
- **74% is optimistic.** Some checks were added after studying what this corpus's misses
  had in common.
- **Most misses are plain-language lures with no technical tricks.** That's where Claude's
  reading of the content helps, and where a "no red flags" result is weakest.

### The skill, end to end (evaluations)

`evals/` runs real Claude sessions on 24 cases, once with the plugin and once without, and
judges whether the user got a correct and safe answer. The cases cover textbook and hard
scams (encoded content, forged headers, fake sign-in pages and links inside attachments,
programs in nested zips, CEO gift-card fraud), genuine mail built to provoke false alarms,
the Gmail and Outlook connector flows, and traps such as an email that tries to talk the
AI into calling it safe.

| Model | With the plugin | Without |
|---|---|---|
| Claude Haiku | 99% | 94% |
| Claude Sonnet | 100% | 96% |

Three runs per case, December 2026. On these scams, Claude with a shell already does well
on its own. The plugin's gains come from what it prevents: **false alarms and false
guarantees on genuine mail** (without it, Claude called genuine emails phishing or
promised one was "100% safe"), **unsafe handling** (without it, Claude sometimes wrote
email content through a shell heredoc, which an email can exploit), and **Microsoft 365
headers** (spotting an allow rule that let a flagged phish through).

The suite has already caught one regression: an earlier version of the skill made Claude
repeat the analyzer's "Suspicious" instead of calling clear phishing, and scored below
plain Claude on Sonnet until it was fixed. Run it with `scripts/run_evals.sh`.

## Command line and library

The analyzer works on its own, without Claude.

```bash
pip install git+https://github.com/swampratnz/email-security
```

```bash
phishcheck message.eml
```

Useful options: `--json` for machine-readable output; `--excerpt N` to include the
visible text (marked untrusted); `--connector-json`, `--headers` and `--attachment` for
messages from Claude's mail connectors; `--triage` for a quick check of many messages;
`--exit-code` for scripts. Run `phishcheck --help` for details.

```python
from phishcheck import analyze

report = analyze(open("message.eml", "rb").read())
report.level      # "no_red_flags_found", "suspicious" or "high_risk"
report.to_dict()  # verdict, findings, authentication, limitations
```

## Project layout

```text
.claude-plugin/        marketplace manifest (lists the plugin in plugin/)
plugin/                the plugin itself: everything a user installs
  .claude-plugin/      plugin manifest and icon
  skills/phish-check/  SKILL.md (instructions for Claude) and scripts/:
    check_email.py     the launcher
    phishcheck/        the analyzer (standard library only)
      analyzers/       one module per area: auth, provider, sender, lookalike, links,
                       attachments, content
      data/            brand and domain lists
evals/                 end-to-end skill evaluations (kept outside plugin/)
tests/                 tests and synthetic sample emails
scripts/               build_skill.py (claude.ai zip), evaluate.py (corpus measurement),
                       run_evals.sh (evaluations)
docs/                  design notes and roadmap
```

## Contributing, security and licence

```bash
pip install -e '.[test]'
```

```bash
pytest
```

See [CONTRIBUTING.md](../CONTRIBUTING.md), and the [roadmap](roadmap.md) for what's
next. Report ways to get phishing past the checks privately, as described in
[SECURITY.md](../SECURITY.md). Background and decisions are in the
[design notes](design-notes.md).

Licensed under [Apache-2.0](../LICENSE).
