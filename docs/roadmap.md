# Roadmap: how phishcheck could be improved

Ranked by value for the goal: **a plugin or skill anyone can install on Claude that
gives trustworthy answers.** Effort: S = hours, M = a day or two, L = a week or more.
Each item says why it matters, with the evidence behind it where there is some.

## 1. Know how often it's wrong (trust)

| # | Improvement | Why | Effort |
|---|---|---|---|
| 1.1 | **A modern legitimate-mail test set** | The only false-positive figure (0.2%) is from 2002 mail. The one modern newsletter checked exposed a false positive. Ideas: public newsletter archives that publish full source; synthetic mail generated from real templates of common senders (banks, couriers, SaaS); volunteers running `scripts/evaluate.py` locally and sharing only finding IDs, never content | M |
| 1.3 | **Adversarial test set** | Research shows AI phishing detectors break on reworded, non-English and injected mail. Build variants of known phish (rewording, translation, fake auth headers, HTML/plain-text splits) and require the verdict never drops | M |
| 1.4 | **Out-of-sample detection rate** | 74% was measured on the same corpus used to tune checks. Hold out a newer phishing set (e.g. 2025) before publishing a number | S |

## 2. Catch more phishing (detection)

| # | Improvement | Why | Effort |
|---|---|---|---|
| 2.6 | **Opt-in domain age (demoted)** | Claude's code sandbox may block the network, and "sends nothing anywhere" is a selling point. If done: RDAP only, opt-in, clearly labelled. Original note: a domain registered last week is a strong signal. RDAP is free; Safe Browsing (non-commercial) and URLhaus need the user's own key. Must stay opt-in, send no full URLs, and degrade cleanly where the sandbox has no network | M |
| 2.7 | **Full Public Suffix List and Unicode confusables table** | Both are approximated by small built-in lists. Bundle snapshots as data files, refreshed by a scheduled workflow | S |
| 2.10 | **"Your important domains"** | Let a user or admin list their bank, payroll provider and suppliers, so look-alikes of those are caught and supplier bank-change scams are covered | S |
| 2.8 | **Bigger, community-maintained brand list** | Look-alike detection only knows ~47 organisations. Country packs (banks, couriers, tax and transport agencies) are an easy way for others to contribute | S, ongoing |
| 2.9 | **RTF bodies in `.msg` files** | Some Outlook messages store the body only as compressed RTF, which isn't read yet | M |

## 3. Cost, speed and exposure

| # | Improvement | Why | Effort |
|---|---|---|---|
| 3.1 | **Measure the token cost per check** | Through a connector, Claude copies the email into a file: thousands of tokens for long HTML. Measure it, then decide whether 3.2 is needed | S |
| 3.4 | **Claude sometimes skips the analyzer on connector input** | Evals: 4 or 5 of 57 plugin runs answered from reading alone, all in connector or pasted-email cases (where Claude must save the email first). Answers were still right, but the evidence wasn't used | S |
| 3.3 | **Shorter skill instructions** | The skill costs about 2,900 tokens each time it's used. Move rarely needed parts (per-app header steps) into a reference file Claude reads only when needed | S |

## 4. Using it

| # | Improvement | Why | Effort |
|---|---|---|---|
| 4.4 | **Report a miss or false alarm** | When the user disagrees with a verdict, Claude drafts a GitHub issue with finding IDs, the verdict and the domains, never the body. Feeds 1.1 without anyone sharing mail | M |
| 4.1 | **Report it in one step** | After a high-risk verdict, offer to report or move the message (with confirmation), using the connector actions that exist | S |

## 5. Project hygiene

| # | Improvement | Why | Effort |
|---|---|---|---|
| 5.2 | **Continuous fuzzing of the parsers** | The `.msg` reader and MIME handling face attacker-written input. The test suite already fuzzes; a coverage-guided fuzzer would find deeper cases | M |
| 5.3 | **Attest release artifacts** | The release zip is what people install; make its provenance checkable (workflow actions are already pinned to commit hashes) | S |
| 5.4 | **Submit to the Anthropic plugin directory** | Discoverability. Preparation is done (listing fields, privacy page, no binaries in the package); submitting is a step for the repository owner give it numbers worth standing behind | S |

## Done

- **Second, independent review (December 2026).** A cold security review and a separate
  improvements review. Fixed: forged authentication results believed when paired with a
  forged Received header (results are now tied to the recipient's provider and a "pass"
  from an unknown server is reported as unconfirmed); programs in nested zips and in zips
  named `.docx`; unreadable archives under-reported; Gmail header copies cut before
  From; sender text in report fields not labelled untrusted; file paths on the command
  line (`--input-list`); no size cap on attachment files.
- **Look inside HTML, SVG and PDF attachments** (was 2.4): sign-in forms, script redirects
  and links, which get the normal link checks.
- **Business-email-compromise and credential cues:** executive titles on webmail, money
  and bank-change requests, secrecy, requests for passwords or card details, and the
  combination of a suspect sender with a money request.
- **Verdict calibration:** a serious finding backed by an independent one is high risk.
  High-risk phishing in the corpus rose from 24% to 37% with false positives unchanged.
- **`main` is the default branch** (was 5.1).

- **Sender history** (was 2.1): the skill counts earlier mail from the sender's domain
  through the connector and passes it in (`--sender-history`); a first contact is flagged.
- **Look-alikes of your own domain** (was 2.2): the recipient's domain is protected like a
  brand, with stricter rules so ordinary-word domains don't misfire. Frequent
  correspondents' domains aren't covered yet.
- **Fake replies** (was 2.3): "RE:" with no reply headers, when real headers are
  available. Mailing-list mail and Outlook thread markers count as reply evidence.
- **QR codes and callback scams** (was 2.5): image-only emails and phone-a-number-about-a-
  charge lures are detected; the skill tells Claude to look at images for QR codes.

- **Skill evaluation suite** (was 1.2): 11 cases in `evals/`, run with and without the
  plugin. December 2026 results: 100% with the plugin on Haiku and Sonnet, against 96%
  and 94% without. The gains were on genuine mail and Microsoft 365 headers. **Next:
  harder cases** (subtle lures with no technical tells, connector-based flows with mocked
  Gmail and Outlook tools, longer real-world emails) and an Opus run, because on
  textbook scams Claude already does well without the plugin.

The detection checks above raised detection on the phishing corpus from 73.1% to 74.3%, with no
change in false positives (0.2%). A first version of the fake-reply check flagged 1.2%
of legitimate mail; refining it to recognise mailing lists and Outlook threading fixed
that.

## Dropped

- **Local MCP server** (was 3.2): contradicts "anyone can install"; public Gmail apps need
  a paid annual security assessment; the token saving is unmeasured (3.1 first).
- **Breach awareness** (was 4.2) and **Outlook add-in** (was 4.3): separate products, and
  the breach API is a paid, off-mission dependency.

## Suggested order

1. **3.4** (make sure the analyzer always runs on connector input) and **1.4** (an
   out-of-sample detection number), before the directory listing quotes figures.
2. **Submit to the directory (5.4).** The README's caveats are candid; don't wait months
   for a perfect false-positive corpus.
3. **1.1 via 4.4** (misses and false alarms reported without sharing mail), **2.10** and
   **2.8**, then **3.1** to see whether the token cost needs more work.
4. **4.1** only with explicit confirmation for every action: it would be the first write
   to the user's mailbox.
