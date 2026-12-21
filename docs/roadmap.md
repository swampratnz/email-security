# Roadmap: how phishcheck could be improved

Ranked by value for the goal: **a plugin or skill anyone can install on Claude that
gives trustworthy answers.** Effort: S = hours, M = a day or two, L = a week or more.
Each item says why it matters, with the evidence behind it where there is some.

## 1. Know how often it's wrong (trust)

| # | Improvement | Why | Effort |
|---|---|---|---|
| 1.1 | **A modern legitimate-mail test set** | The only false-positive figure (0.1%) is from 2002 mail. The one modern newsletter checked exposed a false positive. Ideas: public newsletter archives that publish full source; synthetic mail generated from real templates of common senders (banks, couriers, SaaS); volunteers running `scripts/evaluate.py` locally and sharing only finding IDs, never content | M |
| 1.3 | **Adversarial test set** | Research shows AI phishing detectors break on reworded, non-English and injected mail. Build variants of known phish (rewording, translation, fake auth headers, HTML/plain-text splits) and require the verdict never drops | M |
| 1.4 | **Out-of-sample detection rate** | 73% was measured on the same corpus used to tune checks. Hold out a newer phishing set (e.g. 2025) before publishing a number | S |

## 2. Catch more phishing (detection)

| # | Improvement | Why | Effort |
|---|---|---|---|
| 2.4 | **Look inside HTML and PDF attachments** | Many phish now hide the login form or link in an attached HTML or PDF. Run the existing link and form checks on HTML attachments; extract links from PDFs | M |
| 2.6 | **Opt-in domain age and reputation** | A domain registered last week is a strong signal. RDAP is free; Safe Browsing (non-commercial) and URLhaus need the user's own key. Must stay opt-in, send no full URLs, and degrade cleanly where the sandbox has no network | M |
| 2.7 | **Full Public Suffix List and Unicode confusables table** | Both are approximated by small built-in lists. Bundle snapshots as data files, refreshed by a scheduled workflow | S |
| 2.8 | **Bigger, community-maintained brand list** | Look-alike detection only knows ~47 organisations. Country packs (banks, couriers, tax and transport agencies) are an easy way for others to contribute | S, ongoing |
| 2.9 | **RTF bodies in `.msg` files** | Some Outlook messages store the body only as compressed RTF, which isn't read yet | M |

## 3. Cost, speed and exposure

| # | Improvement | Why | Effort |
|---|---|---|---|
| 3.1 | **Measure the token cost per check** | Through a connector, Claude copies the email into a file: thousands of tokens for long HTML. Measure it, then decide whether 3.2 is needed | S |
| 3.2 | **Optional local MCP server** (Microsoft Graph first) | The server would fetch and analyse the email itself, so Claude sees only findings: far fewer tokens and much less exposure to prompt injection. Cheap for Microsoft 365 (free publisher verification). For Gmail it's only practical for personal use, because public Gmail apps need Google's paid annual security assessment | L |
| 3.3 | **Shorter skill instructions** | The skill costs about 2,900 tokens each time it's used. Move rarely needed parts (per-app header steps) into a reference file Claude reads only when needed | S |

## 4. Using it

| # | Improvement | Why | Effort |
|---|---|---|---|
| 4.1 | **Report it in one step** | After a high-risk verdict, offer to report or move the message (with confirmation), using the connector actions that exist | S |
| 4.2 | **Breach awareness** | The project started from data breaches. Telling users "your address was in breach X, so expect phishing that mentions Y" turns a check into advice. The Have I Been Pwned API is paid; the password check is free | M |
| 4.3 | **Outlook add-in for organisations** | An admin can deploy a "Check this email" button to everyone in Outlook. A separate product, only if organisations ask | L |

## 5. Project hygiene

| # | Improvement | Why | Effort |
|---|---|---|---|
| 5.1 | **A `main` branch as the default, and tagged releases with a changelog** | The default branch is a working branch name; releases make the claude.ai download link stable | S |
| 5.2 | **Continuous fuzzing of the parsers** | The `.msg` reader and MIME handling face attacker-written input. The test suite already fuzzes; a coverage-guided fuzzer would find deeper cases | M |
| 5.3 | **Attest release artifacts** | The release zip is what people install; make its provenance checkable (workflow actions are already pinned to commit hashes) | S |
| 5.5 | **Stronger trust for authentication results** | Results are now trusted only when a `Received` header above them names the same server. A sender who forges both, sent to a server that adds no results of its own, can still pass; users can close that with `--trust-authserv` for their provider. Ship per-provider defaults | S |
| 5.4 | **Submit to the Anthropic plugin directory** | Discoverability, once 1.1 to 1.3 give it numbers worth standing behind | S |

## Done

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

## Suggested order

1. **Trust before promotion:** harder eval cases and 1.3, then 1.1 and 1.4, then publish
   the numbers.
2. **Then** 2.4 and 2.6, and decide on 3.2 using the measurement from 3.1.
