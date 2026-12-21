# Changelog

## v0.2.0 (December 2026)

First public release of **phishcheck**: a free, open-source Claude skill that checks whether an email is phishing and explains why, with evidence.

## Install

- **Claude.ai or the Claude desktop app:** download `phish-check.zip` below, then in Claude open **Settings > Capabilities**, turn on code execution, and under **Skills** choose **Upload skill**.
- **Claude Code:** `claude plugin marketplace add swampratnz/email-security`, then `claude plugin install phishcheck@email-security`.

Then ask Claude "is this email legit?" and attach, paste, or point at the email (Gmail and Microsoft 365 connectors supported). Ask "how do I use Phish Check?" for a plain-language guide.

## What's in it

- Sender authentication (SPF, DKIM, DMARC; Microsoft 365's compauth), Microsoft 365 filter verdicts including allow-rule overrides, look-alike domains (of well-known organisations and of your own domain), deceptive links, risky attachments, hidden text and instructions aimed at AI assistants.
- Fake replies ("RE:" with nothing it replies to), callback scams (call a number about a charge), image-only emails that hide a QR code, and first contact from a domain you've never had mail from (via the mail connector).
- Looks inside HTML, SVG and PDF attachments (fake sign-in pages, script redirects, links) and inside nested archives.
- Business-email-compromise cues: executive titles on webmail, gift-card, transfer and bank-change requests, secrecy, and requests for passwords or card details.
- Reads `.eml`, Outlook `.msg`, pasted headers, and Claude's Gmail and Microsoft 365 connector output; quick inbox scans.
- Never visits links or opens attachments (Claude may look at image attachments for QR codes); never calls an email "safe"; the analyzer's verdict is a floor Claude can raise but not lower.
- Hardened after two independent security reviews: every finding fixed and covered by regression tests. Authentication results that can't be tied to your own mail provider are reported as unconfirmed rather than believed.
- An end-to-end evaluation suite (`evals/`): 24 cases run as real Claude sessions with and without the plugin. With the plugin: 99% on Haiku and 100% on Sonnet (94% and 96% without).

## Known limits

- The false-positive rate on modern mail hasn't been measured yet (0.2% on a 2002 corpus); 74% detection (37% rated high risk) on a 2023–24 phishing corpus is an in-sample figure.
- No network checks (domain age, reputation) yet.
- The claude.ai upload is built and tested to run, but this is the first release: please report any problems.

See the [README](README.md) and [roadmap](docs/roadmap.md).
