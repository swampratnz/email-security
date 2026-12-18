# Changelog

## v0.2.0 (December 2026)

First public release of **phishcheck**: a free, open-source Claude skill that checks whether an email is phishing and explains why, with evidence.

## Install

- **Claude.ai or the Claude desktop app:** download `phish-check.zip` below, then in Claude open **Settings > Capabilities**, turn on code execution, and under **Skills** choose **Upload skill**.
- **Claude Code:** `claude plugin marketplace add swampratnz/email-security`, then `claude plugin install phishcheck@email-security`.

Then ask Claude "is this email legit?" and attach, paste, or point at the email (Gmail and Microsoft 365 connectors supported).

## What's in it

- Sender authentication (SPF, DKIM, DMARC; Microsoft 365's compauth), Microsoft 365 filter verdicts including allow-rule overrides, look-alike domains, deceptive links, risky attachments, hidden text and instructions aimed at AI assistants.
- Reads `.eml`, Outlook `.msg`, pasted headers, and Claude's Gmail and Microsoft 365 connector output; quick inbox scans.
- Never visits links or opens attachments; never calls an email "safe"; the analyzer's verdict is a floor Claude can raise but not lower.
- Hardened after an independent security review: every finding fixed and covered by regression tests.

## Known limits

- The false-positive rate on modern mail hasn't been measured yet (0.2% on a 2002 corpus); 73% detection on a 2023–24 phishing corpus is an in-sample figure.
- No network checks (domain age, reputation) yet.
- The claude.ai upload is built and tested to run, but this is the first release: please report any problems.

See the [README](README.md) and [roadmap](docs/roadmap.md).
