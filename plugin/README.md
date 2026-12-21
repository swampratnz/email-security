# Phish Check

A free, open-source Claude plugin that checks whether an email is phishing and explains
why, with evidence. Ask Claude "is this email a scam?" and attach, paste or point to the
email. Ask "how do I use Phish Check?" for a plain-language guide.

- The skill: `skills/phish-check/SKILL.md` (instructions for Claude).
- The checks: `skills/phish-check/scripts/phishcheck/`, a Python program that uses only
  the standard library, runs offline, never visits links and never opens attachments.

Install in Claude Code:

```text
/plugin install phishcheck --marketplace swampratnz/email-security
```

Privacy notice, technical details, tests and source: <https://github.com/swampratnz/email-security>

Licensed under Apache-2.0 (see `LICENSE`).
