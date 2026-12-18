# Security policy

phishcheck exists to resist people who are actively trying to fool it, so a way to get a
phishing email past it is a security issue, not just a bug.

## Please report privately

- A technique that makes a clearly malicious email come out as "no red flags found".
- Text in an email that changes the verdict, or that changes what an AI assistant does
  with the report (prompt injection).
- Input that crashes the analyzer, hangs it, or makes it read or write files.
- Anything that makes the tool fetch a URL, open an attachment or send data anywhere.

Use GitHub's **private vulnerability reporting** on this repository (Security tab, then
"Report a vulnerability"). Please don't open a public issue or include real people's email.
Synthetic or redacted samples are ideal.

We aim to acknowledge reports within a week.

## Out of scope

- Missing a phishing email that uses no technical tricks at all. That is a known limitation
  (see the README). Reports with samples are still welcome as ordinary issues.
- False positives. Please open a normal issue.
