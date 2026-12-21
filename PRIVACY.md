# Privacy

phishcheck is a free, open-source skill. It has no servers, no accounts and no
analytics. This page describes everything it reads, writes, sends and stores.

## What it reads

- **Only the email you ask about.** You attach or paste it, or ask Claude to fetch it
  through a Gmail or Microsoft 365 connector you have turned on.
- **For an inbox scan**, the sender, subject and short preview of up to 25 recent
  messages, then the full content of the few that need a closer look.
- **With a connector, earlier mail from the same sender's domain**, to tell whether this
  is a first contact. Claude searches for up to six such messages and sees their senders,
  subjects and previews in the search results; only the count is passed to the analyzer.
- **Image attachments**, if you ask about an email that may hide a QR code. Claude looks
  at the image; nothing else is done with it.

## What it runs and writes

- **A Python analyzer included in the plugin**, on your machine or in Claude's code
  environment. It uses only the Python standard library.
- **Temporary files** holding the email (and any attachment you asked to have checked),
  in a temporary folder, so the analyzer can read them. Claude deletes the folder when
  the check is done. An email you attached is checked where it is, without a copy.

## What it sends

- **The analyzer sends nothing anywhere.** It makes no network connections: it never
  visits links, looks up domains or uploads files.
- **Claude reads the email's content** to explain the result, as with anything you give
  Claude. That is covered by Anthropic's own privacy policy for your Claude account,
  not by this plugin.

## What it changes

- **Nothing in your mailbox** unless you explicitly ask (for example, to report a
  message as phishing), and Claude confirms with you first.

## What it stores

- **Nothing.** There is no database, log or history.

## Who it's for

General use. It is not directed at children.

## Questions

Open an issue at <https://github.com/swampratnz/email-security/issues>. Report security
problems privately as described in [SECURITY.md](SECURITY.md).
