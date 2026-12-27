section: Site

- **The live check holds up against a hostile page.** Our rules now get two
  seconds for a page, and a server that answers one byte at a time is cut off.
- **A redirect no longer gets around an opt-out.** If an address leads to another
  site, that site's `robots.txt` is read first, and the check counts against its
  hourly limit too.
- **Copied commands quote the address.** An address can hold characters that a
  terminal would run, so every "verify" command now puts it in quotes when needed.
- **Another website can't spend your checks.** The live check refuses a request
  that a browser sent from a different site.
- **The beta list has a limit.** It closes at 50,000 entries, so robots can't
  fill it without end.
