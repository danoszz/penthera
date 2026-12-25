section: Added

- **Two new code rules for JavaScript and TypeScript.** `ssrf` (high): the server
  fetches an address a visitor chooses. `open-redirect` (medium): the server sends
  the visitor on to an address from the request. Both look at who chooses the host,
  so `https://api.example.com/${id}` is fine. A check on the address lowers the
  finding or turns it into a note, and it is never dropped. Your next scan can show
  new findings and exit 1.
