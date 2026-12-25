section: Added

- **Two new code rules for JavaScript and TypeScript.** `ssrf` (high): the server
  fetches an address a visitor chooses. `open-redirect` (medium): the server sends
  the visitor on to an address from the request. Both look at who chooses the host,
  so `https://api.example.com/${id}` is fine. A check on the address lowers the
  finding, and only two forms that can be read whole turn it into a note. Your next
  scan can show new findings and exit 1.
- **`penthera verify` checks more classes.** An AI finding about SQL injection, path
  traversal, server-side request forgery, open redirects or unsafe deserialization is
  now compared with the rule for it. A note about a checked value confirms nothing.
