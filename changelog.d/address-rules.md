section: Added

- **Two new code rules for JavaScript and TypeScript.** `ssrf` (high): the server
  fetches an address a visitor chooses. `open-redirect` (medium): the server sends
  the visitor on to an address from the request. Both look at who chooses the host,
  so `https://api.example.com/${id}` is fine. A check that can stop
  the request lowers the finding one level. Only a redirect behind your own origin
  becomes a note. Your next scan can show new findings and exit 1.
- **The same two rules in Python, and one for file paths.** Flask, FastAPI and Django:
  an address (`ssrf`, `open-redirect`) or a file (`path-traversal`) that a visitor
  chooses, such as `send_file(request.args["name"])` or an upload saved under its own
  file name.
- **`penthera verify` checks more classes.** An AI finding about SQL injection, path
  traversal, server-side request forgery, open redirects or unsafe deserialization is
  now compared with the rule for it. A note about a checked value confirms nothing.
