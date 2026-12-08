section: Detection
docs: none, explain_finding learns the four new crypto rule ids; the MCP tools and their inputs are unchanged (docs/post-quantum.md covers the rules)

- **Post-quantum readiness, on your site and in your code.** The TLS check in
  `penthera <url>` and the penthera.org live check now offer what a current
  browser offers, X25519MLKEM768 first, and read which key exchange the server
  picks in that same handshake. A hybrid passes; a classical group or TLS 1.2
  is a low "not quantum-ready yet" note with the fix (most hosts, Vercel and
  Cloudflare among them, already offer it). On Node.js without OpenSSL 3.5
  (before 22.20 or 24.5) it says "not checked", never "not ready". The live
  check shows it as a note that does not move the score, and the supplier
  check leaves it out of a supplier's score.
- **A crypto inventory in `--repo`.** Four rules: RSA or DSA keys under 2048
  bits and SHA-1 or MD5 signatures (medium, weak today), and classical key
  exchange or RSA encryption in your own code and TLS group lists pinned
  without a post-quantum hybrid (low, "harvest now, decrypt later"). JavaScript
  and TypeScript, Go, Python, and nginx, Apache, Caddy, HAProxy and OpenSSL
  config. Config files are new to `--repo`, so one it cannot read (over
  16 MiB, or a link out of the project) now ends the scan incomplete (exit 2),
  as any unread file does. The limits are in
  [docs/post-quantum.md](../docs/post-quantum.md).
- **The TLS check no longer turns certificate validation off.** It connects
  with Node.js's normal validation and reads the certificate, protocol, cipher
  and key exchange from the handshake before Node.js closes a connection with
  a bad certificate. The output is the same as before for valid, expired,
  self-signed, wrong-name and untrusted certificates.
