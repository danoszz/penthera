---
title: "Is my app ready for post-quantum crypto?"
sidebarTitle: "Post-quantum readiness"
description: "Penthera reads which TLS key exchange your site picks and lists the classical public-key crypto in your code."
---

> **Starter.** For "is my app ready for post-quantum crypto?"

Penthera answers two parts of this question. On your live site, it reads which
key exchange the server picks in one ordinary TLS handshake. In your code, it
lists the public-key crypto that a large quantum computer could break later,
and the crypto that is already weak today.

```bash
npx penthera https://your-site.example
npx penthera --repo .
```

Scan only your own site, or a site you are authorized to test.

## Why it matters now

A large quantum computer could break RSA and elliptic-curve crypto. None can
today. The risk now is "harvest now, decrypt later": someone records your
encrypted traffic today and decrypts it once such a computer exists. So the
key exchange matters first. Signatures matter later, because a forged
signature needs the quantum computer at the time of the attack.

The standards are final:

- **ML-KEM**, the post-quantum key exchange, is NIST
  [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) (August 2024).
- **X25519MLKEM768** is the hybrid TLS 1.3 group that browsers use: X25519 and
  ML-KEM-768 together, so the connection holds if either one holds.
  [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) (August 2026)
  defines it, codepoint 0x11EC.
- **NIST [IR 8547](https://csrc.nist.gov/pubs/ir/8547/final)** (October 2026)
  deprecates quantum-vulnerable public-key crypto after 2030 and disallows it
  after 2035.
On 2 December 2026, NSA's press release
["NSA Advises Immediate Transition to Post-Quantum Cryptography to Protect National Security Systems"](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)
told the owners, operators and vendors of US national security systems to
speed up their move to post-quantum crypto now. It notes that adversaries
already collect encrypted data to decrypt later. Its first step is an
inventory of your cryptographic dependencies, then a risk assessment, then
triage. It asks those systems to prioritize NSA's CNSA 2.0 algorithms.

That release is written for national security systems, not for a small SaaS
or shop. Penthera applies its first step, the inventory, to your app: the key
exchange your site picks and the public-key crypto in your code. Penthera does
not check CNSA 2.0 compliance. A site that negotiates X25519MLKEM768 is
post-quantum ready for its visitors' traffic; that is not a claim of CNSA 2.0
compliance.

## Your live site

Penthera's TLS check offers what a current browser offers: X25519MLKEM768
first, then X25519, P-256, P-384 and the rest. It reads which group the server
picked. No second connection, no extra request.

| What you see | What it means |
|---|---|
| `Key exch.  X25519MLKEM768 (post-quantum hybrid)` | The server picked the hybrid. Nothing to do. |
| `Not quantum-ready yet: TLS key exchange is classical`, low | The server picked a classical group, or speaks only TLS 1.2. Safe today. Plan the move. |
| `Key exch.  not checked: ...` | This Node.js cannot tell. That is not a fail. |

The fix is usually small. Vercel and Cloudflare already negotiate
X25519MLKEM768 with current browsers. If your host does not, put the site
behind a CDN that does, or upgrade the server's TLS library: OpenSSL 3.5 or
later, BoringSSL, or Go 1.24 or later. If your config pins a list of groups
(`ssl_ecdh_curve`, `ecdhCurve`, `CurvePreferences`), add X25519MLKEM768 first
or remove the pin.

To check it yourself, with OpenSSL 3.5 or later:

```bash
openssl s_client -connect your-site.example:443 -groups X25519MLKEM768 </dev/null
```

The live check on penthera.org shows the same result as a note. It does not
change the score. The supplier check reports it too, and it does not change a
supplier's score either.

## Your code

`--repo` takes a small crypto inventory. Each finding names the file and line.

| Rule | Severity | What it flags |
|---|---|---|
| `crypto-rsa-short-key` | medium | An RSA or DSA key under 2048 bits. Weak today. |
| `crypto-weak-signature-hash` | medium | SHA-1 or MD5 in a signature. Collisions are practical today. |
| `crypto-classical-kex` | low | ECDH, X25519, DH or RSA encryption in your own code. |
| `crypto-classical-tls-groups` | low | A pinned TLS group list without a post-quantum hybrid. |

Severity stays low for the quantum risk, because nothing is broken today. It is
medium only where the crypto is weak now. No rule here is high or critical, so
no finding of these four sets exit 1. A file the inventory cannot read is named
and the scan ends incomplete (exit 2), as with every other repo check: a file
over the size cap (4 MiB for JavaScript, 16 MiB for the rest), or a link that
points out of the project, such as `openssl.cnf` linked to `/etc/ssl`.

It reads JavaScript and TypeScript, Go and Python, and server config for
nginx, Apache, Caddy, HAProxy and OpenSSL. In Go and Python it reads key sizes,
pinned TLS groups and the common key-exchange calls; in JavaScript also
signatures.

## Limits

- **One handshake, one answer.** The live check reads the group the server
  picked for Penthera's offer. A server behind several load balancers may answer
  differently on another connection.
- **Old Node.js says "not checked".** Reading the group needs OpenSSL 3.5:
  Node.js 22.20 or later, 24.5 or later, or 26. On an older runtime Penthera
  cannot offer the hybrid, so a classical answer says nothing about your server.
  TLS 1.2 is still reported, because it has no post-quantum key exchange at all,
  unless Node.js itself was held to TLS 1.2 (`--tls-max-v1.2`). A runtime that
  accepts any group name, so Penthera cannot tell what it offered, also says
  "not checked".
- **Node.js does not name the hybrid.** It describes classical groups by name
  and leaves a post-quantum group blank. Penthera offers exactly one
  post-quantum group, so a blank answer under TLS 1.3 can only be
  X25519MLKEM768. A future Node.js that names the group is read by its name.
- **The certificate is not checked for post-quantum signatures.** No public
  certificate authority issues them yet.
- **Values from variables are not followed.** `modulusLength: BITS`,
  `createSign(algorithm)` or `ecdhCurve: process.env.GROUPS` are not read.
  Comments do not count. In JavaScript and TypeScript, words inside strings do
  not count either; in Go and Python they can. In JSX, an apostrophe in text
  (`<p>Don't</p>`) hides the code after it on that line. Python signatures,
  Java, Rust, PHP and Ruby are not read. Tests, fixtures and dependencies are
  skipped.
- **Your own code only.** A library that does key exchange inside
  `node_modules` is not listed. TLS from your host and your HTTP client is
  covered by the live check, not by this inventory.
- **A hybrid in your code still shows.** If your code already pairs X25519 with
  ML-KEM, `crypto-classical-kex` still names the X25519 part. Accept it in your
  baseline.

Penthera never calls a site or a codebase "quantum-safe". It says which
post-quantum key exchange it saw, and which classical crypto it found.
