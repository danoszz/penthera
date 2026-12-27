/**
 * Remediation knowledge base + action-plan builder.
 *
 * Turns raw findings into a prioritised, owner-actionable plan: what to do, why
 * it matters, how to fix it, rough effort, and whether it's a code change or an
 * owner action (rotate a secret, renew a cert, change DNS) that a tool must not
 * do for you. This is the structured data the report renders and that the Agent
 * Skill uses to draft questionnaire answers and remediation documents.
 */
import { referenceKeysFor, SOURCES } from "../references.js";

// Each rule matches a finding and yields remediation guidance. First match wins,
// so order specific rules (by title) before broad ones (by category).
const RULES = [
  {
    id: "framework-advisory",
    match: (f) => f.templateId === "framework-advisory",
    action: "Upgrade the framework to a fixed version",
    why: "The installed Next.js or React Server Components version is in a published advisory's range: CVE-2025-55182 lets a request run code on the server, CVE-2025-29927 lets a request skip the middleware. Both are known and scanned for.",
    fix: "Upgrade the named package to the fixed version the finding gives (the lowest patched release of your minor, or later), commit the updated lockfile, deploy, then re-scan. If you cannot upgrade yet, Next.js documents a header filter for CVE-2025-29927 at the proxy; CVE-2025-55182 has no workaround.",
    effort: "quick",
    ownerAction: false,
  },
  {
    id: "public-env-secret",
    match: (f) => f.templateId === "public-env-secret",
    action: "Take the secret out of the browser bundle and rotate it",
    why: "A variable with a public prefix (NEXT_PUBLIC_, VITE_, EXPO_PUBLIC_, ...) is inlined into the client JavaScript at build time. Anyone who opens the site can read it, whatever the value is now.",
    fix: "Rename the variable without the prefix and read it only in server code (route handlers, Server Actions, server components). Rotate the value at the provider if the site was ever deployed with it. If the value is meant for the browser (a publishable or anon key), name it so.",
    effort: "quick",
    ownerAction: true, // the rotation
  },
  {
    id: "server-action-no-auth",
    match: (f) => f.templateId === "server-action-no-auth",
    action: "Check the caller at the top of every Server Action that writes",
    why: "A Server Action is a public POST endpoint: the client bundle carries its id, and anyone can call it with any arguments, whether or not they could see the page that uses it. Without a session check, a write in it is open to everyone.",
    fix: "Read the session first (`const session = await auth(); if (!session) throw new Error(\"Unauthorized\")`), check that the caller owns the record it changes, and validate the arguments. A wrapper such as next-safe-action's authActionClient makes the check hard to forget. Then re-scan.",
    effort: "moderate",
    ownerAction: false,
  },
  {
    id: "webhook-signature-missing",
    match: (f) => f.templateId === "webhook-signature-missing",
    action: "Verify the webhook's signature before acting on it",
    why: "A webhook URL is public. Without a signature check, anyone who finds it can post a fake event (a paid checkout, a new subscription) and the handler writes it as real.",
    fix: "For Stripe, build the event with `stripe.webhooks.constructEvent(rawBody, signatureHeader, process.env.STRIPE_WEBHOOK_SECRET)` on the raw body (`await req.text()` in a route handler, `express.raw()` in Express). For other providers, use their SDK's verify call, or compare an HMAC of the raw body with `crypto.timingSafeEqual`. Reject the request when it fails. Then re-scan.",
    effort: "quick",
    ownerAction: false,
  },
  {
    id: "jwt-decode-unverified",
    match: (f) => f.templateId === "jwt-decode-unverified",
    action: "Verify the token instead of only decoding it",
    why: "jwt.decode, decodeJwt and jwtDecode read the payload without checking the signature. Anyone can write a token that claims any user or role, and it decodes the same.",
    fix: "Use `jwt.verify(token, secret, { algorithms: [\"HS256\"] })` (jsonwebtoken) or `await jwtVerify(token, key)` (jose) and read claims from its result. Keep decode only for a header such as `kid` before the verify. Then re-scan.",
    effort: "quick",
    ownerAction: false,
  },
  {
    id: "secret-compare-not-constant-time",
    match: (f) => f.templateId === "secret-compare-not-constant-time",
    action: "Compare secrets with crypto.timingSafeEqual",
    why: "=== stops at the first different character, so the response time tells an attacker how much of a guessed key or signature was right. Over many requests that leaks it one character at a time.",
    fix: "Turn both sides into buffers of equal length and compare with `crypto.timingSafeEqual(a, b)`, after checking `a.length === b.length`. Hashing both sides with SHA-256 first makes the lengths equal. Then re-scan.",
    effort: "quick",
    ownerAction: false,
  },
  {
    id: "reset-token-no-expiry",
    match: (f) => f.templateId === "reset-token-no-expiry",
    action: "Give password-reset tokens an expiry and check it",
    why: "A reset token that never expires is a password for whoever finds the old email, a log line or a browser history entry.",
    fix: "Store an expiry next to the token (30 to 60 minutes), filter on it in the lookup (`expiresAt: { gt: new Date() }`), and delete the token once it is used. Then re-scan.",
    effort: "moderate",
    ownerAction: false,
  },
  {
    id: "client-trusted-value",
    match: (f) => f.templateId === "client-trusted-value",
    action: "Take prices, roles and plans from the server, never from the request",
    why: "The client chooses everything in the request body. An amount sent to Stripe as it came lets anyone pay one cent; a role, plan or credit balance written to the user record lets anyone upgrade themselves.",
    fix: "Look prices up on the server (a Stripe Price id from your own catalogue, or the product record), write only the fields you pick (`data: { name: body.name }`), and set roles, plans and credits only from server-side state: an admin check, or a payment webhook that verified its signature. Then re-scan.",
    effort: "moderate",
    ownerAction: false,
  },
  {
    id: "next-middleware-no-auth",
    match: (f) => f.templateId === "next-middleware-no-auth",
    action: "Check the session in the middleware that guards protected pages",
    why: "The middleware or proxy runs on paths such as /admin or /dashboard but checks no session, so nothing in it keeps a visitor out. If the pages count on it, anyone can open them.",
    fix: "Read and verify the session cookie (or call your auth library's helper: `auth()`, `clerkMiddleware()`, `updateSession()`) and redirect to the login page when it is missing. Check the session again in each page, route handler and Server Action: middleware is a first check, not the only one. Then re-scan.",
    effort: "moderate",
    ownerAction: false,
  },
  {
    id: "xml-external-entities",
    match: (f) => f.templateId === "xml-external-entities",
    action: "Turn off external entities in the XML parser",
    why: "A parser that loads external entities follows a DOCTYPE in the document: an uploaded or posted XML file can make the server read local files, such as /etc/passwd or a .env, or call internal addresses (XXE, CWE-611).",
    fix: "Java: `factory.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true)` on every DocumentBuilderFactory and SAXParserFactory. Python: `etree.XMLParser(resolve_entities=False, no_network=True)`, or parse untrusted XML with defusedxml. libxmljs: remove `noent: true`. xml.sax: leave the external-entities features off. Then re-scan.",
    effort: "quick",
    ownerAction: false,
  },
  {
    id: "credential-in-url",
    match: (f) => f.templateId === "credential-in-url",
    action: "Move passwords and secrets out of the query string",
    why: "A URL is kept in browser history, server and proxy logs and analytics, and goes to other sites in the Referer header. A password or API key read from it has leaked to all of those (CWE-598).",
    fix: "Read passwords from a POST body and secrets from a header (`Authorization: Bearer …`, or a custom header for webhooks and cron jobs). Rotate any key that was ever sent in a URL. Then re-scan.",
    effort: "quick",
    ownerAction: false,
  },
  {
    id: "password-encrypted-not-hashed",
    match: (f) => f.templateId === "password-encrypted-not-hashed",
    action: "Hash passwords instead of encrypting them",
    why: "An encrypted password turns back into the password with the key, and the key lives next to the data. One leak exposes every user's password, and people reuse them (CWE-257).",
    fix: "Store a slow, salted hash (argon2id, scrypt or bcrypt) and check logins with the library's verify function. Never decrypt a password. Rehash each stored one at its next successful login, then drop the encrypted column. Then re-scan.",
    effort: "moderate",
    ownerAction: false,
  },
  {
    id: "session-cookie-insecure",
    match: (f) => f.templateId === "session-cookie-insecure",
    action: "Turn Secure and HttpOnly back on for the session cookie",
    why: "Without Secure the session cookie also travels over plain HTTP, where anyone on the network can read it and take over the session; without HttpOnly any script on the page can read it (CWE-614, CWE-1004).",
    fix: "Set `secure: true` (or `secure: process.env.NODE_ENV === \"production\"`), keep `httpOnly: true` and set `sameSite: \"lax\"` in the session library's cookie options. Behind a proxy, express-session also needs `app.set(\"trust proxy\", 1)`. Remove `useSecureCookies: false`. Then re-scan.",
    effort: "quick",
    ownerAction: false,
  },
  {
    id: "oauth-callback-no-state",
    match: (f) => f.templateId === "oauth-callback-no-state",
    action: "Check the OAuth state before exchanging the code",
    why: "A callback that takes any `code` lets an attacker send a victim a link with the attacker's own code, logging the victim into the attacker's account or linking the wrong identity (login CSRF, CWE-352).",
    fix: "Store a random `state` in an HttpOnly cookie before redirecting to the provider, compare it with the `state` in the callback URL and stop when they differ. Add PKCE (`code_verifier`), or let an auth library run the flow. Then re-scan.",
    effort: "moderate",
    ownerAction: false,
  },
  {
    id: "email-spf",
    match: (f) => f.category === "email-auth" && /SPF/i.test(f.title),
    action: "Publish (or tighten) an SPF record",
    why: "Without a restrictive SPF record, anyone can send email that appears to come from your domain, a common phishing and business-email-compromise vector.",
    fix: "Add a DNS TXT record at the root: `v=spf1 include:<your-mail-provider> -all`. End with `-all` (hard fail), not `~all` or `+all`.",
    effort: "quick",
    ownerAction: true, // DNS change
  },
  {
    id: "email-dmarc",
    match: (f) => f.category === "email-auth" && /DMARC/i.test(f.title),
    action: "Publish and enforce a DMARC policy",
    why: "DMARC tells receivers what to do with mail that fails SPF/DKIM and gives you reporting. `p=none` only monitors, it does not block spoofing.",
    fix: "Add a TXT record at `_dmarc.<domain>`: start with `v=DMARC1; p=none; rua=mailto:you@domain` to gather reports, then move to `p=quarantine` and finally `p=reject` once your legitimate senders are aligned.",
    effort: "moderate",
    ownerAction: true,
  },
  {
    id: "email-dkim",
    match: (f) => f.category === "email-auth" && /DKIM/i.test(f.title),
    action: "Confirm DKIM is signing outbound mail",
    why: "DKIM cryptographically signs your mail so receivers can verify it wasn't forged or altered. It's the third leg of email authentication with SPF and DMARC.",
    fix: "Enable DKIM in your email provider and publish the provider's public key at `<selector>._domainkey.<domain>`. Verify a signed test message passes DKIM.",
    effort: "moderate",
    ownerAction: true,
  },
  {
    id: "header-csp",
    match: (f) => /content-security-policy/i.test(f.title),
    action: "Add a Content-Security-Policy header",
    why: "CSP is the strongest defence-in-depth against cross-site scripting and data injection, it limits what scripts and resources the browser will load.",
    fix: "Start in report-only mode to avoid breakage, then enforce. On Vercel/Next.js set it in `next.config.js` headers or `vercel.json`; on Express use `helmet`'s `contentSecurityPolicy`. Begin with `default-src 'self'` and add sources as needed.",
    effort: "moderate",
    ownerAction: false,
  },
  {
    id: "header-generic",
    match: (f) => f.category === "headers" || /x-frame-options|x-content-type-options|referrer-policy|permissions-policy|strict-transport-security|hsts/i.test(f.title),
    action: "Add the missing security response headers",
    why: "Headers like X-Frame-Options (clickjacking), X-Content-Type-Options (MIME sniffing), Referrer-Policy, Permissions-Policy, and HSTS are low-effort, high-value hardening.",
    fix: "Set them once at the edge/framework layer: `helmet()` on Express, a `headers()` entry in `next.config.js`, or a `headers` block in `vercel.json`. Include `Strict-Transport-Security: max-age=63072000; includeSubDomains`.",
    effort: "quick",
    ownerAction: false,
  },
  {
    // Before "tls": an advisory title can name TLS (a hostname-check bug in
    // Node.js), but the fix is a version bump, not a certificate or cipher change.
    id: "runtime",
    match: (f) => f.category === "runtime-advisory",
    action: "Upgrade the runtime",
    why: "A runtime (Node.js, Python, PHP, nginx, OpenSSL) below the first fixed version carries a published vulnerability, and attackers can look the version up.",
    fix: "Pin the first fixed version, or a newer supported line, in the file the finding names (`.nvmrc`, Dockerfile, `.tool-versions`), rebuild and redeploy, then confirm the version where the app runs (`node -v`).",
    effort: "quick",
    ownerAction: false,
  },
  {
    // Before "tls": nothing is broken, so the certificate advice does not fit.
    id: "tls-pq-key-exchange",
    match: (f) => f.templateId === "tls-pq-key-exchange",
    action: "Offer a post-quantum key exchange when you next touch the TLS setup",
    why: "The key exchange is classical, so traffic recorded today could be decrypted later by a large quantum computer. Nothing is broken today.",
    fix: "Let the server offer X25519MLKEM768: put the site behind a host or CDN that negotiates it, or upgrade the TLS library (OpenSSL 3.5+, Go 1.24+). If you pinned a list of TLS groups, add X25519MLKEM768 or remove the pin. Then re-scan.",
    effort: "moderate",
    ownerAction: true, // the host or the TLS library
  },
  {
    id: "tls",
    match: (f) => f.category === "tls" || (!f.category && /TLS|certificate|cipher|expir/i.test(f.title)),
    action: "Fix the TLS configuration",
    why: "Weak protocols/ciphers or an expiring certificate undermine transport security and can break trust or enable downgrade attacks.",
    fix: "Renew the certificate before expiry (automate with Let's Encrypt/ACME), disable TLS < 1.2, and prefer AEAD ciphers. Renewal is an operations action, not a code change.",
    effort: "moderate",
    ownerAction: true, // cert renewal
  },
  {
    id: "supabase-service-role",
    match: (f) => f.templateId === "supabase-service-role-exposed" || f.templateId === "supabase-service-role-committed",
    action: "Rotate the Supabase service-role key and keep it on the server",
    why: "The service-role key bypasses row-level security. Whoever has it can read, change and delete every row of every table, and a key in browser code or in git is in other people's hands.",
    fix: "Rotate the key in the Supabase dashboard (Project Settings, API keys). Use only the anon or publishable key in the browser, keep the service-role key in a server-only variable (no NEXT_PUBLIC_ or VITE_ prefix), and call it from a route handler, server action or Edge Function. Then re-scan.",
    effort: "quick",
    ownerAction: false,
  },
  {
    id: "supabase-rls",
    match: (f) => f.templateId === "supabase-rls-disabled" || f.templateId === "supabase-policy-open" || f.templateId === "supabase-sql-unchecked",
    action: "Turn on row-level security and write real policies",
    why: "Supabase serves the public schema to anyone with the anon key, and the anon key ships in your app. A table without row-level security, or a policy that checks `true`, lets anyone read or change its rows.",
    fix: "Add a migration with `alter table <table> enable row level security;` for every table in public, then policies that compare the row to the user, such as `(select auth.uid()) = user_id`. Then re-scan.",
    effort: "moderate",
    ownerAction: false,
  },
  {
    id: "supabase-bucket",
    match: (f) => f.templateId === "supabase-bucket-open",
    action: "Close storage buckets that hold private files",
    why: "A public bucket gives every file a link that works for anyone and never expires. A storage policy that asks only for the bucket lets people list and open each other's files.",
    fix: "Set the bucket to private, write policies that compare the first folder with the user's id, and share files with `createSignedUrl`. Then re-scan.",
    effort: "moderate",
    ownerAction: false,
  },
  {
    // A key in a file git ignores was never committed: no history to purge.
    id: "secrets-local",
    match: (f) => f.category === "secrets" && f.localOnly === true,
    action: "Check where the local secret files went",
    why: "These keys are in files git ignores, so they are not in the repository. They leak only if a file was copied, shared, synced or attached somewhere.",
    fix: "Confirm the files were not shared (a chat, a ticket, a cloud folder, a container image). If one was, rotate the key at the provider. Otherwise nothing to change.",
    effort: "quick",
    ownerAction: true,
  },
  {
    id: "secrets",
    match: (f) => f.category === "secrets",
    action: "Rotate the exposed secret and move it to a secret store",
    why: "A hardcoded credential in source is compromised the moment the repo is shared or leaked; attackers scan public and private repos for exactly this.",
    fix: "Treat the secret as burned: rotate/revoke it at the provider first, then remove it from source, load it from an environment variable or secret manager, and purge it from git history. Rotation is an owner action a tool must not perform for you.",
    effort: "moderate",
    ownerAction: true,
  },
  {
    id: "injection",
    match: (f) => ["sqli", "ssti", "ssrf", "xss", "cmdi", "injection", "open-redirect"].includes(f.category)
      || (f.category === "code-pattern" && ["eval", "command-injection", "innerHTML"].includes(f.pattern)),
    action: "Fix the injection / input-handling flaw",
    why: "Injection flaws (SQLi, SSTI, SSRF, XSS, command injection, open redirect) let an attacker run code, read data, or redirect users. These are among the highest-impact web vulnerabilities.",
    fix: "Never build queries/commands/markup from raw input: use parameterised queries, context-aware output encoding, an allow-list for redirect targets and outbound URLs (SSRF), and a sandboxed template engine. Validate and canonicalise all user input.",
    effort: "involved",
    ownerAction: false,
  },
  {
    id: "auth",
    match: (f) => f.category === "auth" || f.category === "auth-bypass",
    action: "Harden authentication and access control",
    why: "Broken auth or object-level access control (IDOR/BOLA, weak login, OAuth open redirect) lets attackers reach data or actions that aren't theirs.",
    fix: "Enforce authorization server-side on every request (never trust the client), check that the authenticated user owns the object being accessed, validate OAuth `redirect_uri` against an allow-list, and add rate limiting and lockout on login.",
    effort: "involved",
    ownerAction: false,
  },
  {
    id: "rate-limiting",
    match: (f) => f.category === "rate-limiting" || /rate limit/i.test(f.title),
    action: "Add rate limiting to sensitive endpoints",
    why: "Without rate limiting, login and expensive endpoints are open to brute force, credential stuffing, and abuse/cost attacks.",
    fix: "Apply per-IP and per-account rate limits on auth and costly routes (e.g. `express-rate-limit`, an edge/WAF rule, or your platform's built-in limiter). Return 429 with backoff.",
    effort: "moderate",
    ownerAction: false,
  },
  {
    id: "cve",
    match: (f) => f.category === "cve" || f.category === "js-vulnerability",
    action: "Update the vulnerable dependency",
    why: "A dependency with a known CVE is a documented, exploitable path in, attackers scan for exactly these versions.",
    fix: "Upgrade to a patched version, run `npm audit fix` (or your ecosystem's equivalent), and add dependency scanning to CI so regressions are caught.",
    effort: "quick",
    ownerAction: false,
  },
  {
    id: "license",
    match: (f) => f.category === "license",
    action: "Replace or approve the dependency whose license breaks your policy",
    why: "A dependency under a license your policy does not allow (strong copyleft such as AGPL in a closed product, or no license at all, which means no rights to use it) is a legal exposure that ships with every release.",
    fix: "Swap the package for one under an allowed license, or, if legal has reviewed it, add it to `allowPackages` in the `licenses` section of penthera.policy.json with a reason. An UNLICENSED or missing license needs the author to publish one; until then treat it as not usable.",
    effort: "moderate",
    ownerAction: true, // a legal call, not a code change
  },
  {
    id: "dependency-risk",
    match: (f) => f.category === "dependency-risk",
    action: "Review what the flagged dependency can do",
    why: "Every package in node_modules runs with your app's access to files, network, environment and, through install scripts, your machine and CI. Supply-chain attacks arrive as a new dependency or an upgrade that quietly gains network, shell or install-time code.",
    fix: "Open the file:line evidence and decide whether the capability fits what the package is for. If it does not: pin the previous version in package.json, remove the package, or replace it. Install with `npm ci --ignore-scripts` where you can, and run `penthera deps --diff` on every lockfile change.",
    effort: "moderate",
    ownerAction: false,
  },
  {
    id: "cors",
    match: (f) => f.category === "cors",
    action: "Restrict CORS to explicit origins",
    why: "A permissive CORS policy (reflecting arbitrary or `null` origins) can let malicious sites read authenticated responses.",
    fix: "Replace origin reflection with an explicit allow-list of trusted origins, and never combine `Access-Control-Allow-Origin: *` with credentials.",
    effort: "quick",
    ownerAction: false,
  },
  {
    id: "cookie",
    match: (f) => f.category === "cookie",
    action: "Set secure cookie flags",
    why: "Session cookies without HttpOnly, Secure, and SameSite are exposed to theft via XSS and CSRF.",
    fix: "Set `HttpOnly`, `Secure`, and `SameSite=Lax` (or `Strict`) on session/auth cookies. Most frameworks set these via the session middleware config.",
    effort: "quick",
    ownerAction: false,
  },
  {
    id: "agent-config",
    match: (f) => f.category === "agent-config",
    action: "Harden the AI agent configuration",
    why: "Skills, MCP servers and hooks run with your agent's access to code, shell and credentials. Hidden instructions, unpinned packages and auto-approving hooks let someone else steer that access.",
    fix: "Remove hidden or encoded content from skills and rule files, pin MCP packages to exact versions, move inline secrets to environment variables (and rotate them), narrow wildcard permissions, pin plugin marketplaces to a commit, then run `penthera agents --pin` and review `penthera.lock` diffs from then on.",
    effort: "moderate",
    ownerAction: false,
  },
  {
    id: "openapi-exposed",
    match: (f) => f.templateId === "openapi-exposed",
    action: "Stop serving the OpenAPI specification publicly",
    why: "The spec lists the routes, parameters and schemas it documents, often internal and admin ones too, so an attacker can skip discovery and go straight to the routes that lack authentication.",
    fix: "Serve the spec only outside production, or behind authentication. FastAPI: `FastAPI(openapi_url=None)` in production. Express with swagger-ui-express: mount it only when `NODE_ENV !== \"production\"`. Then re-scan.",
    effort: "quick",
    ownerAction: false,
  },
  {
    id: "exposure",
    match: (f) => f.category === "exposure" || f.category === "disclosure" || f.category === "config",
    action: "Remove the exposed file or interface from production",
    why: "Exposed configs, docs, admin interfaces, or backup files hand attackers a map of your system and sometimes credentials.",
    fix: "Block or remove the path in production (API docs, `.env`, actuator/status endpoints, source maps). Serve them only in non-production or behind authentication.",
    effort: "quick",
    ownerAction: false,
  },
  {
    // The rule as a whole, as explain_finding asks about it. A finding with its own `pattern` keeps its own step.
    id: "code-pattern",
    match: (f) => f.category === "code-pattern" && !f.pattern,
    action: "Remove the risky code pattern",
    why: "This rule covers several patterns. The worst are eval, new Function and shell commands built from strings, which run whatever reaches them.",
    fix: "Read the finding for the pattern it names. Pass input as data: JSON.parse instead of eval, execFile with an argument array instead of exec with a string. Then re-scan.",
    effort: "moderate",
    ownerAction: false,
  },
];

export const FALLBACK = {
  id: "review",
  action: "Review and remediate this finding",
  why: "This finding needs a manual review to determine impact and the right fix.",
  fix: "Confirm the finding, assess exploitability in your context, apply the appropriate fix, and re-scan to verify.",
  effort: "moderate",
  ownerAction: false,
};

const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const EFFORT_ORDER = { quick: 0, moderate: 1, involved: 2 };

function ruleFor(finding) {
  return RULES.find((r) => r.match(finding)) || FALLBACK;
}

/**
 * Build a prioritised action plan from findings. Groups findings by remediation,
 * carries the highest severity in each group, and sorts by severity then effort.
 */
export function buildActionPlan(findings) {
  const groups = new Map();
  for (const f of findings || []) {
    if (f.severity === "info") continue; // info items aren't action items
    const rule = ruleFor(f);
    if (!groups.has(rule.id)) {
      groups.set(rule.id, {
        id: rule.id,
        action: rule.action,
        why: rule.why,
        fix: rule.fix,
        effort: rule.effort,
        ownerAction: rule.ownerAction,
        severity: f.severity,
        references: [],
        findings: [],
      });
    }
    const g = groups.get(rule.id);
    for (const key of referenceKeysFor(f)) {
      if (!g.references.includes(key)) g.references.push(key);
    }
    if ((SEV_ORDER[f.severity] ?? 5) < (SEV_ORDER[g.severity] ?? 5)) g.severity = f.severity;
    g.findings.push({ title: f.title, url: f.url || null, severity: f.severity });
  }

  return [...groups.values()].sort((a, b) => {
    const s = (SEV_ORDER[a.severity] ?? 5) - (SEV_ORDER[b.severity] ?? 5);
    if (s !== 0) return s;
    return (EFFORT_ORDER[a.effort] ?? 3) - (EFFORT_ORDER[b.effort] ?? 3);
  });
}

const SEV_TAG = { critical: "CRITICAL", high: "HIGH", medium: "MEDIUM", low: "LOW", info: "INFO" };

/** Render an action plan as a Markdown section. */
export function formatActionPlanMarkdown(plan) {
  if (!plan || plan.length === 0) return "";
  const findingCount = plan.reduce((n, a) => n + a.findings.length, 0);
  const L = [];
  L.push("## Action plan");
  L.push("");
  L.push(`Prioritised fixes for the owner, **${plan.length}** action${plan.length > 1 ? "s" : ""} covering **${findingCount}** finding${findingCount > 1 ? "s" : ""}, highest severity first.`);
  L.push("");
  plan.forEach((a, i) => {
    const tag = SEV_TAG[a.severity] || "";
    const kind = a.ownerAction ? " · owner action" : "";
    L.push(`### ${i + 1}. ${a.action}`);
    L.push("");
    L.push(`**${tag}** · ${a.effort}${kind} · resolves ${a.findings.length} finding${a.findings.length > 1 ? "s" : ""}`);
    L.push("");
    L.push(`**Why:** ${a.why}`);
    L.push("");
    L.push(`**Fix:** ${a.fix}`);
    L.push("");
    const refs = (a.references || []).filter((k) => SOURCES[k]).slice(0, 3);
    if (refs.length) {
      L.push(`**Sources:** ${refs.map((k) => `[${SOURCES[k].cite}](${SOURCES[k].url})`).join(" · ")}`);
      L.push("");
    }
    if (a.ownerAction) {
      L.push("> This is an owner action (e.g. rotate a secret, renew a certificate, change DNS). Penthera flags it but will not do it for you.");
      L.push("");
    }
  });
  return L.join("\n");
}
