/**
 * The kinds of findings a note can name. Only these ids ever leave somebody's GitHub:
 * never a title, a file, a package or a value. First match wins. The ids are the same as in
 * the app's plain words, so the app can say what each one means.
 */
const by = (re) => (f) => re.test(f.rule) || re.test(f.category) || re.test(f.pattern);
const says = (re) => (f) => re.test(f.title);
const any = (...t) => (f) => t.some((x) => x(f));
const isSecret = (f) => /^secrets?$/.test(f.category) || f.source === "secret-scan";

const KINDS = [
  ["service-role", by(/^supabase-service-role/)],
  ["public-env", by(/^public-env-secret$/)],
  ["password", (f) => isSecret(f) && /password/i.test(f.title)],
  ["key", isSecret],
  ["rls", by(/^supabase-rls-disabled$/)],
  ["policy", by(/^supabase-policy-open$/)],
  ["bucket", by(/^supabase-bucket-open$/)],
  ["webhook", by(/^webhook-signature-missing$/)],
  ["jwt", any(by(/^jwt-decode-unverified$/), says(/alg:none/i))],
  ["price", by(/^client-trusted-value$/)],
  ["no-login", any(by(/^(server-action-no-auth|next-middleware-no-auth)$/), says(/unauthenticated (endpoint|access)|without a session|\b(IDOR|BOLA)\b|fake bearer|middleware bypass/i))],
  ["sql", by(/^(sqli|sql-injection|supabase-filter-injection)$/)],
  ["command", by(/^(command-injection|cmdi|eval|ssti|deserialization)$/)],
  ["xss", by(/^(xss|innerHTML|dom-xss)$/i)],
  ["files", by(/^path-traversal$/)],
  ["ssrf", by(/^(ssrf|xxe|xml-external-entities)$/)],
  ["redirect", by(/^open-redirect$/)],
  ["framework", by(/^(framework-advisory|runtime-advisory)$/)],
  ["package", by(/^(cve|dependency-vuln|js-vulnerability)$/)],
  ["risky-package", by(/^dependency-risk$/)],
  ["cors", by(/^(cors|cors-misconfiguration|cors-wildcard)$/)],
  ["cookie", any(by(/^session-cookie-insecure$/), says(/cookie .*(HttpOnly|Secure|SameSite)/i))],
  ["limit", any(by(/^rate-limit(ing)?$/), says(/no (login )?rate limit/i))],
  ["headers", by(/^headers$/)],
  ["https", says(/^No HTTPS/i)],
  ["mail", says(/^(No (SPF|DMARC) record|SPF (allows|does not)|DMARC policy is monitoring)/i)],
  ["exposed", any(by(/^(exposure|disclosure|error-leak|nextjs-debug-endpoint|nextjs-sourcemap-exposure|openapi-exposed)$/), says(/ leaked on |header discloses/i))],
  ["ci", by(/^gha-/)],
  ["agents", any(by(/^agents\//), by(/^agent-config$/))],
];

export const KIND_IDS = [...KINDS.map(([id]) => id), "other"];

export function kindOf(finding) {
  const s = (v) => (typeof v === "string" ? v.slice(0, 300) : "");
  const f = { rule: s(finding.templateId || finding.rule), category: s(finding.category), pattern: s(finding.pattern), title: s(finding.title), source: s(finding.source) };
  return (KINDS.find(([, match]) => match(f)) ?? ["other"])[0];
}
