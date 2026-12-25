/**
 * The CWE id of a finding: the standard number for a kind of weakness
 * (CWE-89 is SQL injection). Code scanning tools group and filter on it, and a
 * finding without one can't be compared with another scanner's.
 *
 * It labels a finding for export and never decides one. Read from the rule id,
 * the category and the code pattern; the title only where one rule covers
 * several weaknesses (cookies, headers, rate limits). A finding with no clear
 * CWE gets none: a wrong label is worse than a missing one. Advisories carry
 * their own CVE and are left out.
 */

/** By rule id: the most specific, so it wins over the category. */
const RULE_CWE = {
  "public-env-secret": "CWE-522",
  "supabase-service-role-exposed": "CWE-522",
  "service-account-key-exposure": "CWE-522",
  "supabase-service-role-committed": "CWE-798",
  "supabase-rls-disabled": "CWE-862",
  "supabase-policy-open": "CWE-863",
  "supabase-bucket-open": "CWE-732",
  "firebase-database-open-read": "CWE-862",
  "jwt-decode-unverified": "CWE-347",
  "secret-compare-not-constant-time": "CWE-208",
  "error-stack-trace": "CWE-209",
  "env-local-exposure": "CWE-538",
  "git-config-exposure": "CWE-538",
  "git-head-exposure": "CWE-538",
  "directory-listing": "CWE-548",
  "nextjs-debug-endpoint": "CWE-489",
  "nextjs-sourcemap-exposure": "CWE-540",
};

/** By category, for the categories that hold one kind of weakness. */
const CATEGORY_CWE = {
  secrets: "CWE-798",
  sqli: "CWE-89",
  cmdi: "CWE-78",
  xss: "CWE-79",
  ssti: "CWE-1336",
  ssrf: "CWE-918",
  xxe: "CWE-611",
  "open-redirect": "CWE-601",
  cors: "CWE-942",
  "cors-misconfiguration": "CWE-942",
  timing: "CWE-208",
};

/** By a code pattern's own name (`sql-injection`, `sql-injection-narrowed`). */
const PATTERN_CWE = [
  [/^sql-injection/, "CWE-89"],
  [/^command-injection/, "CWE-78"],
  [/^path-traversal/, "CWE-22"],
  [/^eval/, "CWE-95"],
  [/^deserialization/, "CWE-502"],
  [/^error-leak/, "CWE-209"],
  [/^xss/, "CWE-79"],
  [/^ssrf/, "CWE-918"],
  [/^open-redirect/, "CWE-601"],
  [/^innerhtml/i, "CWE-79"],
  [/^cors-wildcard/, "CWE-942"],
];

const valid = (id) => /^CWE-[1-9]\d{0,4}$/.test(id);

function cookieCwe(title) {
  const out = [];
  if (/httponly/i.test(title)) out.push("CWE-1004");
  if (/missing secure/i.test(title)) out.push("CWE-614");
  if (/samesite/i.test(title)) out.push("CWE-1275");
  return out;
}

function headerCwe(title) {
  if (/strict-transport-security/i.test(title)) return ["CWE-319"];
  if (/x-frame-options/i.test(title)) return ["CWE-1021"];
  if (/^missing /i.test(title)) return ["CWE-693"];
  return [];
}

/**
 * @param {object} f - a finding
 * @returns {string[]} its CWE ids, most often one, empty when none is clear
 */
export function cweFor(f) {
  if (f?.cwe) {
    const own = [].concat(f.cwe).map((x) => String(x).toUpperCase()).filter(valid);
    if (own.length) return [...new Set(own)];
  }
  // A model's proposal keeps the class the model gave it: no CWE is guessed for it.
  if (String(f?.templateId || "").startsWith("llm-audit/")) return [];
  const title = String(f?.title || "");
  for (const id of [f?.templateId, f?.rule]) if (id && Object.hasOwn(RULE_CWE, id)) return [RULE_CWE[id]];
  // One rule, two weaknesses: an amount the server should set, and a field it should not accept.
  if (f?.templateId === "client-trusted-value") return [/^payment amount/i.test(title) ? "CWE-472" : "CWE-915"];
  const category = String(f?.category || "");
  if (category === "code-pattern") {
    const name = String(f.pattern || title);
    const hit = PATTERN_CWE.find(([re]) => re.test(name));
    return hit ? [hit[1]] : [];
  }
  if (category === "cookie") return cookieCwe(title);
  if (category === "headers") return headerCwe(title);
  if (category === "rate-limiting") return [/login/i.test(title) ? "CWE-307" : "CWE-770"];
  return Object.hasOwn(CATEGORY_CWE, category) ? [CATEGORY_CWE[category]] : [];
}

/**
 * The CWE a whole rule can carry: only where every finding of the rule has it, so the
 * tag never depends on what one scan happened to find.
 */
export function ruleCwe(ruleId, f) {
  if (Object.hasOwn(RULE_CWE, ruleId)) return [RULE_CWE[ruleId]];
  if (ruleId === f?.category && Object.hasOwn(CATEGORY_CWE, ruleId)) return [CATEGORY_CWE[ruleId]];
  return [];
}

/** The tag GitHub code scanning and most SARIF readers look for. */
export const cweTag = (id) => `external/cwe/cwe-${id.slice(4).padStart(3, "0")}`;
