/**
 * OpenAPI / Swagger discovery and misconfiguration checks.
 */
import { joinUrl } from "../../src/utils/url.js";
import { probeFetch, leaveOut } from "../../src/utils/http.js";
import { botChallenge } from "./challenge.js";

const SPEC_CANDIDATES = [
  "/openapi.json",
  "/swagger.json",
  "/api/openapi.json",
  "/openapi.yaml",
];

/** Rule id of the "OpenAPI specification exposed" finding; explain_finding takes it. */
export const OPENAPI_EXPOSED_RULE = "openapi-exposed";

const DOC_CANDIDATES = [
  { path: "/docs", name: "FastAPI/Swagger UI" },
  { path: "/redoc", name: "ReDoc API docs" },
  { path: "/swagger", name: "Swagger UI" },
  { path: "/api/docs", name: "API docs" },
];

/**
 * @param {string} baseUrl
 * @returns {Promise<{ spec: object|null, specUrl: string|null, paths: string[], findings: object[] }>}
 */
export async function scanOpenApi(baseUrl, opts = {}) {
  const timeout = opts.timeout || 8_000;
  const findings = [];
  let spec = null;
  let specUrl = null;

  for (const path of SPEC_CANDIDATES) {
    const res = await probeFetch(joinUrl(baseUrl, path), { timeout });
    if (!res || res.status !== 200) continue;
    try {
      spec = JSON.parse(res.body);
      specUrl = joinUrl(baseUrl, path);
      break;
    } catch {
      // not JSON, skip
    }
  }

  for (const doc of DOC_CANDIDATES) {
    const res = await probeFetch(joinUrl(baseUrl, doc.path), { timeout });
    if (!res || res.status !== 200) continue;
    if (!/swagger|openapi|redoc|rapidoc/i.test(res.body)) continue;

    findings.push({
      severity: "medium",
      title: `${doc.name} exposed`,
      description: `API documentation is publicly accessible at ${doc.path}. Disable in production or protect with authentication.`,
      url: joinUrl(baseUrl, doc.path),
      status: res.status,
      category: "exposure",
      source: "openapi-scan",
    });
  }

  if (specUrl) {
    findings.push({
      severity: "medium",
      title: "OpenAPI specification exposed",
      description: "Machine-readable API spec reveals all routes, parameters, and schemas to attackers.",
      url: specUrl,
      status: 200,
      category: "exposure",
      templateId: OPENAPI_EXPOSED_RULE,
      source: "openapi-scan",
    });
  }

  const paths = spec?.paths ? Object.keys(spec.paths) : [];
  const unprotectedRoutes = [];

  for (const path of paths) {
    const methods = spec.paths[path] || {};
    const hasSecurity = Object.values(methods).some((op) => op?.security?.length > 0);
    const globalSecurity = spec.security?.length > 0;
    if (hasSecurity || globalSecurity) continue;

    for (const [method, op] of Object.entries(methods)) {
      if (!["get", "post", "put", "delete", "patch"].includes(method)) continue;
      unprotectedRoutes.push({ path, method: method.toUpperCase(), summary: (typeof op?.summary === "string" && op.summary) || path });
    }
  }

  for (const route of unprotectedRoutes
    .filter((r) => r.method === "GET" && !leaveOut(r.path))
    .sort((a, b) => sensitivePathScore(a.path) - sensitivePathScore(b.path))) {
    const res = await probeFetch(joinUrl(baseUrl, route.path), { timeout });
    if (!res || res.status >= 400) continue;

    const hasBody = res.body && res.body.length > 2;
    const looksSensitive = /password|secret|token|user_id|email|seat|participant/i.test(res.body);

    if (hasBody) {
      findings.push({
        severity: looksSensitive ? "high" : "medium",
        title: `Unauthenticated endpoint: ${route.method} ${route.path}`,
        description: route.summary
          ? `${route.summary}, responds HTTP ${res.status} without authentication.`
          : `Responds HTTP ${res.status} without authentication.`,
        url: joinUrl(baseUrl, route.path),
        status: res.status,
        category: "auth",
        source: "openapi-scan",
      });
    }
  }

  return {
    spec,
    specUrl,
    paths,
    unprotectedRoutes,
    findings,
  };
}

/**
 * Does an invalid-credential response actually look like a *successful* login?
 * A bare HTTP 200 is not enough, SPA/JSON login endpoints routinely return 200
 * with `{ "success": false }` or an error body. Only flag when there's a real
 * success signal (an auth cookie or a token/success body) and no failure signal.
 */
export function looksAuthenticated(res) {
  if (!res || res.status !== 200) return false;
  const body = (res.body || "").toLowerCase();
  const failure = /invalid|incorrect|unauthor|denied|forbidden|"success"\s*:\s*false|\berror\b|\bfail|wrong|not found|missing|require/;
  if (failure.test(body)) return false;
  const setCookie = (res.headers?.["set-cookie"] || "").toLowerCase();
  const authCookie = /(sess|token|auth|jwt|sid)[\w-]*=[^;\s]+/.test(setCookie);
  const successBody = /"?(access_token|refresh_token|\btoken\b|jwt|session)"?\s*[:=]|"success"\s*:\s*true|authenticated|welcome/.test(body);
  return authCookie || successBody;
}

/**
 * Basic authentication hardening checks for login endpoints.
 *
 * `opts.level` decides what is sent to POST /api/login:
 * - "single" (standard): one login with obviously invalid credentials, to catch
 *   a login that accepts anything. No payload.
 * - "full" (--deep): also an 8-attempt burst for rate limiting and an
 *   `' OR '1'='1` SQL error smoke test. Both look like an attack to a WAF.
 * The quick profile sends nothing (scanUrl does not call this).
 */
export async function probeAuthEndpoints(baseUrl, opts = {}) {
  const timeout = opts.timeout || 8_000;
  const full = opts.level === "full";
  const findings = [];
  const loginUrl = joinUrl(baseUrl, "/api/login");

  const validAttempt = await probeFetch(loginUrl, {
    timeout,
    method: "POST",
    harmlessPost: true, // an account that does not exist
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username: "penthera-probe-invalid", password: "invalid-password-12345" }),
  });

  if (!validAttempt) return findings;
  // A redirect (e.g. apex→www), 404, or 405 means there's no real POST login
  // handler at this path, don't run the arbitrary-creds / rate-limit / SQLi
  // checks against a non-endpoint (avoids a false "no rate limiting" on a 308).
  if (validAttempt.status === 404 || validAttempt.status === 405 ||
      (validAttempt.status >= 300 && validAttempt.status < 400)) {
    return findings;
  }
  // A firewall challenge (Vercel, Cloudflare) answered instead of the app: no login handler was tested.
  if (botChallenge(validAttempt.headers)) return findings;

  if (looksAuthenticated(validAttempt)) {
    findings.push({
      severity: "critical",
      title: "Login accepts arbitrary credentials",
      description: "POST /api/login returned a successful, authenticated response (auth cookie or token) for invalid test credentials.",
      url: loginUrl,
      status: validAttempt.status,
      category: "auth",
      source: "auth-probe",
    });
  }

  if (!full) return findings;

  // Rate limiting, 8 rapid attempts (--deep only)
  let rateLimited = false;
  for (let i = 0; i < 8; i++) {
    const res = await probeFetch(loginUrl, {
      timeout,
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "rate-test", password: `attempt-${i}` }),
    });
    // 429, a Retry-After, or a firewall that started challenging all count as being slowed down.
    if (res && (res.status === 429 || res.headers?.["retry-after"] || botChallenge(res.headers) || /rate.?limit/i.test(res.body))) {
      rateLimited = true;
      break;
    }
  }

  if (!rateLimited && validAttempt.status !== 404) {
    findings.push({
      severity: "medium",
      title: "No login rate limiting detected",
      description: "8 rapid login attempts did not trigger HTTP 429 or a rate-limit response.",
      url: loginUrl,
      status: validAttempt.status,
      category: "auth",
      source: "auth-probe",
    });
  }

  // SQL injection smoke test, error-based (--deep only)
  const sqli = await probeFetch(loginUrl, {
    timeout,
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username: "' OR '1'='1", password: "' OR '1'='1" }),
  });

  if (sqli && /sql|syntax error|sqlite|postgres|mysql|ORA-/i.test(sqli.body)) {
    findings.push({
      severity: "critical",
      title: "SQL error leaked on login",
      description: "Login endpoint returned a database error message for SQLi probe payload.",
      url: loginUrl,
      status: sqli.status,
      category: "injection",
      source: "auth-probe",
    });
  }

  return findings;
}

function sensitivePathScore(path) {
  if (/data|json|user|admin|config|secret|env|export/i.test(path)) return 0;
  if (path === "/" || path.includes("{")) return 2;
  return 1;
}
