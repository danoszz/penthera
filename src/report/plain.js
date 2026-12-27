/**
 * Why a finding matters, in words a person who is not in security follows,
 * and the first thing to do about it. Tuned for the stacks makers ship most:
 * Next.js, Supabase, Stripe and Vercel, plus the AI keys those apps hold.
 *
 * A fixed table, matched on the rule id, the finding's source and the
 * secret's name in its title. No model writes these lines, and none decides
 * anything: the bucket, severity and verdict come from the rules as before.
 * A finding the table does not know gets no line, and the brief keeps the
 * finding's own description.
 */

const SECRET = {
  why: "Anyone who can read this repo, or any copy of it, can use this key as you.",
  act: "Revoke the key where it was issued, then load it from an environment variable.",
};

// Secret names, as a secret finding's title holds them, most specific first.
const SECRETS = [
  [/\bStripe\b/i, {
    why: "Anyone with this key can charge cards, refund payments and read your customers' payment details in your Stripe account.",
    act: "Roll the key in the Stripe Dashboard (Developers, API keys), then read it from a server-only environment variable.",
  }],
  [/\bClerk\b/i, {
    why: "Anyone with this key can read, change or delete your users' accounts in Clerk.",
    act: "Rotate the key in the Clerk Dashboard, then read it from a server-only environment variable.",
  }],
  [/\b(?:OpenAI|Anthropic|OpenRouter|Google API key|Groq|Hugging Face|Replicate|xAI|Perplexity|LangSmith|Pinecone)\b/i, {
    why: "Anyone with this key can send requests on your account, and you pay the bill.",
    act: "Revoke the key in the provider's dashboard, then read it from a server-only environment variable.",
  }],
  [/\bAWS\b/i, {
    why: "Anyone with this key can use your AWS account as you, and you pay for what they run.",
    act: "Deactivate the key in AWS IAM, then use a role or an environment variable on the server.",
  }],
  [/\bGitHub token\b/i, {
    why: "Anyone with this token can read your repositories, and with write access push code to them.",
    act: "Revoke the token in GitHub (Settings, Developer settings), then use a secret in your CI instead.",
  }],
  [/private key|service account/i, {
    why: "Whoever holds a private key can sign in or sign requests as you or your server.",
    act: "Replace the key pair, remove the old public key wherever it is trusted, and keep the new private key out of the repo.",
  }],
  [/password/i, {
    why: "Anyone who can read this repo can sign in with this password.",
    act: "Change the password, then read it from an environment variable.",
  }],
];

// By rule id (rule, templateId or category).
const RULES = {
  "supabase-service-role-exposed": {
    why: "This key skips row-level security: whoever has it can read, change or delete every row in your Supabase database, and it ships to every visitor.",
    act: "Rotate the service_role key in Supabase (Project Settings, API), use it only in server code, and give the browser the anon key.",
  },
  "supabase-service-role-committed": {
    why: "This key skips row-level security: whoever can read the repo can read, change or delete every row in your Supabase database.",
    act: "Rotate the service_role key in Supabase (Project Settings, API), then read it from a server-only environment variable.",
  },
  "supabase-rls-disabled": {
    why: "With row-level security off, anyone with your public anon key can read and change this table straight from their browser.",
    act: "Turn on row-level security for the table and add a policy that says who may read and write each row.",
  },
  "supabase-policy-open": {
    why: "This policy lets every visitor through, so row-level security protects nothing on this table.",
    act: "Limit the policy to the rows a user owns, for example `auth.uid() = user_id`.",
  },
  "supabase-bucket-open": {
    why: "People who don't own the files in this storage bucket can open them, or change them.",
    act: "Make the bucket private, let each user reach only their own folder, and share files with signed links that expire.",
  },
  "public-env-secret": {
    why: "Next.js and Vite copy every NEXT_PUBLIC_ or VITE_ variable into the JavaScript each visitor downloads, so this value is public.",
    act: "Rotate the value, drop the public prefix, and read it only in server code (a Route Handler or a Server Action).",
  },
  "server-action-no-auth": {
    why: "A Server Action is a public endpoint: anyone can call it directly, signed in or not, unless the action checks.",
    act: "Check the session at the top of the action, before it reads or changes any data.",
  },
  "nextjs-sourcemap-exposure": {
    why: "Public source maps hand anyone your original source code, comments and internal paths included.",
    act: "Turn off productionBrowserSourceMaps in next.config, or upload source maps to your error tracker without serving them.",
  },
  "nextjs-debug-endpoint": {
    why: "A debug route on a live app can show anyone your config, environment or data.",
    act: "Remove the route, or return 404 from it outside development.",
  },
  "framework-advisory": {
    why: "This version of your framework has a published security bug, and the write-up shows attackers how to use it.",
    act: "Update the framework to the fixed version the finding names, then deploy again.",
  },
  "openapi-exposed": {
    why: "Your API description is public, so anyone gets a map of every route to try.",
    act: "Serve the API docs only behind a login, or only in development.",
  },
  "gha-pwn-request": {
    why: "A pull request from a stranger can run code in your CI with your repository's secrets.",
    act: "Do not check out the pull request's code in a pull_request_target workflow, or move the job to pull_request.",
  },
  "gha-script-injection": {
    why: "Text anyone can write (an issue title, a branch name) runs as a shell command in your CI.",
    act: "Pass the value through an env variable and quote it, instead of writing ${{ }} into the script.",
  },
  "gha-unpinned-action": {
    why: "If this action's owner or account is taken over, the next run of your CI runs their code.",
    act: "Pin the action to a full commit SHA.",
  },
  "webhook-signature-missing": {
    why: "Anyone who finds this webhook URL can post a fake event, like a paid checkout, and your app treats it as real.",
    act: "Verify the provider's signature on the raw body first (for Stripe, stripe.webhooks.constructEvent) and reject the request when it fails.",
  },
  "jwt-decode-unverified": {
    why: "Decoding a token doesn't check who signed it, so anyone can write one that says they're any user or an admin.",
    act: "Use jwt.verify or jose's jwtVerify and read the claims from its result.",
  },
  "secret-compare-not-constant-time": {
    why: "Comparing a secret with === takes a little longer the more of it is right, so it can be guessed one character at a time.",
    act: "Compare with crypto.timingSafeEqual on two buffers of the same length.",
  },
  "reset-token-no-expiry": {
    why: "A reset link that never expires works for whoever finds the old email, years later.",
    act: "Store an expiry next to the token, check it in the lookup, and delete the token once it's used.",
  },
  "client-trusted-value": {
    why: "The browser decides what's in the request, so a visitor can set their own price, role or plan.",
    act: "Look prices and roles up on the server, and write only the fields you pick from the request.",
  },
  "next-middleware-no-auth": {
    why: "This middleware runs on pages like /admin or /dashboard but checks no session, so it keeps nobody out.",
    act: "Check the session in the middleware and redirect to login, and check it again in each page and route.",
  },
  "credential-in-url": {
    why: "A password or key in the URL ends up in browser history, server logs and the Referer header sent to other sites.",
    act: "Send passwords in a POST body and keys in a header, then rotate any key that was ever in a URL.",
  },
  "password-encrypted-not-hashed": {
    why: "An encrypted password turns back into the password with a key that lives next to it, so one leak exposes every user.",
    act: "Store a slow hash (argon2id, scrypt or bcrypt) and rehash each password at the user's next login.",
  },
  "session-cookie-insecure": {
    why: "Without Secure or HttpOnly the session cookie can be read on open Wi-Fi or by any script on the page, which hands over the login.",
    act: "Set secure: true and httpOnly: true in the session library's cookie options.",
  },
  "oauth-callback-no-state": {
    why: "Without a state check, someone can send a link that logs a visitor into the attacker's account.",
    act: "Store a random state in a cookie before the redirect and compare it in the callback, or let your auth library run the flow.",
  },
  "xml-external-entities": {
    why: "If a visitor's XML reaches this parser, it can make your server read local files or call internal addresses.",
    act: "Turn off external entities and DTDs in the parser, or use one that never loads them.",
  },
  "crypto-rsa-short-key": {
    why: "An RSA key this short is too short to trust today, so what it signs or protects may not hold.",
    act: "Make a new key of 2048 bits or more, or an elliptic-curve key, and retire the old one.",
  },
  "crypto-weak-signature-hash": {
    why: "SHA-1 and MD5 collisions are practical, so someone can make a forged file that carries a valid signature.",
    act: "Sign and verify with SHA-256 or stronger.",
  },
  "crypto-classical-kex": {
    why: "Safe today, but data recorded now could be decrypted once large quantum computers exist.",
    act: "For data that must stay secret for years, plan a hybrid with ML-KEM, or let TLS carry the data.",
  },
  "crypto-classical-tls-groups": {
    why: "Your TLS group list leaves out the post-quantum hybrid, so recorded traffic could be decrypted later.",
    act: "Put X25519MLKEM768 first in the list, or remove the pin and keep the library's default.",
  },
  "tls-pq-key-exchange": {
    why: "Your site's TLS key exchange is classical, so traffic recorded today could be decrypted later by a quantum computer.",
    act: "Use a host or CDN that offers X25519MLKEM768, or upgrade the server's TLS library to OpenSSL 3.5 or later.",
  },
};

// By category, when the rule id says nothing more.
const CATEGORIES = {
  "command-injection": {
    why: "If a visitor's input reaches this call, they can make your server run their own commands.",
    act: "Pass arguments as a list (execFile, spawn without a shell) and never build a command from request data.",
  },
  cors: {
    why: "Other websites could call your API with your signed-in users' cookies and read the answers.",
    act: "Allow only your own origins, and never reflect the Origin header together with credentials.",
  },
  headers: {
    why: "Without these headers, the browser has fewer guards against injected scripts and against your pages being framed by another site.",
    act: "Set the headers in next.config (headers()) or vercel.json, then check them on the live site.",
  },
  cookie: {
    why: "A session cookie without these flags can be read by an injected script or sent over plain HTTP, and then someone can take over the session.",
    act: "Set Secure, HttpOnly and SameSite on the session cookie.",
  },
  cve: {
    why: "This package version has a published security bug, and the write-up shows attackers how to use it.",
    act: "Update the package to the fixed version the finding names.",
  },
  "js-vulnerability": {
    why: "This script version has a published security bug that runs in your visitors' browsers.",
    act: "Update the script to the fixed version the finding names.",
  },
};

// A code-pattern finding, by its `pattern`. Each pattern has its own line, or
// none: a pattern missing here gets no line, never a sibling's (the CORS item
// once carried the eval line, seen on tests/fixtures/fix/next).
const CODE_PATTERNS = {
  eval: {
    why: "If a visitor's input reaches this call, they can make your server run their own code.",
    act: "Do not pass request data to eval, Function or vm; parse it instead.",
  },
  "command-injection": CATEGORIES["command-injection"],
  "sql-injection": {
    why: "If a visitor's input reaches this query, they can read, change or delete the data in your database.",
    act: "Pass values as query parameters, and never build the SQL text from request data.",
  },
  "path-traversal": {
    why: "If a visitor's input reaches this path, they can read or write files outside the folder you meant.",
    act: "Resolve the path against a fixed folder and check it stays inside, or map names to files with an allowlist.",
  },
  ssrf: {
    why: "A visitor can make your server fetch an address of their choice, such as an internal service or your cloud's metadata address.",
    act: "Compare the hostname with a fixed list, fetch an address built from the checked parts, and follow no redirects.",
  },
  "open-redirect": {
    why: "A link that starts at your site can send your user on to a fake login page.",
    act: "Look the page up in a fixed list, or put your own origin and a \"/\" in front of the path. Checking for a leading \"/\" is not enough.",
  },
  deserialization: {
    why: "If a visitor's data reaches this loader, it can build objects that run code on your server.",
    act: "Load untrusted data with json or yaml.safe_load, never with pickle, marshal or an unsafe yaml.load.",
  },
  innerHTML: {
    why: "If a visitor's input reaches this HTML, they can run their own script in other users' browsers.",
    act: "Set text with textContent, or clean the HTML with a sanitizer such as DOMPurify before you insert it.",
  },
  "cors-wildcard": {
    why: "Any website can call this API from a visitor's browser and read the answers.",
    act: "Replace the \"*\" fallback with a list of your own origins.",
  },
  "error-leak": {
    why: "Error details sent to the visitor can show file paths, queries and versions that help someone attack you.",
    act: "Log the error on the server, and send the visitor a short generic message.",
  },
  "json-parse-unguarded": {
    why: "A visitor who sends broken JSON can make this route throw, and an unhandled throw can crash or stall it.",
    act: "Wrap JSON.parse in try and catch, and answer bad input with a 400.",
  },
};

/** The patterns with a line of their own, for the mapping test in tests/brief-rule-text.test.js. */
export const CODE_PATTERN_LINES = CODE_PATTERNS;

const ruleId = (f) => String(f.rule || f.templateId || "");

/** Every line in the table, for the voice checks in tests/brief-plain.test.js. */
export const PLAIN_LINES = [SECRET, ...SECRETS.map(([, v]) => v), ...Object.values(RULES), ...Object.values(CATEGORIES), ...Object.values(CODE_PATTERNS)];

/**
 * { why, act } for a finding, or null when the table does not know it.
 * `why` says what could happen; `act` is the first step to take.
 */
export function plainWords(f) {
  if (!f) return null;
  const own = (table, key) => (key != null && Object.hasOwn(table, key) ? table[key] : null);
  const byRule = own(RULES, ruleId(f)) || own(RULES, f.category);
  if (byRule) return byRule;
  if (f.source === "secret-scan" || f.category === "secrets") {
    const title = String(f.title || "");
    return SECRETS.find(([re]) => re.test(title))?.[1] || SECRET;
  }
  if (f.category === "code-pattern") return Object.hasOwn(CODE_PATTERNS, f.pattern) ? CODE_PATTERNS[f.pattern] : null;
  return (Object.hasOwn(CATEGORIES, f.pattern) && CATEGORIES[f.pattern]) || (Object.hasOwn(CATEGORIES, f.category) && CATEGORIES[f.category]) || null;
}
