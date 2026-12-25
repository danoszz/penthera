/**
 * Supabase storage buckets in migrations: who can read, replace or add files.
 *
 * Two things open a bucket, and either is enough:
 *   - `public = true` on storage.buckets: anyone with a file's link opens it, no sign-in;
 *   - a policy on storage.objects that names only the bucket: `USING (bucket_id = 'x')`.
 *     Then anyone the policy is for can also list the files, in a "private" bucket too.
 *
 * Many buckets are meant to be public (avatars, product photos), so the name decides
 * how sure Penthera is, and a bucket that is named like a public one is not reported
 * for being read. `supabase.js` feeds this the statements it reads, in order.
 */

const isWord = (t, ...v) => t && t.t === "word" && !t.quoted && (v.length === 0 || v.includes(t.v));
const isName = (t, v) => t && t.t === "word" && t.v === v;
const isOp = (t, v) => t && t.t === "op" && t.v === v;

/** The schema and table of storage policies, joined as supabase.js joins them. */
export const STORAGE_OBJECTS = "storage\u0000objects";
/** Past these a condition is said to be not fully read, never taken as closed. */
const MAX_NESTING = 60;
const MAX_SIDES = 200;
/** This many buckets get a finding of their own; the rest are counted in one. */
export const MAX_BUCKET_FINDINGS = 20;

/** Words in a bucket's name. A private one wins: `id-photos` is not a photo gallery. */
const PRIVATE_NAME = /^(?:id|ids|kyc|identit\w*|passports?|licen[cs]es?|verif\w*|docs?|documents?|attachments?|contracts?|invoices?|receipts?|statements?|bank|tax\w*|payroll|payslips?|salar\w*|medical|health|patients?|prescriptions?|records?|intakes?|forms?|resumes?|cvs?|applications?|legal|evidence|claims?|insurance|private|confidential|internal|secrets?|backups?|exports?|imports?|dumps?|reports?|messages?|chats?|dms?|customers?|personal|signatures?|recordings?|transcripts?)$/;
const PUBLIC_NAME = /^(?:avatars?|logos?|photos?|images?|imgs?|pictures?|pics?|banners?|covers?|thumbnails?|thumbs?|icons?|public|assets?|static|media|galler(?:y|ies)|products?|listings?|posts?|blogs?|brand\w*|fonts?|marketing|website|site|og|wallpapers?|posters?|badges?|headers?)$/;

/** "private", "public" or "unknown", from the words in the name: `id-checks`, `idChecks`, `id_checks`. */
export function bucketKind(name) {
  const words = name.slice(0, 200).replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase().split(/[^a-z]+/).filter(Boolean);
  // `public-documents` says what it is for, whatever it holds.
  if (words.some((w) => PRIVATE_NAME.test(w))) return words[0] === "public" ? "unknown" : "private";
  return words.some((w) => PUBLIC_NAME.test(w)) ? "public" : "unknown";
}

/** `true`, `'t'`, `true::boolean` as a boolean, or null for anything else. */
function boolOf(tokens) {
  const t = tokens.filter((x) => !isOp(x, "(") && !isOp(x, ")"));
  if (t.length !== 1 && !(t.length === 4 && isOp(t[1], ":") && isOp(t[2], ":"))) return null;
  const v = String(t[0].v).toLowerCase();
  if (t[0].t !== "word" && t[0].t !== "str") return null;
  return /^(?:true|t|yes|on|1)$/.test(v) ? true : /^(?:false|f|no|off|0)$/.test(v) ? false : null;
}

/** The ranges between top-level commas. */
function listItems(tokens) {
  const out = [[]];
  let depth = 0;
  for (const t of tokens) {
    if (isOp(t, "(") || isOp(t, "[")) depth++;
    else if (isOp(t, ")") || isOp(t, "]")) depth--;
    if (depth === 0 && isOp(t, ",")) out.push([]);
    else out.at(-1).push(t);
  }
  return out;
}

const onBuckets = (s, i) => isName(s[i], "storage") && isOp(s[i + 1], ".") && isName(s[i + 2], "buckets");

/**
 * What one statement does to storage.buckets. `buckets` is a Map of name to
 * { name, public, file, line }. Returns true when the statement was about buckets.
 */
export function applyBucketStatement(buckets, s, { file, line, keep, parenAt }) {
  const set = (id, value, at) => {
    const b = buckets.get(id);
    if (b) { if (value !== null && b.public !== value) { b.public = value; b.file = file; b.line = at; } } else buckets.set(id, { name: id, public: value === true, file, line: at });
  };
  if (isWord(s[0], "insert") && isWord(s[1], "into") && onBuckets(s, 2)) {
    let i = 5;
    if (isWord(s[i], "as")) i += 2;
    const cols = parenAt(s, i);
    if (!cols) return true; // no column list: which value is `public` can't be told
    const names = listItems(cols.inner).map((c) => (c.length === 1 && c[0].t === "word" ? c[0].v : ""));
    const idAt = names.indexOf("id") === -1 ? names.indexOf("name") : names.indexOf("id");
    const publicAt = names.indexOf("public");
    i = cols.next;
    const rows = [];
    if (isWord(s[i], "values")) {
      for (i++; ;) {
        const row = parenAt(s, i);
        if (!row) break;
        rows.push(listItems(row.inner));
        i = row.next;
        if (!isOp(s[i], ",")) break;
        i++;
      }
    } else if (isWord(s[i], "select")) {
      let end = i + 1;
      while (end < s.length && !isWord(s[end], "from", "where", "on", "union")) end++;
      rows.push(listItems(s.slice(i + 1, end)));
      i = end;
    }
    const conflict = s.findIndex((t, k) => k >= i && isWord(t, "conflict"));
    // `DO UPDATE SET public = …` writes a bucket that is there already; DO NOTHING keeps it.
    const update = conflict !== -1 ? s.findIndex((t, k) => k > conflict && isWord(t, "public") && isOp(s[k + 1], "=")) : -1;
    for (const row of rows) {
      const id = row[idAt]?.find((t) => t.t === "str")?.v;
      if (!id) continue;
      const own = keep(id);
      const value = publicAt === -1 ? false : boolOf(row[publicAt] || []);
      if (!buckets.has(own)) set(own, value, line(row[idAt][0]));
      else if (update !== -1) set(own, isWord(s[update + 2], "excluded") ? value : boolOf([s[update + 2]]), line(s[update]));
    }
    return true;
  }
  if (isWord(s[0], "update") && onBuckets(s, 1)) {
    const at = s.findIndex((t, k) => k > 3 && isWord(t, "public") && isOp(s[k + 1], "="));
    if (at === -1) return true;
    const where = s.findIndex((t, k) => k > at && isWord(t, "where"));
    const value = boolOf([s[at + 2]]);
    const named = where === -1 ? [...buckets.keys()] : s.slice(where + 1).filter((t) => t.t === "str").map((t) => keep(t.v));
    // `where id <> 'x'` and the like: which buckets it means can't be told, so nothing is closed by it.
    const plain = where === -1 || s.slice(where + 1).every((t) => t.t === "str" || isWord(t, "id", "name", "in", "or") || isOp(t, "=") || isOp(t, "(") || isOp(t, ")") || isOp(t, ","));
    if (plain) for (const id of named) set(id, value, line(s[at]));
    return true;
  }
  if (isWord(s[0], "delete") && isWord(s[1], "from") && onBuckets(s, 2)) {
    const rest = s.slice(5);
    if (!rest.length) buckets.clear();
    else if (rest.length === 4 && isWord(rest[0], "where") && isWord(rest[1], "id", "name") && isOp(rest[2], "=") && rest[3].t === "str") buckets.delete(keep(rest[3].v));
    return true;
  }
  return false;
}

/**
 * The buckets a storage policy's condition opens when the bucket is all it asks for: a list of
 * { buckets: string[] | null (every bucket), signedIn }, one per side of an OR, or null when it asks
 * for more (a folder that is the user's, an owner, a function). `onCut` hears of one too tangled to read.
 */
export function bucketScope(expr, { alwaysTrue, keep, onCut }) {
  if (!expr.length || expr.some((t) => isWord(t, "case"))) return null;
  const pair = new Map();
  const open = [];
  expr.forEach((t, i) => { if (isOp(t, "(") || isOp(t, "[")) open.push(i); else if ((isOp(t, ")") || isOp(t, "]")) && open.length) pair.set(open.pop(), i); });
  /** The parts of [a, b) between top-level `and`s or `or`s. */
  const split = (a, b, word) => {
    const out = [];
    let from = a;
    for (let i = a; i < b; i++) {
      if (pair.has(i)) i = pair.get(i);
      else if (isWord(expr[i], word)) { out.push([from, i]); from = i + 1; }
    }
    out.push([from, b]);
    return out;
  };
  const cut = () => { onCut?.(); return null; };
  const read = (a, b, depth) => {
    while (isOp(expr[a], "(") && pair.get(a) === b - 1) { a++; b--; }
    if (depth > MAX_NESTING) return cut();
    // `a OR b` holds whenever one of them does, so a side that can't be read hides nothing.
    const sides = split(a, b, "or");
    if (sides.length > 1) {
      const found = sides.map(([x, y]) => read(x, y, depth + 1)).filter(Boolean).flat();
      // Sides that ask only for a bucket are one list of buckets.
      const merged = [false, true].flatMap((signedIn) => {
        const same = found.filter((s) => s.signedIn === signedIn);
        if (!same.length) return [];
        return [{ signedIn, buckets: same.some((s) => !s.buckets) ? null : [...new Set(same.flatMap((s) => s.buckets))] }];
      });
      return merged.length ? merged : null;
    }
    const parts = split(a, b, "and");
    if (parts.length === 1) return leaf(expr.slice(a, b));
    let out = [{ buckets: null, signedIn: false }];
    for (const [x, y] of parts) {
      const more = read(x, y, depth + 1);
      if (!more) return null;
      out = out.flatMap((s) => more.map((m) => ({ signedIn: s.signedIn || m.signedIn, buckets: both(s.buckets, m.buckets) })));
      if (out.length > MAX_SIDES) return cut();
    }
    return out;
  };
  const both = (x, y) => { if (!x || !y) return x || y; const has = new Set(y); return x.filter((n) => has.has(n)); };
  const leaf = (tokens) => {
    if (alwaysTrue(tokens)) return [{ buckets: null, signedIn: false }];
    const p = tokens.filter((t) => !isOp(t, "(") && !isOp(t, ")"));
    const named = namedBuckets(p);
    if (named) return [{ buckets: named.map(keep), signedIn: false }];
    const text = p.map((t) => (t.t === "str" ? `'${t.v.slice(0, 40)}'` : t.v)).join(" ");
    if (/^(?:select )?auth \. uid(?: as \w+)? is not null$/.test(text) || /^(?:select )?auth \. role(?: as \w+)? = 'authenticated'(?: : : text)?$/.test(text)) return [{ buckets: null, signedIn: true }];
    // A file type says nothing about who asks.
    if (/^(?:lower )?storage \. extension name (?:=|in) /.test(text) && p.slice(isWord(p[0], "lower") ? 6 : 5).every((t) => t.t === "str" || isOp(t, ",") || isOp(t, "[") || isOp(t, "]") || isWord(t, "any", "array"))) return [{ buckets: null, signedIn: false }];
    return null;
  };
  return read(0, expr.length, 0);
}

/** `bucket_id = 'x'`, `'x' = bucket_id`, `bucket_id IN ('x', 'y')`, `bucket_id = ANY (ARRAY['x'::text])`: the names, or null. */
function namedBuckets(p) {
  let t = p;
  const at = t.findIndex((x) => isName(x, "bucket_id"));
  if (at === -1) return null;
  // `objects.bucket_id`, `storage.objects.bucket_id`
  let from = at;
  if (isOp(t[from - 1], ".") && isName(t[from - 2], "objects")) from -= 2;
  if (from < at && isOp(t[from - 1], ".") && isName(t[from - 2], "storage")) from -= 2;
  t = [...t.slice(0, from), ...t.slice(at)];
  // Casts on the text: `'x'::text`, and `'x'::"text"` as a dump writes it.
  t = t.filter((x, i) => !(isOp(x, ":") || ((isName(x, "text") || isName(x, "varchar")) && isOp(t[i - 1], ":"))));
  if (isOp(t[1], "=") && isWord(t[2], "any") && isWord(t[3], "array") && isOp(t[4], "[")) {
    const end = t.findIndex((x) => isOp(x, "]"));
    const items = t.slice(5, end);
    // Only the cast of the whole list, `::text[]`, may follow.
    if (end === -1 || !t.slice(end + 1).every((x) => isOp(x, "[") || isOp(x, "]")) || !items.length || !items.every((x, i) => (i % 2 ? isOp(x, ",") : x.t === "str"))) return null;
    return items.filter((x) => x.t === "str").map((x) => x.v);
  }
  if (t.length === 3 && isOp(t[1], "=")) {
    const v = isName(t[0], "bucket_id") ? t[2] : isName(t[2], "bucket_id") ? t[0] : null;
    return v?.t === "str" ? [v.v] : null;
  }
  if (isName(t[0], "bucket_id") && isWord(t[1], "in") && t.length > 2 && t.slice(2).every((x, i) => (i % 2 ? isOp(x, ",") : x.t === "str"))) return t.slice(2).filter((x) => x.t === "str").map((x) => x.v);
  return null;
}

const RANK = { high: 3, medium: 2, low: 1 };

/**
 * One entry per bucket that is open, worst first:
 * { name (null: every bucket), severity, confidence, file, line, isPublic, read, write, add, from (the policies it comes from) }
 */
export function openBuckets(buckets, policies) {
  const open = new Map();
  const entry = (name, file, line) => {
    const k = name ?? "\u0000*";
    if (!open.has(k)) open.set(k, { name, file, line, isPublic: false, read: null, write: null, add: null, from: new Set() });
    return open.get(k);
  };
  // A restrictive policy also has to pass: what it asks for isn't read, so Penthera is less sure.
  let restricted = false;
  for (const b of buckets.values()) if (b.public) entry(b.name, b.file, b.line).isPublic = true;
  for (const p of policies) {
    if (p.table !== STORAGE_OBJECTS) continue;
    if (!p.permissive) { restricted = true; continue; }
    if (!p.roles.length) continue;
    const anyoneRole = p.roles.includes("public") || p.roles.includes("anon");
    const note = (scopes, k) => {
      for (const scope of scopes || []) {
        const who = anyoneRole && !scope.signedIn ? "anyone" : "signed-in";
        for (const name of scope.buckets || [null]) {
          const e = entry(name, p.file, p.line);
          if (e[k] !== "anyone") e[k] = who;
          e.from.add(p);
        }
      }
    };
    const on = (...c) => p.command === "all" || c.includes(p.command);
    if (on("select")) note(p.using?.scope, "read");
    if (on("update", "delete")) note(p.using?.scope, "write");
    if (on("insert")) note((p.check ?? (p.command === "all" ? p.using : null))?.scope, "add");
  }
  const out = [];
  for (const e of open.values()) {
    const kind = e.name === null ? "unknown" : bucketKind(e.name);
    const found = [];
    const readable = e.isPublic || e.read === "anyone";
    if (readable && kind === "private") found.push(["high", "likely"]);
    else if (readable && kind === "unknown") found.push([e.name === null ? "medium" : "low", "potential"]);
    else if (e.read === "signed-in" && kind === "private") found.push(["medium", "potential"]);
    if (e.write) found.push([e.write === "anyone" ? "high" : "medium", "likely"]);
    if (e.add === "anyone") found.push(["medium", "potential"]);
    if (!found.length) continue;
    const [severity, confidence] = found.sort((a, b) => RANK[b[0]] - RANK[a[0]] || (a[1] === "likely" ? -1 : 1) - (b[1] === "likely" ? -1 : 1))[0];
    out.push({ ...e, kind, severity, confidence: restricted ? "potential" : confidence });
  }
  return out.sort((a, b) => RANK[b.severity] - RANK[a.severity]);
}

/** What the title says a bucket allows. Part of the finding's id: opening it further is a new finding. */
export function bucketGrant(e) {
  const by = (who) => (who === "anyone" ? "anyone" : "any signed-in user");
  const parts = [];
  if (e.isPublic) parts.push("anyone with a link can open its files");
  if (e.read) parts.push(`${by(e.read)} can list and read them`);
  if (e.write) parts.push(`${by(e.write)} can replace or delete them`);
  if (e.add) parts.push(`${by(e.add)} can add files`);
  return parts.join(", ");
}
