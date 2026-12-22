/**
 * Customer security-questionnaire answerer (the wedge).
 *
 * Takes a pasted/exported questionnaire (one question per line) and drafts an
 * answer only where the owner already answered the same thing in the
 * self-assessment. A scan never answers a customer's question by itself: it
 * reads code and settings, not how a company works, and it is not a
 * penetration test. What it checked is listed next to the question instead.
 * Everything else is marked NEEDS HUMAN INPUT rather than guessed.
 *
 * Offline and deterministic. This drafts a response grounded in evidence; it is
 * not a certification, and the owner must review every answer before sending.
 */

import { mdInline } from "../../src/report/md-escape.js";

export const NEEDS_HUMAN = "NEEDS HUMAN INPUT";

const MAX_QUESTION = 500;

// The phrasings a draft may answer: the whole question must be one of these, so
// it asks what the self-assessment asked and nothing else. "Do leavers keep
// access?" or "Will you report incidents to us?" is made of the same words and
// is no match, so a person answers. Where customers ask it wider than the
// self-assessment did, the third item is what a "yes" covers, and the draft says
// so. Written against the text of plainOf().
const YOU = "(?:you|your (?:company|organi[sz]ation|business)|the (?:company|organi[sz]ation))";
const HAVE = `(?:(?:do|does) ${YOU} (?:currently )?(?:have|maintain|keep|use)|(?:have|has) ${YOU} (?:implemented|established)|is there|are there)`;
const MFA = "(?:mfa|2fa|(?:multi ?factor|two ?factor) authentication(?: (?:mfa|2fa))?)";
const ADMINS = "(?: for (?:your )?(?:admin|administrator|administrative|privileged)(?: accounts?| users)?(?: and email(?: accounts?)?)?)?";
const BACKUPS = "back ?ups";
const DATA = "(?: of (?:your )?(?:important )?(?:data|systems)(?: and (?:data|systems))?)?";
const VENDORS = "(?:suppliers?|vendors?|third part(?:y|ies))";
const ACCESS = "least privilege, and access is removed when people leave";
const PHRASES = [
  [`(?:do|does) ${YOU} (?:currently )?(?:enforce|use|require|have) ${MFA}${ADMINS}`, ["j1"], "for administrator and other privileged accounts, and for email"],
  [`is ${MFA} (?:enforced|enabled|required|used|in place)${ADMINS}`, ["j1"], "for administrator and other privileged accounts, and for email"],
  [`${HAVE} (?:an? |your )?(?:documented |written |formal )?(?:security )?incident (?:response|handling|management) (?:plan|process|procedure)s?`, ["b1"]],
  ["do you know (?:your|the) nis2 (?:incident )?reporting deadlines", ["b2"]],
  [`do you (?:make|take|perform|have|keep|create) (?:regular )?${BACKUPS}${DATA}(?: regularly)?`, ["c1"]],
  [`are (?:regular )?${BACKUPS} (?:made|taken|performed)(?: regularly)?`, ["c1"]],
  ["do you back up your (?:important )?(?:data|systems)(?: and (?:data|systems))?(?: regularly)?", ["c1"]],
  [`do you test (?:your )?(?:${BACKUPS}|back ?up restor(?:es|ation))`, ["c2"]],
  [`are (?:your )?${BACKUPS} tested`, ["c2"]],
  [`have you (?:successfully )?(?:tested (?:your )?${BACKUPS}|restored (?:data )?from (?:a |your )?back ?ups?)`, ["c2"]],
  [`do you (?:keep|maintain|have) an? (?:list|register|inventory) of (?:your )?(?:key )?${VENDORS}`, ["d1"]],
  [`do you (?:assess|review|evaluate) (?:the security of )?(?:your )?(?:key )?${VENDORS}(?: security)?`, ["d2"]],
  [`${HAVE} (?:an? |your )?(?:process|procedure) (?:for|to) (?:apply|applying|install|installing) security (?:updates|patches)`, ["e1"]],
  [`${HAVE} (?:an? |your )?(?:process|procedure) (?:for|to) (?:handle|handling|manage|managing|patch|patching) (?:reported )?(?:security )?vulnerabilities`, ["e1"]],
  [`${HAVE} (?:an? |your )?(?:patch|vulnerability|patch and vulnerability|vulnerability and patch) management(?: process| procedure)?`, ["e1"]],
  ["do you (?:patch|handle|manage) (?:security )?vulnerabilities", ["e1"]],
  ["do you apply security (?:updates|patches)", ["e1"]],
  [`(?:have|has) ${YOU} (?:performed|done|conducted|carried out|undertaken) an? (?:basic |security )?risk (?:assessment|analysis)`, ["a2"]],
  [`${HAVE} (?:an? |your )?(?:written |documented )?(?:information security|infosec|it security|security) polic(?:y|ies)`, ["a1"]],
  ["do (?:your )?(?:staff|employees) receive (?:basic )?(?:cyber ?security |security )?awareness (?:training|guidance)", ["g1"], "basic guidance on phishing, passwords and reporting"],
  ["do you (?:provide|give|offer) (?:basic )?security awareness (?:training|guidance)(?: (?:to|for) (?:your )?(?:staff|employees))?", ["g1"], "basic guidance on phishing, passwords and reporting"],
  ["do you (?:periodically )?review (?:the effectiveness of )?(?:your )?security (?:measures|controls)(?: periodically)?", ["f1"]],
  ["(?:is|are) (?:your )?sensitive data encrypted at rest", ["h1"]],
  ["do you encrypt (?:your )?sensitive data at rest", ["h1"]],
  [`(?:do you encrypt (?:your )?${BACKUPS}|are (?:your )?${BACKUPS} encrypted)`, ["c1", "h1"]],
  [`${HAVE} (?:an? |your )?access control(?: approach)?`, ["i1"], ACCESS],
  ["is access control", ["i1"], ACCESS],
  ["do you (?:apply|follow|use) (?:the principle of )?least privilege", ["i1"], ACCESS],
  [`${HAVE} (?:an? |your )?(?:asset (?:inventory|register)|(?:inventory|register) of (?:your )?assets)`, ["i2"]],
].map(([re, ask, scope]) => ({ re: new RegExp(`^${re}(?: in place)?$`), ask, scope }));

/** A question as the phrasings are written: lower case, no punctuation, "please confirm whether you" as "do you". */
const plainOf = (question) => question.toLowerCase().replace(/[\u2019']s?(?=\s|$)/g, "").replace(/[^\p{L}\p{N}]+/gu, " ").trim()
  .replace(/^(?:please )?(?:confirm|state|indicate) (?:whether|if|that) you /, "do you ");

// A question about a pentest is never answered from a scan or a process answer.
const PENTEST = /pen(?:etration)?[\s-]?test|red[\s-]?team|ethical hack/i;
// Only a question that opens like this can be answered with yes, partial or no.
const YES_NO = /^(?:(?:please )?(?:confirm|state|indicate) (?:whether|if|that)\b|(?:do|does|is|are|have|has|can|will)\b)/i;
// Asks for more than a yes: a date, a list, a document.
const DETAILS = /\b(?:when|how|what|which|who|describe|explain|provide|attach|list|specify)\b/i;
// "Yes" could mean the bad thing (a breach, an open hole). Only for the reason shown.
const HISTORY = /\b(?:not|never|no|without|except|ever|last|past|previous(?:ly)?|recent(?:ly)?|experienced|suffered|had|outstanding|unpatched|known|any)\b/i;

// Keyword -> the measure a question belongs to, and the scan probes whose result
// is listed next to it. This decides no answer: only PHRASES does.
const RULES = [
  { re: /\b(mfa|multi.?factor|two.?factor|2fa)\b/i, measure: "j", probes: [] },
  { re: /\b(spf|dkim|dmarc)\b|email (auth|spoof|security)/i, measure: "j", probes: ["email-dns"] },
  { re: /\b(tls|https|ssl)\b|in.?transit|transport.*encrypt|encrypt.*transport/i, measure: "h", probes: ["tls"] },
  { re: /at.?rest|encrypt/i, measure: "h", probes: [] },
  { re: /incident (response|handling|management|report)|breach notif|report.*breach/i, measure: "b", probes: [] },
  { re: /breach notif|report.*(breach|incident)|incident.*(report|notif|deadline)/i, measure: "b", probes: [] },
  { re: /back.?ups?\b/i, measure: "c", probes: [] },
  { re: /\brestor(e|ed|ing|ation)\b|test.*back.?up|back.?up.*test/i, measure: "c", probes: [] },
  { re: /business continuity|disaster recovery|\bdr\b|resilien/i, measure: "c", probes: [] },
  { re: /supplier|vendor|third.?part|supply.?chain/i, measure: "d", probes: ["retirejs", "dependency-scan"] },
  { re: /sub.?processor|\bsbom\b|bill of materials/i, measure: "d", probes: [] },
  { re: /access control|least privilege|\brbac\b|authoris|authoriz|joiner|leaver|offboard|privileged access/i, measure: "i", probes: [] },
  { re: /asset (inventory|management|register)|inventory of/i, measure: "i", probes: [] },
  { re: /vulnerab|patch|dependency|dependencies|\bcves?\b/i, measure: "e", probes: ["dependency-scan", "framework-advisories", "runtime-advisories"] },
  { re: /secure (develop|coding|sdlc)|\bsdlc\b|code review|static analysis|\bsast\b|\bdast\b/i, measure: "e", probes: ["code-sinks", "risky-patterns"] },
  { re: /risk (assessment|analysis|management|register)/i, measure: "a", probes: [] },
  { re: /security polic|infosec polic/i, measure: "a", probes: [] },
  { re: /\bisms\b/i, measure: "a", probes: [] },
  { re: /training|awareness|phishing|security education/i, measure: "g", probes: [] },
  { re: /effectiveness|periodic review|security metrics|\bkpis?\b/i, measure: "f", probes: [] },
  { re: /internal audit/i, measure: "f", probes: [] },
  { re: /\bsecrets?\b|hardcoded credential|key management|api keys?/i, measure: "e", probes: ["secret-scanning"] },
];

// The worst answer decides: one "no" among the parts of a question is a no.
const ATTESTED = { no: "No", partial: "Partial", yes: "Yes", na: "N/A" };
const WORST = ["no", "partial", "na", "yes"];

const WHY = {
  pentest: "A Penthera scan is not a penetration test. Say who tested it and when, or that nobody has yet.",
  details: "It asks for details, not a yes or no.",
  history: "A yes or no could be read the wrong way round here.",
  absolute: "It says more, or something else, than the self-assessment asks.",
  unmapped: "Nothing in the scan or the self-assessment covers it.",
  unanswered: "You haven't answered this in the self-assessment yet.",
};

/** Parse a questionnaire file: one question per line; blanks and # comments skipped. */
export function parseQuestionnaire(text) {
  return String(text || "").split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("#"))
    // strip a leading numbering/bullet ("1. ", "- ", "* ", "Q3: ")
    .map((l) => l.replace(/^(\d+[.)]\s*|[-*]\s*|q\d+[:.]\s*)/i, "").trim())
    .filter(Boolean);
}

/** Evidence of one kind across the measures: Map of question id → attestation, and the probes that ran. */
function evidenceOf(readiness) {
  const attested = new Map();
  const probes = new Set();
  for (const m of readiness?.measures || []) {
    for (const e of m.evidence || []) {
      if (e.source === "scan") probes.add(String(e.method).replace(/^probe:/, ""));
      else if (e.id && ATTESTED[e.answer]) attested.set(e.id, e);
    }
  }
  for (const p of readiness?.probesRun || []) probes.add(p);
  return { attested, probes };
}

/**
 * Answer a questionnaire from a readiness report.
 * @param {string[]} questions
 * @param {object} readiness - from buildReadiness()
 * @returns {{ total: number, summary: object, answers: { question: string, answer: string, measure: string|null,
 *   evidence: string[], basis: string[], reason?: string }[] }}
 *   basis: the self-assessment questions the draft rests on, in full; evidence: also
 *   what the scan checked; reason: why a person must answer
 */
export function answerQuestionnaire(questions, readiness) {
  const { attested, probes } = evidenceOf(readiness);

  const answers = questions.map((question) => {
    // Past any real question, and a long line made of keywords would be slow to search.
    if (question.length > MAX_QUESTION) return { question, measure: null, answer: NEEDS_HUMAN, evidence: [], basis: [], reason: WHY.details };
    const rules = RULES.filter((r) => r.re.test(question));
    const ran = [...new Set(rules.flatMap((r) => r.probes))].filter((p) => probes.has(p)).map((p) => `scan:probe:${p}`);
    const base = { question, measure: rules[0]?.measure || null };
    const human = (reason) => ({ ...base, answer: NEEDS_HUMAN, evidence: ran, basis: [], reason: WHY[reason] });

    if (PENTEST.test(question)) return { ...human("pentest"), evidence: [] };
    const plain = plainOf(question);
    const phrase = PHRASES.find((p) => p.re.test(plain));
    const ids = phrase?.ask;
    if (!ids) {
      if (!rules.length) return human("unmapped");
      if (!YES_NO.test(question) || DETAILS.test(question)) return human("details");
      return human(HISTORY.test(question) ? "history" : "absolute");
    }
    if (!ids.every((id) => attested.has(id))) return human("unanswered");

    const given = ids.map((id) => attested.get(id));
    const worst = WORST.find((w) => given.some((g) => g.answer === w));
    return {
      ...base,
      answer: worst === "yes" && phrase.scope ? `Yes: ${phrase.scope}` : ATTESTED[worst],
      evidence: [...ids.map((id) => `attested:${id}:${attested.get(id).answer}`), ...ran],
      basis: given.map((g) => `You answered "${g.answer}" to: ${g.question}`),
    };
  });

  const summary = { answered: 0, needsHuman: 0 };
  for (const a of answers) {
    if (a.answer === NEEDS_HUMAN) summary.needsHuman++;
    else summary.answered++;
  }
  return { total: answers.length, summary, answers };
}

/** Render the answered questionnaire as Markdown. */
export function formatQuestionnaireMarkdown(result) {
  if (!result) return "";
  const L = [];
  L.push("# Security questionnaire, draft response");
  L.push("");
  L.push("> Drafts come only from your own self-assessment. **Review every answer before sending**, and check that the question behind each draft is the one your customer asked. A Penthera scan reads code and settings: it is not a penetration test, and it never answers a question by itself. This is a drafting aid, not a certification.");
  L.push("");
  L.push(`**${result.total}** questions: ${result.summary.answered} drafted, ${result.summary.needsHuman} need human input.`);
  L.push("");
  L.push("| Question | Draft answer | What it rests on |");
  L.push("|----------|--------------|------------------|");
  for (const a of result.answers) {
    const scan = (a.evidence || []).filter((e) => e.startsWith("scan:")).map((e) => e.slice("scan:probe:".length));
    const basis = [...(a.basis || []), a.reason, scan.length ? `Penthera also ran: ${scan.join(", ")} (see the report for what it found)` : null].filter(Boolean).join(". ").replace(/([.?])\. /g, "$1 ");
    L.push(`| ${mdInline(a.question)} | ${mdInline(a.answer)} | ${mdInline(basis)} |`);
  }
  L.push("");
  const gaps = result.answers.filter((a) => a.answer === NEEDS_HUMAN);
  if (gaps.length) {
    L.push("## Needs human input");
    L.push("");
    gaps.forEach((a) => L.push(`- ${mdInline(a.question)}${a.reason ? `: ${mdInline(a.reason)}` : ""}`));
    L.push("");
    L.push("Start the self-assessment with `penthera --assessment-init assessment.json`, fill it in, then run again with `--assessment assessment.json`.");
    L.push("");
  }
  return L.join("\n");
}
