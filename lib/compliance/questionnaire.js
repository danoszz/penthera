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

// Words that carry no claim of their own. A draft appears only when every word of the
// question is one of these or belongs to a rule it matched (`words`): "unencrypted",
// "optional", "SOC 2", "within 24 hours" or "by a third party firm" is not, so a person
// answers. A list of bad words would always miss one.
const PLAIN = words(`do does is are have has can will you your yours we our us the a an in on for to of and or with there it this that whether if please confirm state indicate
  company organisation organization business place currently use using maintain keep take make perform performed conduct conducted carry carried out done undertake implemented implement established`);

function words(text) {
  return new Set(text.split(/\s+/).filter(Boolean));
}

/** The words of a question, lower case: "Back-ups" is "back" and "ups". */
const wordsIn = (question) => question.toLowerCase().replace(/[\u2019']s?\b/g, "").split(/[^\p{L}\p{N}]+/u).filter(Boolean);

// A question about a pentest is never answered from a scan or a process answer.
const PENTEST = /pen(?:etration)?[\s-]?test|red[\s-]?team|ethical hack/i;
// Only a question that opens like this can be answered with yes, partial or no.
const YES_NO = /^(?:(?:please )?(?:confirm|state|indicate) (?:whether|if|that)\b|(?:do|does|is|are|have|has|can|will)\b)/i;
// Asks for more than a yes: a date, a list, a document.
const DETAILS = /\b(?:when|how|what|which|who|describe|explain|provide|attach|list|specify)\b/i;
// "Yes" could mean the bad thing (a breach, an open hole), or claims more than the self-assessment asked.
const HISTORY = /\b(?:not|never|no|without|except|ever|last|past|previous(?:ly)?|recent(?:ly)?|experienced|suffered|had|outstanding|unpatched|known|any)\b/i;
const ABSOLUTE = /\b(?:all|every|each|always|entire|fully|100 ?%|continuous(?:ly)?|24\/7|certified|certification|accredited|independent(?:ly)?|external(?:ly)?)\b/i;

// Keyword -> the self-assessment questions (`ask`) that say the same thing, and
// the scan probes (`probes`) whose result belongs next to it. Every rule that
// matches counts: a question about two things needs an answer to both. `words` are the
// words that say no more than those questions; `need` and `not` pin the meaning down
// ("do you have vulnerabilities?" is not "do you handle them?"). An empty `ask` means no self-assessment question covers it, so a person answers.
const RULES = [
  { re: /\b(mfa|multi.?factor|two.?factor|2fa)\b/i, measure: "j", ask: ["j1"], words: words("mfa multi factor multifactor two twofactor 2fa authentication enforce enforced require required enabled admin admins administrator administrators administrative privileged account accounts email"), probes: [] },
  { re: /\b(spf|dkim|dmarc)\b|email (auth|spoof|security)/i, measure: "j", ask: [], probes: ["email-dns"] },
  { re: /\b(tls|https|ssl)\b|in.?transit|transport.*encrypt|encrypt.*transport/i, measure: "h", ask: [], probes: ["tls"] },
  { re: /encrypt(?!.*(?:transit|transport|\btls\b|\bssl\b|https|at.?rest|back.?up|database|laptop|stored))/i, measure: "h", ask: [], probes: [] },
  { re: /at.?rest|encrypt.*(?:back.?up|database|laptop|stored)|(?:back.?up|database|laptop|stored).*encrypt/i, measure: "h", ask: ["h1"], words: words("encrypt encrypted encryption sensitive data at rest stored database databases back up ups backup backups laptop laptops"), probes: [] },
  { re: /incident (response|handling|management|report)|breach notif|report.*breach/i, measure: "b", ask: ["b1"], words: words("incident incidents response handling management plan plans process procedure procedures documented written formal security"), probes: [] },
  { re: /breach notif|report.*(breach|incident)|incident.*(report|notif|deadline)/i, measure: "b", ask: ["b2"], words: words("know nis2 incident incidents report reporting notify deadline deadlines"), probes: [] },
  { re: /back.?ups?\b/i, measure: "c", ask: ["c1"], words: words("back up ups backup backups regular regularly create important data systems"), probes: [] },
  { re: /\brestor(e|ed|ing|ation)\b|test.*back.?up|back.?up.*test/i, measure: "c", ask: ["c2"], not: /regular|period|annual|month|quarter|week|dai?ly/i, words: words("restore restored restoring restoration test tested testing back up ups backup backups successfully from"), probes: [] },
  { re: /business continuity|disaster recovery|\bdr\b|resilien/i, measure: "c", ask: [], probes: [] },
  { re: /supplier|vendor|third.?part|supply.?chain/i, measure: "d", ask: ["d1", "d2"], need: /assess|review|evaluat/i, words: words("supplier suppliers vendor vendors third party parties supply chain assess assessed assessment assessments review reviewed evaluate evaluated evaluation security key"), probes: ["retirejs", "dependency-scan"] },
  { re: /sub.?processor|\bsbom\b|bill of materials/i, measure: "d", ask: [], probes: [] },
  { re: /access control|least privilege|\brbac\b|authoris|authoriz|joiner|leaver|offboard|privileged access/i, measure: "i", ask: ["i1"], words: words("access control controls approach least privilege offboard offboarding remove revoke when people leave leaver leavers"), probes: [] },
  { re: /asset (inventory|management|register)|inventory of/i, measure: "i", ask: ["i2"], words: words("asset assets inventory register devices systems"), probes: [] },
  { re: /vulnerab|patch|dependency|dependencies|\bcves?\b/i, measure: "e", ask: ["e1"], need: /^(?:do|can|will) (?:you|we) (?:patch|handle|manage|apply)\b|\b(?:process|management|handling|patching)\b/i, words: words("patch patching patches update updates security vulnerability vulnerabilities management manage process handle handling apply applying reported software"), probes: ["dependency-scan", "framework-advisories", "runtime-advisories"] },
  { re: /secure (develop|coding|sdlc)|\bsdlc\b|code review|static analysis|\bsast\b|\bdast\b/i, measure: "e", ask: [], probes: ["code-sinks", "risky-patterns"] },
  { re: /risk (assessment|analysis|management|register)/i, measure: "a", ask: ["a2"], words: words("risk assessment assessments analysis basic security"), probes: [] },
  { re: /security polic|infosec polic/i, measure: "a", ask: ["a1"], words: words("information security infosec policy policies written documented"), probes: [] },
  { re: /\bisms\b/i, measure: "a", ask: [], probes: [] },
  { re: /training|awareness|phishing|security education/i, measure: "g", ask: ["g1"], words: words("security awareness training guidance phishing staff employees receive basic"), probes: [] },
  { re: /effectiveness|periodic review|security metrics|\bkpis?\b/i, measure: "f", ask: ["f1"], need: /review|effectiveness/i, words: words("review reviews effectiveness security measures controls periodic periodically"), probes: [] },
  { re: /internal audit/i, measure: "f", ask: [], probes: [] },
  { re: /\bsecrets?\b|hardcoded credential|key management|api keys?/i, measure: "e", ask: [], probes: ["secret-scanning"] },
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
  noQuestion: "The self-assessment has no question that says this.",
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
    const rules = RULES.filter((r) => r.re.test(question));
    const ran = [...new Set(rules.flatMap((r) => r.probes))].filter((p) => probes.has(p)).map((p) => `scan:probe:${p}`);
    const base = { question, measure: rules[0]?.measure || null };
    const human = (reason) => ({ ...base, answer: NEEDS_HUMAN, evidence: ran, basis: [], reason: WHY[reason] });

    if (PENTEST.test(question)) return { ...human("pentest"), evidence: [] };
    if (!rules.length) return human("unmapped");
    if (!YES_NO.test(question) || DETAILS.test(question)) return human("details");
    if (HISTORY.test(question)) return human("history");
    if (ABSOLUTE.test(question)) return human("absolute");
    if (rules.some((r) => !r.ask.length)) return human("noQuestion");
    const allowed = (w) => PLAIN.has(w) || rules.some((r) => r.words.has(w));
    if (rules.some((r) => (r.need && !r.need.test(question)) || r.not?.test(question)) || !wordsIn(question).every(allowed)) return human("absolute");
    const ids = [...new Set(rules.flatMap((r) => r.ask))];
    if (!ids.every((id) => attested.has(id))) return human("unanswered");

    const given = ids.map((id) => attested.get(id));
    const worst = WORST.find((w) => given.some((g) => g.answer === w));
    return {
      ...base,
      answer: ATTESTED[worst],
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
