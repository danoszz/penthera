/**
 * Customer-questionnaire answerer: a draft only where the owner already answered
 * the same thing, never from a scan alone, and NEEDS HUMAN INPUT for the rest.
 */
import { describe, it, expect } from "vitest";
import { parseQuestionnaire, answerQuestionnaire, formatQuestionnaireMarkdown } from "../lib/compliance/questionnaire.js";
import { buildReadiness } from "../lib/compliance/readiness.js";
import { QUESTIONS } from "../lib/compliance/self-assessment.js";

const NL = { id: "nl", name: "Netherlands", law: "Cbw", authorities: {}, incidentDeadlines: [], penalties: "", disclaimer: "" };
const HUMAN = "NEEDS HUMAN INPUT";
/** A scan where every probe ran clean, plus the given self-assessment answers. */
const readinessWith = (answers = {}, probes = ["tls", "secret-scanning", "code-sinks", "risky-patterns", "runtime-advisories", "trust-boundary", "dependency-scan"]) =>
  buildReadiness({ executedProbes: probes, findings: [] }, { answers: { answers }, jurisdiction: NL });
const one = (question, readiness) => answerQuestionnaire([question], readiness).answers[0];
const ALL_YES = Object.fromEntries(QUESTIONS.map((q) => [q.id, { answer: "yes" }]));

describe("parseQuestionnaire", () => {
  it("strips numbering/bullets, skips blanks and comments", () => {
    const qs = parseQuestionnaire("1. Do you enforce MFA?\n- Is traffic TLS?\n# a note\n\nQ3: Do you run scans?");
    expect(qs).toEqual(["Do you enforce MFA?", "Is traffic TLS?", "Do you run scans?"]);
  });
});

describe("answerQuestionnaire", () => {
  it("drafts from the owner's own answer to the same question, and quotes it", () => {
    const r = readinessWith({ j1: { answer: "yes" }, c1: { answer: "partial" }, d1: { answer: "yes" }, d2: { answer: "no" }, i2: { answer: "na" } });
    expect(one("Do you enforce MFA?", r)).toMatchObject({ answer: "Yes: for administrator and other privileged accounts, and for email", basis: [expect.stringMatching(/You answered "yes" to: Is multi-factor/)] });
    expect(one("Do you make backups?", r).answer).toBe("Partial");
    expect(one("Do you assess your suppliers?", r).answer).toBe("No"); // the worst part decides
    expect(one("Do you keep an asset inventory?", r).answer).toBe("N/A");
  });

  it("never answers from a scan alone, whatever ran clean", () => {
    const r = readinessWith({});
    for (const q of [
      "Is traffic encrypted with TLS?", "Do you run vulnerability scans?", "Do you assess your suppliers?",
      "Do you have access control in place?", "Do you store API keys in source code?", "Do you follow a secure development process?",
    ]) expect(one(q, r), q).toMatchObject({ answer: HUMAN });
    // What the scan did read is listed beside it.
    expect(one("Is traffic encrypted with TLS?", r).evidence).toContain("scan:probe:tls");
  });

  it("never answers a penetration-test question, also with every answer yes", () => {
    const r = readinessWith(ALL_YES);
    for (const q of [
      "When was your last penetration test?", "Do you perform pentests and patch vulnerabilities?", "Have you had a pen test?",
      "Is a pen-test done yearly?", "Do you do red teaming on your access control?",
    ]) {
      const a = one(q, r);
      expect(a.answer, q).toBe(HUMAN);
      expect(a.reason).toMatch(/not a penetration test/);
      expect(a.evidence).toEqual([]);
    }
  });

  it("leaves a question to a person when yes would say too much or the wrong thing", () => {
    const r = readinessWith(ALL_YES);
    for (const q of [
      "Describe your incident response process.", "How often do you patch?", "Who handles supplier reviews?", // details
      "Have you had a data breach reported in the last year?", "Do you have any unpatched vulnerabilities?", // yes is the bad answer
      "Is MFA enforced for all employees?", "Are your backups continuously tested?", "Is your access control independently audited?", // more than was asked
      "Do you use sub-processors?", "Do you have a disaster recovery plan?", // no self-assessment question says this
      "Do you have MFA and TLS?", // half of it is not covered
      "What is your company's favourite colour?",
    ]) expect(one(q, r), q).toMatchObject({ answer: HUMAN, reason: expect.any(String) });
  });

  it("drafts only a question in a phrasing it knows", () => {
    const r = readinessWith(ALL_YES);
    for (const q of [
      "Is multi-factor authentication enforced for admin accounts?", "Do you test your backups?", "Is sensitive data encrypted at rest?",
      "Do you have an incident response plan?", "Do you assess your suppliers' security?", "Do you have an information security policy?",
      "Do you have a process for patching vulnerabilities?", "Do you have access control in place?", "Have you performed a risk assessment?", "Please confirm whether you have an incident response plan.",
    ]) expect(one(q, r).answer, q).toMatch(/^Yes(?:$|: )/);
    // Asked wider than the self-assessment did: the draft says what the yes covers.
    expect(one("Do you require MFA?", r).answer).toBe("Yes: for administrator and other privileged accounts, and for email");
    expect(one("Do your staff receive security awareness training?", r).answer).toMatch(/^Yes: basic guidance/);
    for (const q of [
      "Are backups stored unencrypted?", "Is MFA optional for users?", "Do you have a SOC 2 Type II report covering access control?",
      "Do you patch critical vulnerabilities within 24 hours?", "Is your application tested by a third-party security firm?", "Is a VAPT report available?",
      "Do you encrypt customer data?", "Do you encrypt data?", "Do you have vulnerabilities?", "Do you have reported vulnerabilities in your software?",
      "Do you have suppliers?", "Do you share admin accounts?", "Is MFA disabled for admin accounts?", "Are backups tested regularly?", "Do you have a security incident?",
      // Made of the same words as a good question (second blind review).
      "Do you have security vulnerabilities in your update process?", "Do leavers keep access?", "Do you remove access control?", "Will you report incidents to us?",
      "Do you have a documented access control policy?", "Do you have a documented process for applying security patches?",
      "Do you require MFA for our accounts?", "Has a third party assessed your security?",
    ]) expect(one(q, r).answer, q).toBe(HUMAN);
  });

  it("does not search a line far longer than a question", () => {
    const start = Date.now();
    expect(one(`Do you ${"report ".repeat(16_000)}`, readinessWith(ALL_YES)).answer).toBe(HUMAN);
    expect(Date.now() - start).toBeLessThan(500);
  });

  it("needs an answer to every part of a question", () => {
    const q = "Do you encrypt your backups?";
    expect(one(q, readinessWith({ c1: { answer: "yes" } })).answer).toBe(HUMAN);
    expect(one(q, readinessWith({ c1: { answer: "yes" }, h1: { answer: "no" } })).answer).toBe("No");
  });

  it("counts drafted and open questions", () => {
    expect(answerQuestionnaire(["Do you enforce MFA?", "Favourite colour?"], readinessWith(ALL_YES)).summary).toEqual({ answered: 1, needsHuman: 1 });
  });
});

describe("formatQuestionnaireMarkdown", () => {
  it("renders a table, a needs-human list, and the review disclaimer", () => {
    const md = formatQuestionnaireMarkdown(
      answerQuestionnaire(["Do you enforce MFA?", "Favourite colour?"], readinessWith(ALL_YES)),
    );
    expect(md).toMatch(/review every answer before sending/i);
    expect(md).toContain("Draft answer");
    expect(md).toContain("Needs human input");
    expect(md).toMatch(/not a penetration test/);
    expect(md).toContain('You answered "yes" to: Is multi-factor');
  });
});
