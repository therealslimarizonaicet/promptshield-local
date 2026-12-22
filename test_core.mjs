import assert from "node:assert/strict";
import {
  createVault,
  redactText,
  restoreText,
  isValidIban,
  isValidLuhn,
  redactBatchFiles,
  exportAuditCsv,
  serializeVault,
  deserializeVault,
  buildSampleAiReply,
  SAMPLE_TEXTS,
} from "./promptshield-core.js";

let passed = 0;
function test(name, fn) {
  fn();
  console.log(`[PASS] ${name}`);
  passed++;
}

test("1. Detect PEM private key, JWT, API keys & Postgres auth URL", () => {
  const stripeSample = ["sk", "live", "51N9xAbCdEfGhIjKlMnOpQrStUvWxYz012345"].join("_");
  const awsSample = ["AKIA", "IOSFODNN7EXAMPLE"].join("");
  const ghSample = ["ghp", "1234567890abcdefghijklmnopqrstuvwxyz1234"].join("_");
  const gkeySample = ["AIza", "SyA1234567890abcdefghijklmnopqrstuvwx"].join("");
  const jwtSample = [
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
    "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
    "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
  ].join(".");

  const input = [
    "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtestkeydata\n-----END RSA PRIVATE KEY-----",
    "DATABASE_URL=postgres://admin:SuperPass123@10.0.1.5:5432/app",
    `STRIPE=${stripeSample}`,
    `AWS=${awsSample}`,
    `GH=${ghSample}`,
    `GKEY=${gkeySample}`,
    `TOKEN=${jwtSample}`,
  ].join("\n");
  const res = redactText(input);
  assert.ok(res.redactedText.includes("[PRIVKEY_1]"), "Private key not redacted");
  assert.ok(res.redactedText.includes("[AUTH_URL_1]"), "Auth URL not redacted");
  assert.ok(res.redactedText.includes("[JWT_1]"), "JWT not redacted");
  assert.ok(res.stats.byCategory.SECRET >= 4, "Expected >= 4 SECRET matches");
  assert.ok(!res.redactedText.includes("SuperPass123"), "Password leaked");
  assert.ok(!res.redactedText.includes(stripeSample), "Stripe key leaked");
  assert.ok(!res.redactedText.includes(awsSample), "AWS key leaked");
});

test("2. ISO 13616 Mod-97 IBAN validation prevents false positives", () => {
  assert.equal(isValidIban("DE89 3704 0044 0532 0130 00"), true);
  assert.equal(isValidIban("DE44500105175407324931"), true);
  assert.equal(isValidIban("DE00 3704 0044 0532 0130 00"), false);

  const res = redactText("Valid: DE89 3704 0044 0532 0130 00 | Invalid: DE00 3704 0044 0532 0130 00");
  assert.ok(res.redactedText.includes("[IBAN_1]"), "Valid IBAN should be redacted");
  assert.ok(res.redactedText.includes("DE00 3704 0044 0532 0130 00"), "Invalid IBAN checksum should stay untouched");
});

test("3. Luhn credit card validation prevents false positives on order IDs", () => {
  assert.equal(isValidLuhn("4539 1488 0343 6467"), true);
  assert.equal(isValidLuhn("4539 1488 0343 6468"), false);
  assert.equal(isValidLuhn("1111 1111 1111 1111"), false);

  const res = redactText("Card: 4539 1488 0343 6467 | Order: 4539 1488 0343 6468");
  assert.ok(res.redactedText.includes("[CARD_1]"), "Valid Luhn card should be redacted");
  assert.ok(res.redactedText.includes("4539 1488 0343 6468"), "Non-Luhn number should stay untouched");
});

test("4. Overlap priority prevents double-matching inner tokens", () => {
  const input = "DB=postgres://user@corp.example:MyPass@10.0.0.12:5432/db";
  const res = redactText(input);
  assert.ok(res.redactedText.includes("[AUTH_URL_1]"));
  assert.ok(!res.redactedText.includes("[EMAIL_1]"), "Email inside auth URL should not break auth URL token");
  assert.ok(!res.redactedText.includes("[IP_1]"), "IP inside auth URL should not break auth URL token");

  const emailRes = redactText("Alert for admin@acme-cloud.example", { customTerms: "acme-cloud" });
  assert.equal(emailRes.redactedText, "Alert for [EMAIL_1]", "Full email must beat partial custom domain match");
});

test("5. Deterministic repeat mapping uses the same token", () => {
  const input = "Contact alice@company.example and CC ALICE@company.example or bob@company.example.";
  const res = redactText(input);
  const aliceMatches = res.redactedText.match(/\[EMAIL_1\]/g) || [];
  assert.equal(aliceMatches.length, 2, "Same email (case-insensitive) must share [EMAIL_1]");
  assert.ok(res.redactedText.includes("[EMAIL_2]"), "Second email must map to [EMAIL_2]");
});

test("6. Full round-trip redact -> AI reply -> exact restore + unknown token tracking", () => {
  const res = redactText(SAMPLE_TEXTS.support_email.content, { customTerms: "Anna Meyer" });
  assert.ok(!res.redactedText.includes("anna.meyer@nordlicht-gmbh.example"));
  assert.ok(!res.redactedText.includes("DE89 3704 0044 0532 0130 00"));
  assert.ok(!res.redactedText.includes("Anna Meyer"));

  const aiReply = buildSampleAiReply(res.vault) + " (also check [UNKNOWN_99])";
  const restored = restoreText(aiReply, res.vault);
  assert.ok(restored.restoredCount >= 4, "Expected >= 4 tokens restored");
  assert.ok(restored.unknownTokens.includes("[UNKNOWN_99]"), "Unknown token should be reported");
  assert.ok(!restored.restoredText.includes("[EMAIL_1]"), "Email token should be restored");

  const direct = restoreText(res.redactedText, res.vault);
  assert.equal(direct.restoredText, SAMPLE_TEXTS.support_email.content, "Exact round-trip mismatch");
});

test("7. Custom keywords & custom regex (graceful handling of invalid regex)", () => {
  const res = redactText("Project Phoenix uses ticket ABC-987654.", {
    customTerms: "Project Phoenix",
    customRegexRules: [
      { label: "TICKET", pattern: "\\bABC-\\d{6}\\b" },
      { label: "BROKEN", pattern: "[unclosed(" },
    ],
  });
  assert.ok(res.redactedText.includes("[CUSTOM_1]"));
  assert.ok(res.redactedText.includes("[TICKET_1]"));
  assert.equal(res.regexErrors.length, 1, "Invalid regex must be captured cleanly without throwing");
});

test("8. IPv4 excludes version strings like v1.2.3.4", () => {
  const res = redactText("App v1.2.3.4 connected to 192.168.1.42 and invalid 999.1.2.3");
  assert.ok(res.redactedText.includes("v1.2.3.4"), "Version string should stay untouched");
  assert.ok(res.redactedText.includes("999.1.2.3"), "Invalid octet IP should stay untouched");
  assert.ok(res.redactedText.includes("[IP_1]"), "Valid IPv4 should be redacted");
});

test("9. Batch multi-file consistency shares token vault & exports audit CSV", () => {
  const batch = redactBatchFiles([
    { name: "a.txt", content: SAMPLE_TEXTS.prod_log.content },
    { name: "b.txt", content: "Escalated by admin@acme-cloud.example on 192.168.14.220" },
  ]);
  assert.equal(batch.files.length, 2);
  assert.ok(batch.totalRedactions >= 8);
  assert.ok(batch.files[0].redactedText.includes("[EMAIL_1]"));
  assert.ok(batch.files[1].redactedText.includes("[EMAIL_1]"), "Shared email across files must keep [EMAIL_1]");

  const csv = exportAuditCsv(batch);
  assert.ok(csv.startsWith("\uFEFFFile,Category,Matches,Status"));
  assert.ok(csv.includes("a.txt"));
  assert.ok(csv.includes("b.txt"));
});

test("10. Session vault JSON serialize / deserialize round-trip", () => {
  const v1 = createVault();
  const res = redactText("Email: dev@local.example | VAT: DE298765432", {}, v1);
  const json = serializeVault(v1);
  const v2 = deserializeVault(json);
  const restored = restoreText(res.redactedText, v2);
  assert.equal(restored.restoredText, "Email: dev@local.example | VAT: DE298765432");
  // Next match continues counter cleanly
  const res2 = redactText("Another: ops@local.example", {}, v2);
  assert.ok(res2.redactedText.includes("[EMAIL_2]"));
});

console.log(`\nAll ${passed}/10 PromptShield core tests PASSED!`);
