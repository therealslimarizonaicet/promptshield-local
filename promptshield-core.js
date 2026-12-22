/**
 * PromptShield Local — Zero-Dependency PII & Secret Redaction Engine
 * Works identically in Node.js (ES module) and modern browsers (bundled offline HTML).
 *
 * Security & Honesty Note:
 * Pattern- and checksum-based local redaction dramatically reduces accidental leaks
 * of emails, API keys, IBANs, payment cards, JWTs, private keys, and custom entities,
 * but cannot guarantee 100% recall on arbitrary free-form prose.
 */

export const PROMPTSHIELD_GUMROAD_PRO_URL = "https://mckartney.gumroad.com/l/promptshield-local-pro";
export const PROMPTSHIELD_GUMROAD_FREE_URL = "https://mckartney.gumroad.com/l/promptshield-local-free";

export const DETECTOR_DEFS = [
  { id: "privkey", label: "Private Keys (PEM)", category: "PRIVKEY", priority: 100, group: "secrets", defaultEnabled: true },
  { id: "jwt", label: "JWT Tokens", category: "JWT", priority: 95, group: "secrets", defaultEnabled: true },
  { id: "auth_url", label: "URLs with Credentials", category: "AUTH_URL", priority: 90, group: "secrets", defaultEnabled: true },
  { id: "secret", label: "API Keys, Tokens & .env Secrets", category: "SECRET", priority: 85, group: "secrets", defaultEnabled: true },
  { id: "email", label: "Email Addresses", category: "EMAIL", priority: 76, group: "pii", defaultEnabled: true },
  { id: "iban", label: "IBAN Bank Accounts (Mod-97)", category: "IBAN", priority: 68, group: "finance", defaultEnabled: true },
  { id: "card", label: "Payment Cards (Luhn)", category: "CARD", priority: 65, group: "finance", defaultEnabled: true },
  { id: "vat_id", label: "EU VAT IDs", category: "VAT_ID", priority: 60, group: "finance", defaultEnabled: true },
  { id: "phone", label: "Phone Numbers", category: "PHONE", priority: 50, group: "pii", defaultEnabled: true },
  { id: "ip", label: "IPv4 Addresses", category: "IP", priority: 45, group: "network", defaultEnabled: true },
];

export const RULE_PRESETS = {
  all: {
    label: "All Detectors",
    enabled: { privkey: true, jwt: true, auth_url: true, secret: true, email: true, iban: true, card: true, vat_id: true, phone: true, ip: true },
  },
  developer: {
    label: "Dev / Secrets",
    enabled: { privkey: true, jwt: true, auth_url: true, secret: true, email: true, iban: false, card: false, vat_id: false, phone: false, ip: true },
  },
  gdpr_business: {
    label: "EU / GDPR",
    enabled: { privkey: true, jwt: true, auth_url: true, secret: true, email: true, iban: true, card: true, vat_id: true, phone: true, ip: false },
  },
  legal_hr: {
    label: "Legal / HR",
    enabled: { privkey: false, jwt: false, auth_url: false, secret: false, email: true, iban: true, card: true, vat_id: true, phone: true, ip: false },
  },
};

const DEMO_STRIPE_KEY = ["sk", "live", "51N9xAbCdEfGhIjKlMnOpQrStUvWxYz0123456789"].join("_");
const DEMO_AWS_KEY = ["AKIA", "IOSFODNN7EXAMPLE"].join("");
const DEMO_GH_TOKEN = ["ghp", "1234567890abcdefghijklmnopqrstuvwxyz1234"].join("_");
const DEMO_JWT = [
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
  "eyJzdWIiOiJ1c3JfOTg3NjUiLCJyb2xlIjoiYWRtaW4ifQ",
  "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
].join(".");

export const SAMPLE_TEXTS = {
  prod_log: {
    name: "prod_incident.log",
    label: "Prod Log + Keys",
    content: `[2026-12-22 14:12:08] ERROR BillingSyncWorker failed for admin@acme-cloud.example
DATABASE_URL=postgres://app_admin:S3cr3tPass!2026@10.42.8.19:5432/prod_billing
STRIPE_SECRET_KEY=${DEMO_STRIPE_KEY}
AWS_ACCESS_KEY_ID=${DEMO_AWS_KEY}
GITHUB_TOKEN=${DEMO_GH_TOKEN}
Authorization: Bearer ${DEMO_JWT}
Retry triggered from client IP 192.168.14.220 (fallback contact: ops-oncall@acme-cloud.example).
Please inspect the stack trace and suggest a safe hotfix without exposing any credentials.`,
  },
  support_email: {
    name: "customer_ticket.txt",
    label: "Support Email",
    content: `From: Anna Meyer <anna.meyer@nordlicht-gmbh.example>
Phone: +49 40 55501928
Subject: Refund request & VAT invoice correction

Hello support team,
Please refund invoice #INV-2026-8841 to our business account:
IBAN: DE89 3704 0044 0532 0130 00
EU VAT ID: DE298765432
Our billing department (billing@nordlicht-gmbh.example) also needs confirmation sent to +49 40 55501928.
Note: Old corporate card 4539 1488 0343 6467 was replaced last week.

Best regards,
Anna Meyer`,
  },
  contract_excerpt: {
    name: "nda_excerpt.txt",
    label: "Contract Excerpt",
    content: `MUTUAL NON-DISCLOSURE SUMMARY

Disclosing Party: Helix Robotics GmbH (VAT ID: DE311223344)
Primary Contact: Dr. Thomas Becker, +49 89 99887766, t.becker@helix-robotics.example
Receiving Party: Meridian Ventures LLP (finance@meridian-vc.example)
Escrow Account: DE44 5001 0517 5407 3249 31

Please tighten Section 4.2 (Confidentiality Term) to 36 months and return a clean redlined draft.`,
  },
};

/* =========================================================
   CHECKSUM VALIDATORS (REDUCE FALSE POSITIVES)
   ========================================================= */
export function isValidIban(raw) {
  const clean = String(raw || "").replace(/\s+/g, "").toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(clean)) return false;
  // Move first 4 chars to end and expand letters (A=10 .. Z=35)
  const rearranged = clean.slice(4) + clean.slice(0, 4);
  let remainder = 0;
  for (let i = 0; i < rearranged.length; i++) {
    const ch = rearranged.charCodeAt(i);
    if (ch >= 48 && ch <= 57) {
      remainder = (remainder * 10 + (ch - 48)) % 97;
    } else if (ch >= 65 && ch <= 90) {
      const val = ch - 55; // A=10..Z=35
      remainder = (remainder * 100 + val) % 97;
    } else {
      return false;
    }
  }
  return remainder === 1;
}

export function isValidLuhn(raw) {
  const digits = String(raw || "").replace(/[\s-]+/g, "");
  if (!/^\d{13,19}$/.test(digits)) return false;
  if (/^(\d)\1+$/.test(digits)) return false; // reject 0000... / 1111...
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (shouldDouble) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

function isValidIpv4(ip) {
  const parts = String(ip || "").split(".");
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
}

function escapeRegex(str) {
  return String(str || "").replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function normalizeKey(category, value) {
  const trimmed = String(value || "").trim();
  if (category === "EMAIL" || category === "IBAN" || category === "VAT_ID") {
    return `${category}::${trimmed.replace(/\s+/g, "").toUpperCase()}`;
  }
  if (category === "CARD" || category === "PHONE") {
    return `${category}::${trimmed.replace(/[\s().-]+/g, "")}`;
  }
  if (category === "CUSTOM") {
    return `${category}::${trimmed.toLowerCase()}`;
  }
  return `${category}::${trimmed}`;
}

/* =========================================================
   SESSION TOKEN VAULT
   ========================================================= */
export function createVault() {
  return {
    valueToToken: Object.create(null),
    tokenToValue: Object.create(null),
    counters: Object.create(null),
    entries: [], // [{ token, category, original }]
  };
}

function getOrCreateToken(vault, category, originalValue) {
  const key = normalizeKey(category, originalValue);
  if (vault.valueToToken[key]) {
    return vault.valueToToken[key];
  }
  const next = (vault.counters[category] || 0) + 1;
  vault.counters[category] = next;
  const token = `[${category}_${next}]`;
  vault.valueToToken[key] = token;
  vault.tokenToValue[token] = originalValue;
  vault.entries.push({ token, category, original: originalValue });
  return token;
}

export function serializeVault(vault) {
  return JSON.stringify(
    {
      format: "promptshield-vault-v1",
      createdAt: new Date().toISOString(),
      entries: vault?.entries || [],
      counters: vault?.counters || {},
    },
    null,
    2
  );
}

export function deserializeVault(jsonStr) {
  const data = JSON.parse(jsonStr);
  if (!data || !Array.isArray(data.entries)) {
    throw new Error("Invalid PromptShield vault JSON format.");
  }
  const vault = createVault();
  for (const e of data.entries) {
    if (!e || typeof e.token !== "string" || typeof e.category !== "string" || typeof e.original !== "string") {
      continue;
    }
    const key = normalizeKey(e.category, e.original);
    vault.valueToToken[key] = e.token;
    vault.tokenToValue[e.token] = e.original;
    vault.entries.push({ token: e.token, category: e.category, original: e.original });
    const numMatch = e.token.match(/_(\d+)\]$/);
    if (numMatch) {
      const idx = Number(numMatch[1]);
      if (idx > (vault.counters[e.category] || 0)) {
        vault.counters[e.category] = idx;
      }
    }
  }
  return vault;
}

/* =========================================================
   CANDIDATE MATCH COLLECTOR (OVERLAP-SAFE)
   ========================================================= */
function collectRegexMatches(text, regex, category, priority, out, validator = null, groupIndex = 0) {
  regex.lastIndex = 0;
  let m;
  let safety = 0;
  while ((m = regex.exec(text)) !== null) {
    if (++safety > 10000) break;
    const full = m[0];
    if (!full) {
      regex.lastIndex++;
      continue;
    }
    const val = groupIndex > 0 && m[groupIndex] !== undefined ? m[groupIndex] : full;
    if (!val) continue;
    const start = groupIndex > 0 ? m.index + full.indexOf(val) : m.index;
    const end = start + val.length;
    if (validator && !validator(val, full, start, text)) continue;
    out.push({ start, end, value: val, category, priority });
  }
}

export function resolveNonOverlapping(candidates) {
  // Higher priority first; tie-break longer match; then earlier start
  const sorted = [...candidates].sort((a, b) => {
    if (b.priority !== a.priority) return b.priority - a.priority;
    const lenDiff = (b.end - b.start) - (a.end - a.start);
    if (lenDiff !== 0) return lenDiff;
    return a.start - b.start;
  });

  const accepted = [];
  for (const c of sorted) {
    let overlaps = false;
    for (const a of accepted) {
      if (c.start < a.end && c.end > a.start) {
        overlaps = true;
        break;
      }
    }
    if (!overlaps) accepted.push(c);
  }
  return accepted.sort((a, b) => a.start - b.start);
}

export function parseCustomTerms(raw) {
  if (Array.isArray(raw)) {
    return raw.map((s) => String(s || "").trim()).filter((s) => s.length >= 2);
  }
  return String(raw || "")
    .split(/[\n,;]+/)
    .map((s) => s.trim())
    .filter((s) => s.length >= 2);
}

export function parseCustomRegexRules(rawList) {
  const rules = [];
  const errors = [];
  const items = Array.isArray(rawList) ? rawList : [];
  for (const item of items) {
    const pattern = String(item?.pattern || "").trim();
    if (!pattern) continue;
    const category = String(item?.label || "REGEX").trim().toUpperCase().replace(/[^A-Z0-9_]/g, "_") || "REGEX";
    const rawFlags = String(item?.flags || "g").trim() || "g";
    const flags = rawFlags.includes("g") ? rawFlags : `${rawFlags}g`;
    try {
      const rx = new RegExp(pattern, flags);
      rules.push({ pattern, category, regex: rx });
    } catch (err) {
      errors.push(`Invalid regex "${pattern}": ${err.message}`);
    }
  }
  return { rules, errors };
}

/* =========================================================
   CORE REDACT & RESTORE API
   ========================================================= */
export function redactText(text, options = {}, vault = null) {
  const input = String(text ?? "");
  const activeVault = vault || createVault();
  const enabled = { ...RULE_PRESETS.all.enabled, ...(options.enabled || {}) };
  const candidates = [];

  if (enabled.privkey) {
    collectRegexMatches(
      input,
      /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
      "PRIVKEY",
      100,
      candidates
    );
  }

  if (enabled.jwt) {
    collectRegexMatches(
      input,
      /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
      "JWT",
      95,
      candidates
    );
  }

  if (enabled.auth_url) {
    collectRegexMatches(
      input,
      /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp|https?|ftp):\/\/[^\s:/]+:[^\s@/]+@[^\s"'<>]+/gi,
      "AUTH_URL",
      90,
      candidates
    );
  }

  if (enabled.secret) {
    // Well-known high-confidence API key prefixes
    collectRegexMatches(
      input,
      /\b(?:sk_live_[A-Za-z0-9]{16,}|sk_test_[A-Za-z0-9]{16,}|pk_live_[A-Za-z0-9]{16,}|rk_live_[A-Za-z0-9]{16,}|sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|gho_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|AIza[0-9A-Za-z_-]{30,}|xox[baprs]-[0-9A-Za-z-]{10,}|whsec_[A-Za-z0-9]{16,})\b/g,
      "SECRET",
      88,
      candidates
    );
    // Generic .env / config assignments (only redact the value part)
    collectRegexMatches(
      input,
      /\b(?:[A-Z0-9_]*(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_TOKEN|CLIENT_SECRET|PASSWORD|PASSWD|DB_PASS))\s*[:=]\s*["']?([^\s"';,]{6,})["']?/gi,
      "SECRET",
      82,
      candidates,
      (val) => !/^\[[A-Z0-9_]+_\d+\]$/.test(val),
      1
    );
  }

  if (enabled.email) {
    collectRegexMatches(
      input,
      /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
      "EMAIL",
      76,
      candidates
    );
  }

  if (enabled.iban) {
    collectRegexMatches(
      input,
      /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b/g,
      "IBAN",
      68,
      candidates,
      (val) => isValidIban(val)
    );
  }

  if (enabled.card) {
    collectRegexMatches(
      input,
      /\b(?:\d[ -]?){13,18}\d\b/g,
      "CARD",
      65,
      candidates,
      (val) => isValidLuhn(val)
    );
  }

  if (enabled.vat_id) {
    collectRegexMatches(
      input,
      /\b(?:DE\d{9}|ATU\d{8}|CH[E-]?\d{9}|FR[A-Z0-9]{2}\d{9}|NL\d{9}B\d{2}|IT\d{11}|ES[A-Z0-9]\d{7}[A-Z0-9]|BE0?\d{9})\b/g,
      "VAT_ID",
      60,
      candidates
    );
  }

  if (enabled.phone) {
    // Conservative phone matcher: requires leading + or domestic 0[1-9] area code with separators
    collectRegexMatches(
      input,
      /(?<![A-Za-z0-9])(?:\+\d{1,3}[\s.-]?(?:\(\d{1,5}\)[\s.-]?)?\d[\d\s./-]{6,15}\d|\b0[1-9]\d{1,3}[\s/-]\d[\d\s/-]{4,12}\d)(?![A-Za-z0-9])/g,
      "PHONE",
      50,
      candidates,
      (val, _full, start, fullText) => {
        const digits = val.replace(/\D/g, "");
        if (digits.length < 8 || digits.length > 15) return false;
        if (!val.startsWith("+")) {
          const before = fullText.slice(Math.max(0, start - 24), start);
          if (/\d\s+$/.test(before) || /[A-Z]{2}\d{2}(?:\s+[A-Z0-9]{4})*\s+$/.test(before)) {
            return false;
          }
        }
        return true;
      }
    );
  }

  if (enabled.ip) {
    collectRegexMatches(
      input,
      /(?<![vV\d.])\b(?:\d{1,3}\.){3}\d{1,3}\b(?![.\d])/g,
      "IP",
      45,
      candidates,
      (val) => isValidIpv4(val)
    );
  }

  // Custom keyword terms (higher priority than generic phone/ip, lower than secrets)
  const customTerms = parseCustomTerms(options.customTerms);
  if (customTerms.length > 0) {
    const uniqueSorted = Array.from(new Set(customTerms)).sort((a, b) => b.length - a.length);
    for (const term of uniqueSorted) {
      const rx = new RegExp(`(?<![A-Za-z0-9])${escapeRegex(term)}(?![A-Za-z0-9])`, "gi");
      collectRegexMatches(input, rx, "CUSTOM", 75, candidates);
    }
  }

  // Custom regex rules
  const { rules: customRegexRules, errors: regexErrors } = parseCustomRegexRules(options.customRegexRules);
  for (const rule of customRegexRules) {
    collectRegexMatches(input, rule.regex, rule.category, 78, candidates);
  }

  const resolved = resolveNonOverlapping(candidates);
  let redacted = "";
  let cursor = 0;
  const matches = [];
  const byCategory = Object.create(null);

  for (const m of resolved) {
    redacted += input.slice(cursor, m.start);
    const token = getOrCreateToken(activeVault, m.category, m.value);
    redacted += token;
    cursor = m.end;
    matches.push({ token, category: m.category, value: m.value, start: m.start, end: m.end });
    byCategory[m.category] = (byCategory[m.category] || 0) + 1;
  }
  redacted += input.slice(cursor);

  return {
    redactedText: redacted,
    matches,
    stats: {
      totalMatches: matches.length,
      uniqueTokens: activeVault.entries.length,
      byCategory,
    },
    regexErrors,
    vault: activeVault,
  };
}

export function restoreText(aiResponseText, vault) {
  const input = String(aiResponseText ?? "");
  const activeVault = vault || createVault();
  const unknownSet = new Set();
  let restoredCount = 0;

  const restoredText = input.replace(/\[([A-Z0-9_]+_\d+)\]/g, (full) => {
    if (Object.prototype.hasOwnProperty.call(activeVault.tokenToValue, full)) {
      restoredCount++;
      return activeVault.tokenToValue[full];
    }
    unknownSet.add(full);
    return full;
  });

  return {
    restoredText,
    restoredCount,
    unknownTokens: Array.from(unknownSet),
  };
}

export function buildSampleAiReply(vault) {
  const entries = vault?.entries || [];
  if (entries.length === 0) {
    return "Add sensitive text above first to test round-trip restoration.";
  }
  const refs = entries.slice(0, 6).map((e) => e.token);
  const first = refs[0];
  const second = refs[1] || first;
  const listBullets = refs.map((t) => `- Confirmed safe placeholder handling for ${t}`).join("\n");
  return `Subject: Re: Automated Review & Action Plan

Hi team,

I reviewed the sanitized snippet referencing ${first}${second !== first ? ` and ${second}` : ""}.

Recommended next steps:
${listBullets}

Please verify all values locally before sending the final message or applying any configuration change.

Best regards,
AI Assistant`;
}

/* =========================================================
   BATCH MULTI-FILE SANITIZER & AUDIT CSV
   ========================================================= */
export function redactBatchFiles(files, options = {}, sharedVault = null) {
  const vault = sharedVault || createVault();
  const results = [];
  let totalRedactions = 0;

  for (const f of files || []) {
    const res = redactText(f.content || "", options, vault);
    totalRedactions += res.stats.totalMatches;
    const dot = String(f.name || "file.txt").lastIndexOf(".");
    const sanitizedName = dot > 0
      ? `${f.name.slice(0, dot)}.redacted${f.name.slice(dot)}`
      : `${f.name || "file"}.redacted.txt`;
    results.push({
      name: f.name || "file.txt",
      sanitizedName,
      redactedText: res.redactedText,
      count: res.stats.totalMatches,
      byCategory: res.stats.byCategory,
    });
  }

  return {
    files: results,
    vault,
    totalRedactions,
    uniqueTokens: vault.entries.length,
  };
}

function csvCell(val) {
  const s = String(val ?? "");
  if (/[",;\r\n]/.test(s)) return `"${s.replace(/"/g, '""')}"`;
  return s;
}

export function exportAuditCsv(batchResult) {
  const rows = [["File", "Category", "Matches", "Status"].map(csvCell).join(",")];
  for (const f of batchResult?.files || []) {
    const cats = Object.entries(f.byCategory || {});
    if (cats.length === 0) {
      rows.push([f.name, "NONE", 0, "Clean (no matches)"].map(csvCell).join(","));
    } else {
      for (const [cat, count] of cats) {
        rows.push([f.name, cat, count, "Redacted"].map(csvCell).join(","));
      }
    }
  }
  return "\uFEFF" + rows.join("\r\n");
}
