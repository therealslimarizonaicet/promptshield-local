# PromptShield Local

**100% offline, zero-dependency PII & secret redactor for AI prompts — with 1-click reply restoration.**

Strip sensitive logs, emails, API keys, JWTs, private keys, database URLs, IBANs, payment cards, and custom client names *locally in your browser* before pasting into ChatGPT, Claude, or Gemini — then paste the AI's reply back to restore your original values locally.

- **Zero cloud uploads** · Zero external scripts · Zero trackers · Zero accounts
- **Single-file HTML delivery** — double-click on Windows, macOS, or Linux (`file:///`)

---

## Live Downloads (Gumroad)
- **Free Offline Edition ($0+ / Pay What You Want):** https://mckartney.gumroad.com/l/promptshield-local-free
  - All built-in detectors + real checksum validation, live Redact & 1-click Restore, up to 5,000 chars, up to 3 custom terms, 1-file batch preview.
- **Pro Offline Edition ($19 one-time, no subscription):** https://mckartney.gumroad.com/l/promptshield-local-pro
  - Unlimited text length, unlimited multi-file batch sanitization with a shared consistent token vault, unlimited custom entities & custom regex rules, Audit CSV report export, and Vault / Rules JSON export & import.

---

## Core Engine Highlights
- **Overlap-safe priority matching:** Email addresses (`EMAIL`) and auth URLs (`AUTH_URL`) beat partial inner substrings so secrets or emails never leak half-redacted.
- **Real checksum validation:**
  - **ISO 13616 Mod-97** for IBAN bank accounts (rejects random numbers)
  - **Luhn checksum** for payment cards (avoids false positives on order IDs)
- **Supported detectors:** PEM Private Keys, JWTs, credentialed URLs (`postgres://`, `mongodb://`, `redis://`, etc.), API keys & `.env` secrets (`sk_live_`, `sk-`, `AKIA`, `ghp_`, `AIza`, `xox*`, `whsec_`), Emails, EU VAT IDs, Phone Numbers, IPv4s, Custom Keywords, and Custom Regex Rules.
- **Deterministic session vault:** Repeated values always map to the same token (e.g. `[EMAIL_1]`) across a prompt or multi-file batch.

---

## Run Core Tests Locally (Node.js)
```bash
node test_core.mjs
```
All **10/10** core tests pass with zero npm packages required.

---

## Honest Technical Disclaimer
Pattern- and checksum-based local redaction dramatically reduces accidental leaks of credentials and personal data, but no regex engine can guarantee 100% recall on arbitrary free-form prose or proprietary formats. Always review redacted output before pasting into any external service.

## License
MIT License — see [LICENSE](./LICENSE).
