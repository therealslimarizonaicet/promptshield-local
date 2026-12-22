import {
  DETECTOR_DEFS,
  RULE_PRESETS,
  SAMPLE_TEXTS,
  PROMPTSHIELD_GUMROAD_PRO_URL,
  createVault,
  redactText,
  restoreText,
  buildSampleAiReply,
  redactBatchFiles,
  exportAuditCsv,
  serializeVault,
  deserializeVault,
  parseCustomTerms,
} from "./promptshield-core.js";

const IS_PRO = typeof window !== "undefined" && window.__PROMPTSHIELD_PRO_EDITION__ === true;
const FREE_CHAR_LIMIT = 5000;
const FREE_CUSTOM_TERMS_LIMIT = 3;
const FREE_BATCH_FILES_LIMIT = 1;

const state = {
  isPro: IS_PRO,
  preset: "all",
  enabled: { ...RULE_PRESETS.all.enabled },
  customTerms: "",
  customRegexRules: [
    { label: "TICKET", pattern: "", flags: "g" },
  ],
  maskValues: true,
  activeVault: createVault(),
  lastRedacted: "",
  lastRestored: "",
  batchInputFiles: [],
  lastBatchResult: null,
};

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function downloadFile(filename, content, mime = "text/plain;charset=utf-8") {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function copyText(text, btn, defaultLabel) {
  try {
    await navigator.clipboard.writeText(text);
    const orig = btn.textContent;
    btn.textContent = "Copied";
    setTimeout(() => (btn.textContent = defaultLabel || orig), 1400);
  } catch {
    alert("Clipboard unavailable — please select and copy manually.");
  }
}

function categoryStyle(cat) {
  if (["PRIVKEY", "JWT", "AUTH_URL", "SECRET"].includes(cat)) return { chip: "tok-secret", hl: "hl-secret" };
  if (["IBAN", "CARD", "VAT_ID"].includes(cat)) return { chip: "tok-finance", hl: "hl-finance" };
  if (["CUSTOM"].includes(cat)) return { chip: "tok-custom", hl: "hl-custom" };
  return { chip: "tok-pii", hl: "hl-pii" };
}

function maskSecret(val) {
  const s = String(val || "");
  if (s.length <= 4) return "••••";
  return `${s.slice(0, 2)}••••${s.slice(-2)}`;
}

function highlightTokensHtml(text) {
  const escaped = escapeHtml(text);
  return escaped.replace(/\[([A-Z0-9_]+)_(\d+)\]/g, (full, cat) => {
    const cls = categoryStyle(cat).hl;
    return `<span class="hl-token ${cls}">${full}</span>`;
  });
}

function getEffectiveOptions() {
  const allTerms = parseCustomTerms(state.customTerms);
  const effectiveTerms = state.isPro ? allTerms : allTerms.slice(0, FREE_CUSTOM_TERMS_LIMIT);
  const effectiveRegex = state.isPro ? state.customRegexRules.filter((r) => r.pattern.trim()) : [];
  return {
    enabled: state.enabled,
    customTerms: effectiveTerms,
    customRegexRules: effectiveRegex,
  };
}

function switchToTab(name) {
  document.querySelectorAll(".tab-btn").forEach((b) => {
    const active = b.dataset.tab === name;
    b.classList.toggle("active", active);
    b.setAttribute("aria-selected", String(active));
  });
  document.querySelectorAll(".tab-panel").forEach((p) => {
    p.classList.toggle("active", p.id === `tab-${name}`);
  });
}

function updateEditionUi() {
  const btn = document.getElementById("openProBtn");
  const batchSub = document.getElementById("batchSubtitle");
  const rulesSub = document.getElementById("rulesSubtitle");
  if (state.isPro) {
    btn.textContent = "Pro Offline Active";
    btn.classList.add("active-pro");
    document.querySelectorAll(".compare-section, .faq-section").forEach((el) => el.classList.add("hidden"));
    batchSub.textContent = "Pro Offline Edition active: sanitize unlimited files with a shared consistent token vault, CSV audit report, and JSON vault export.";
    rulesSub.textContent = "Pro Offline Edition active: all built-in detectors, unlimited custom entities, custom regex rules, and profile JSON export/import unlocked.";
  } else {
    btn.textContent = "Get Pro ($19)";
    btn.classList.remove("active-pro");
    document.querySelectorAll(".compare-section, .faq-section").forEach((el) => el.classList.remove("hidden"));
  }
}

function openProModal() {
  document.getElementById("proUpsellBody").classList.toggle("hidden", state.isPro);
  document.getElementById("proActiveBody").classList.toggle("hidden", !state.isPro);
  document.getElementById("checkoutLink").href = PROMPTSHIELD_GUMROAD_PRO_URL;
  document.getElementById("proDialog").showModal();
}

/* =========================================================
   TAB 1: LIVE REDACT & RESTORE
   ========================================================= */
function runRedaction() {
  const rawEl = document.getElementById("rawInput");
  let raw = rawEl.value || "";
  const banner = document.getElementById("freeLimitBanner");
  let notice = "";

  if (!state.isPro && raw.length > FREE_CHAR_LIMIT) {
    notice = `Free edition caps live input at ${FREE_CHAR_LIMIT.toLocaleString()} characters. Showing redacted preview for the first ${FREE_CHAR_LIMIT.toLocaleString()} chars — upgrade to Pro ($19 one-time) for unlimited text & batch files.`;
    raw = raw.slice(0, FREE_CHAR_LIMIT);
  }
  const allTermsCount = parseCustomTerms(state.customTerms).length;
  if (!state.isPro && allTermsCount > FREE_CUSTOM_TERMS_LIMIT) {
    const tMsg = `Free edition applies the first ${FREE_CUSTOM_TERMS_LIMIT} custom terms (Pro: unlimited).`;
    notice = notice ? `${notice} ${tMsg}` : tMsg;
  }
  if (notice) {
    banner.textContent = notice;
    banner.classList.remove("hidden");
  } else {
    banner.classList.add("hidden");
  }

  document.getElementById("rawCharMeta").textContent = `${rawEl.value.length.toLocaleString()} chars`;

  const res = redactText(raw, getEffectiveOptions(), createVault());
  state.activeVault = res.vault;
  state.lastRedacted = res.redactedText;

  const outEl = document.getElementById("redactedOutput");
  if (!raw.trim()) {
    outEl.textContent = "Redacted output appears here automatically...";
  } else {
    outEl.innerHTML = highlightTokensHtml(res.redactedText);
  }

  const countPill = document.getElementById("redactedCountPill");
  countPill.textContent = `${res.stats.totalMatches} redacted`;
  countPill.className = res.stats.totalMatches > 0 ? "status-pill ok" : "status-pill neutral";

  const strip = document.getElementById("categoryStrip");
  const entries = Object.entries(res.stats.byCategory);
  strip.innerHTML = entries
    .map(([cat, count]) => `<span class="tok-chip ${categoryStyle(cat).chip}">${escapeHtml(cat)} × ${count}</span>`)
    .join("");

  renderRegexErrors(res.regexErrors || []);
  renderVaultTable();
  runRestore();
}

function renderVaultTable() {
  const entries = state.activeVault?.entries || [];
  const pill = document.getElementById("vaultCountPill");
  pill.textContent = `${entries.length} token${entries.length === 1 ? "" : "s"}`;
  pill.className = entries.length > 0 ? "status-pill ok" : "status-pill neutral";

  const body = document.getElementById("vaultTableBody");
  if (!entries.length) {
    body.innerHTML = '<tr><td colspan="3" style="color:var(--muted);">No tokens mapped yet.</td></tr>';
    return;
  }
  body.innerHTML = entries
    .map((e) => {
      const cls = categoryStyle(e.category).chip;
      const valHtml = state.maskValues
        ? `<span class="masked-blur">${escapeHtml(maskSecret(e.original))}</span>`
        : `<span class="mono-val">${escapeHtml(e.original)}</span>`;
      return `<tr>
        <td><span class="tok-chip ${cls}">${escapeHtml(e.token)}</span></td>
        <td>${escapeHtml(e.category)}</td>
        <td>${valHtml}</td>
      </tr>`;
    })
    .join("");
}

function runRestore() {
  const aiText = document.getElementById("aiReplyInput").value || "";
  const outEl = document.getElementById("restoredOutput");
  const pill = document.getElementById("restoredCountPill");
  const warnEl = document.getElementById("unknownTokenWarn");

  if (!aiText.trim()) {
    state.lastRestored = "";
    outEl.textContent = "Restored reply with your original values appears here locally...";
    pill.textContent = "0 restored";
    pill.className = "status-pill neutral";
    warnEl.classList.add("hidden");
    return;
  }

  const res = restoreText(aiText, state.activeVault);
  state.lastRestored = res.restoredText;
  outEl.textContent = res.restoredText;
  pill.textContent = `${res.restoredCount} restored`;
  pill.className = res.restoredCount > 0 ? "status-pill ok" : "status-pill neutral";

  if (res.unknownTokens.length > 0) {
    warnEl.textContent = `Unknown tokens left unchanged: ${res.unknownTokens.join(", ")}`;
    warnEl.classList.remove("hidden");
  } else {
    warnEl.classList.add("hidden");
  }
}

/* =========================================================
   TAB 2: BATCH MULTI-FILE SANITIZER
   ========================================================= */
function processBatch() {
  const contentEl = document.getElementById("batchContent");
  const noticeEl = document.getElementById("batchNotice");
  if (!state.batchInputFiles.length) {
    contentEl.classList.add("hidden");
    noticeEl.classList.add("hidden");
    state.lastBatchResult = null;
    return;
  }

  let filesToRun = state.batchInputFiles;
  if (!state.isPro && filesToRun.length > FREE_BATCH_FILES_LIMIT) {
    noticeEl.textContent = `Free preview processed 1 of ${filesToRun.length} files. Upgrade to Pro ($19 one-time) for unlimited multi-file sanitization with a shared token vault.`;
    noticeEl.classList.remove("hidden");
    filesToRun = filesToRun.slice(0, FREE_BATCH_FILES_LIMIT);
  } else {
    noticeEl.classList.add("hidden");
  }

  const result = redactBatchFiles(filesToRun, getEffectiveOptions());
  state.lastBatchResult = result;

  contentEl.classList.remove("hidden");
  document.getElementById("bFiles").textContent = String(result.files.length);
  document.getElementById("bTotal").textContent = String(result.totalRedactions);
  document.getElementById("bUnique").textContent = String(result.uniqueTokens);

  const tbody = document.getElementById("batchTableBody");
  tbody.innerHTML = result.files
    .map((f, idx) => {
      const topCats = Object.entries(f.byCategory)
        .map(([cat, count]) => `<span class="tok-chip ${categoryStyle(cat).chip}" style="margin-right:4px;">${escapeHtml(cat)}:${count}</span>`)
        .join("");
      return `<tr>
        <td><strong>${escapeHtml(f.name)}</strong></td>
        <td class="mono-val">${escapeHtml(f.sanitizedName)}</td>
        <td class="num"><strong>${f.count}</strong></td>
        <td>${topCats || '<span style="color:var(--muted);">Clean</span>'}</td>
        <td class="num"><button type="button" class="btn btn-sm" data-dl-batch="${idx}">Download</button></td>
      </tr>`;
    })
    .join("");

  tbody.querySelectorAll("[data-dl-batch]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const item = state.lastBatchResult.files[Number(btn.dataset.dlBatch)];
      downloadFile(item.sanitizedName, item.redactedText, "text/plain;charset=utf-8");
    });
  });
}

async function addBatchFiles(fileList) {
  for (const f of Array.from(fileList || [])) {
    const content = await f.text();
    state.batchInputFiles.push({ name: f.name, content });
  }
  processBatch();
}

/* =========================================================
   TAB 3: RULES & CUSTOM REGEX
   ========================================================= */
function renderDetectorGrid() {
  const grid = document.getElementById("detectorGrid");
  grid.innerHTML = DETECTOR_DEFS.map((d) => {
    const checked = state.enabled[d.id] ? "checked" : "";
    return `<label class="detector-item">
      <div>
        <div class="detector-label">${escapeHtml(d.label)}</div>
        <div class="detector-cat">[${escapeHtml(d.category)}_N]</div>
      </div>
      <input type="checkbox" data-detector="${escapeHtml(d.id)}" ${checked} />
    </label>`;
  }).join("");

  grid.querySelectorAll("[data-detector]").forEach((cb) => {
    cb.addEventListener("change", () => {
      state.enabled[cb.dataset.detector] = cb.checked;
      document.querySelectorAll(".preset-pill").forEach((p) => p.classList.remove("active"));
      runRedaction();
      processBatch();
    });
  });
}

function renderRegexRules() {
  const wrap = document.getElementById("regexRulesWrap");
  wrap.innerHTML = state.customRegexRules
    .map(
      (r, idx) => `<div class="regex-row" data-rx-idx="${idx}">
        <input type="text" data-rx-field="label" value="${escapeHtml(r.label)}" placeholder="LABEL" />
        <input type="text" data-rx-field="pattern" value="${escapeHtml(r.pattern)}" placeholder="e.g. \\bPROJ-\\d{4}\\b" class="mono-val" />
        <input type="text" data-rx-field="flags" value="${escapeHtml(r.flags || "g")}" placeholder="gi" />
        <button type="button" class="btn btn-sm btn-danger" data-rx-remove="${idx}" aria-label="Remove">×</button>
      </div>`
    )
    .join("");

  wrap.querySelectorAll("input").forEach((inp) => {
    inp.addEventListener("input", () => {
      if (!state.isPro) return openProModal();
      const idx = Number(inp.closest(".regex-row").dataset.rxIdx);
      state.customRegexRules[idx][inp.dataset.rxField] = inp.value;
      runRedaction();
      processBatch();
    });
  });

  wrap.querySelectorAll("[data-rx-remove]").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (!state.isPro) return openProModal();
      state.customRegexRules.splice(Number(btn.dataset.rxRemove), 1);
      renderRegexRules();
      runRedaction();
      processBatch();
    });
  });
}

function renderRegexErrors(errors) {
  const box = document.getElementById("regexErrorsBox");
  if (!errors.length) {
    box.classList.add("hidden");
    return;
  }
  box.textContent = errors.join(" | ");
  box.classList.remove("hidden");
}

function syncCustomTerms(val) {
  state.customTerms = val;
  const quick = document.getElementById("quickCustomTerms");
  const area = document.getElementById("customTermsArea");
  if (quick.value !== val) quick.value = val;
  if (area.value !== val) area.value = val;
  const count = parseCustomTerms(val).length;
  const meta = document.getElementById("customTermsMeta");
  meta.textContent = `${count} term${count === 1 ? "" : "s"}`;
  meta.className = count > 0 ? "status-pill ok" : "status-pill neutral";
}

function init() {
  updateEditionUi();
  renderDetectorGrid();
  renderRegexRules();

  // Tabs
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchToTab(btn.dataset.tab));
  });

  // Presets
  document.querySelectorAll(".preset-pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      const p = RULE_PRESETS[pill.dataset.preset];
      if (!p) return;
      state.preset = pill.dataset.preset;
      state.enabled = { ...p.enabled };
      document.querySelectorAll(".preset-pill").forEach((b) => b.classList.toggle("active", b === pill));
      renderDetectorGrid();
      runRedaction();
      processBatch();
    });
  });

  // Samples & Clear
  const loadSample = (key, defaultCustom = "") => {
    document.getElementById("rawInput").value = SAMPLE_TEXTS[key].content;
    syncCustomTerms(defaultCustom);
    document.getElementById("aiReplyInput").value = "";
    runRedaction();
  };
  document.getElementById("sampleProdBtn").addEventListener("click", () => loadSample("prod_log", "acme-cloud"));
  document.getElementById("sampleEmailBtn").addEventListener("click", () => loadSample("support_email", "Anna Meyer"));
  document.getElementById("sampleContractBtn").addEventListener("click", () => loadSample("contract_excerpt", "Helix Robotics GmbH, Meridian Ventures LLP, Dr. Thomas Becker"));
  document.getElementById("clearSessionBtn").addEventListener("click", () => {
    document.getElementById("rawInput").value = "";
    document.getElementById("aiReplyInput").value = "";
    syncCustomTerms("");
    runRedaction();
  });

  // Live typing & drag-drop on raw input
  const rawEl = document.getElementById("rawInput");
  rawEl.addEventListener("input", runRedaction);
  rawEl.addEventListener("dragover", (e) => e.preventDefault());
  rawEl.addEventListener("drop", async (e) => {
    e.preventDefault();
    const f = e.dataTransfer.files?.[0];
    if (!f) return;
    rawEl.value = await f.text();
    runRedaction();
  });
  document.getElementById("loadRawFileBtn").addEventListener("click", () => document.getElementById("rawFileInput").click());
  document.getElementById("rawFileInput").addEventListener("change", async (e) => {
    const f = e.target.files?.[0];
    if (!f) return;
    rawEl.value = await f.text();
    e.target.value = "";
    runRedaction();
  });

  // Custom terms sync
  document.getElementById("quickCustomTerms").addEventListener("input", (e) => {
    syncCustomTerms(e.target.value);
    runRedaction();
    processBatch();
  });
  document.getElementById("customTermsArea").addEventListener("input", (e) => {
    syncCustomTerms(e.target.value);
    runRedaction();
    processBatch();
  });

  // Copy & download
  document.getElementById("copyRedactedBtn").addEventListener("click", (e) => {
    if (!state.lastRedacted) return;
    copyText(state.lastRedacted, e.currentTarget, "Copy Safe Prompt");
  });
  document.getElementById("downloadRedactedBtn").addEventListener("click", () => {
    if (!state.lastRedacted) return;
    downloadFile("promptshield-redacted.txt", state.lastRedacted);
  });

  // Restore
  document.getElementById("aiReplyInput").addEventListener("input", runRestore);
  document.getElementById("trySampleAiBtn").addEventListener("click", () => {
    if (!state.activeVault.entries.length) {
      loadSample("support_email", "Anna Meyer");
    }
    document.getElementById("aiReplyInput").value = buildSampleAiReply(state.activeVault);
    runRestore();
  });
  document.getElementById("copyRestoredBtn").addEventListener("click", (e) => {
    if (!state.lastRestored) return;
    copyText(state.lastRestored, e.currentTarget, "Copy Restored");
  });

  // Vault controls
  document.getElementById("toggleMaskBtn").addEventListener("click", (e) => {
    state.maskValues = !state.maskValues;
    e.currentTarget.textContent = state.maskValues ? "Reveal Values" : "Mask Values";
    renderVaultTable();
  });
  document.getElementById("exportVaultBtn").addEventListener("click", () => {
    if (!state.isPro) return openProModal();
    downloadFile("promptshield-vault.json", serializeVault(state.activeVault), "application/json");
  });
  document.getElementById("importVaultBtn").addEventListener("click", () => {
    if (!state.isPro) return openProModal();
    document.getElementById("importVaultInput").click();
  });
  document.getElementById("importVaultInput").addEventListener("change", async (e) => {
    const f = e.target.files?.[0];
    if (!f) return;
    try {
      state.activeVault = deserializeVault(await f.text());
      renderVaultTable();
      runRestore();
    } catch (err) {
      alert(err.message);
    }
    e.target.value = "";
  });

  // Batch controls
  const batchDrop = document.getElementById("batchDrop");
  const batchInput = document.getElementById("batchFileInput");
  batchDrop.addEventListener("click", () => batchInput.click());
  batchDrop.addEventListener("dragover", (e) => { e.preventDefault(); batchDrop.classList.add("dragover"); });
  batchDrop.addEventListener("dragleave", () => batchDrop.classList.remove("dragover"));
  batchDrop.addEventListener("drop", async (e) => {
    e.preventDefault();
    batchDrop.classList.remove("dragover");
    await addBatchFiles(e.dataTransfer.files);
  });
  batchInput.addEventListener("change", async (e) => {
    await addBatchFiles(e.target.files);
    e.target.value = "";
  });
  document.getElementById("batchPickBtn").addEventListener("click", () => batchInput.click());
  document.getElementById("batchLoadSamplesBtn").addEventListener("click", () => {
    state.batchInputFiles = [
      { name: SAMPLE_TEXTS.prod_log.name, content: SAMPLE_TEXTS.prod_log.content },
      { name: SAMPLE_TEXTS.support_email.name, content: SAMPLE_TEXTS.support_email.content },
    ];
    processBatch();
  });
  document.getElementById("batchClearBtn").addEventListener("click", () => {
    state.batchInputFiles = [];
    processBatch();
  });
  document.getElementById("exportAuditCsvBtn").addEventListener("click", () => {
    if (!state.isPro) return openProModal();
    if (!state.lastBatchResult) return;
    downloadFile("promptshield-audit.csv", exportAuditCsv(state.lastBatchResult), "text/csv;charset=utf-8");
  });
  document.getElementById("exportBatchVaultBtn").addEventListener("click", () => {
    if (!state.isPro) return openProModal();
    if (!state.lastBatchResult) return;
    downloadFile("promptshield-batch-vault.json", serializeVault(state.lastBatchResult.vault), "application/json");
  });

  // Rules controls
  document.getElementById("addRegexBtn").addEventListener("click", () => {
    if (!state.isPro) return openProModal();
    state.customRegexRules.push({ label: "CUSTOM_ID", pattern: "", flags: "g" });
    renderRegexRules();
  });
  document.getElementById("exportRulesBtn").addEventListener("click", () => {
    if (!state.isPro) return openProModal();
    const payload = JSON.stringify({ enabled: state.enabled, customTerms: state.customTerms, customRegexRules: state.customRegexRules }, null, 2);
    downloadFile("promptshield-rules.json", payload, "application/json");
  });
  document.getElementById("importRulesBtn").addEventListener("click", () => {
    if (!state.isPro) return openProModal();
    document.getElementById("importRulesInput").click();
  });
  document.getElementById("importRulesInput").addEventListener("change", async (e) => {
    const f = e.target.files?.[0];
    if (!f) return;
    try {
      const data = JSON.parse(await f.text());
      if (data.enabled) state.enabled = { ...RULE_PRESETS.all.enabled, ...data.enabled };
      if (typeof data.customTerms === "string") syncCustomTerms(data.customTerms);
      if (Array.isArray(data.customRegexRules)) state.customRegexRules = data.customRegexRules;
      renderDetectorGrid();
      renderRegexRules();
      runRedaction();
      processBatch();
    } catch (err) {
      alert(`Could not import rules: ${err.message}`);
    }
    e.target.value = "";
  });

  // Pro modal
  document.getElementById("openProBtn").addEventListener("click", openProModal);
  const compareBtn = document.getElementById("compareProBtn");
  if (compareBtn) compareBtn.addEventListener("click", openProModal);

  // Pre-load realistic sample cleanly for instant first impression
  loadSample("prod_log", "acme-cloud");
}

init();
