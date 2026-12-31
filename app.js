/* ==========================================================================
   Private Document Review Studio — Client Application
   Zero external runtime dependencies. Pure Web Crypto + ES Modules.
   ========================================================================== */

const CATEGORIES = ["措辞润色", "数据核对", "内容增删", "结构逻辑", "图表公式", "排版格式", "其他"];
const PRIORITIES = [
  { id: "high", label: "必改" },
  { id: "normal", label: "建议" },
  { id: "low", label: "待讨论" },
];

const LS_KEY_PW = "rvw_studio_saved_key_v1";
const SS_KEY_PW = "rvw_studio_session_key_v1";

// ============================================================================
// 1. Web Crypto Engine (PBKDF2-SHA256 -> AES-256-GCM with AAD)
// ============================================================================
class VaultCrypto {
  constructor() {
    this.key = null;
    this.rev = "";
    this.blobUrls = new Map();
  }

  static b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  async unlock(passphrase) {
    const res = await fetch(`vault/kdf.json?t=${Date.now()}`, { cache: "no-store" });
    if (!res.ok) throw new Error("无法加载加密元数据 (vault/kdf.json)");
    const kdf = await res.json();
    const salt = VaultCrypto.b64ToBytes(kdf.salt);
    this.rev = kdf.rev || kdf.salt;

    const enc = new TextEncoder();
    const baseKey = await crypto.subtle.importKey(
      "raw",
      enc.encode(passphrase),
      "PBKDF2",
      false,
      ["deriveKey"]
    );

    this.key = await crypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt,
        iterations: kdf.iter,
        hash: "SHA-256",
      },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"]
    );

    const manifestBytes = await this.decryptFile("manifest.enc");
    const manifestJson = new TextDecoder().decode(manifestBytes);
    return JSON.parse(manifestJson);
  }

  async decryptFile(filename) {
    if (!this.key) throw new Error("Vault locked");
    const qs = this.rev ? `?v=${encodeURIComponent(this.rev)}` : "";
    const res = await fetch(`vault/${filename}${qs}`, { cache: "default" });
    if (!res.ok) throw new Error(`读取密文失败: ${filename}`);
    const buf = new Uint8Array(await res.arrayBuffer());
    if (buf.length < 28) throw new Error("密文格式损坏");
    const iv = buf.slice(0, 12);
    const ciphertext = buf.slice(12);
    const aad = new TextEncoder().encode(filename);

    const plain = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv, additionalData: aad },
      this.key,
      ciphertext
    );
    return new Uint8Array(plain);
  }

  getCachedBlobUrl(encName) {
    return this.blobUrls.get(encName) || null;
  }

  async getAssetBlobUrl(encName, mimeType) {
    if (this.blobUrls.has(encName)) return this.blobUrls.get(encName);
    const bytes = await this.decryptFile(encName);
    const blob = new Blob([bytes], { type: mimeType });
    const url = URL.createObjectURL(blob);
    this.blobUrls.set(encName, url);
    return url;
  }

  clear() {
    this.key = null;
    for (const url of this.blobUrls.values()) {
      URL.revokeObjectURL(url);
    }
    this.blobUrls.clear();
  }
}

// ============================================================================
// 2. Utility & Diff Helpers
// ============================================================================
function escHtml(s) {
  return String(s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function uid() {
  return "r_" + Date.now().toString(36) + "_" + Math.random().toString(36).slice(2, 7);
}

function tokenizeForDiff(text) {
  // Split into CJK single chars, Latin/number words, or punctuation/spaces
  const tokens = [];
  const re = /[\u4e00-\u9fff]|[A-Za-z0-9_.%-]+|\s+|./gu;
  let m;
  while ((m = re.exec(text)) !== null) tokens.push(m[0]);
  return tokens;
}

function computeDiff(oldStr, newStr) {
  if (oldStr === newStr) return [{ type: "eq", text: oldStr }];
  const a = tokenizeForDiff(oldStr);
  const b = tokenizeForDiff(newStr);

  // Trim common prefix & suffix
  let start = 0;
  while (start < a.length && start < b.length && a[start] === b[start]) start++;
  let endA = a.length - 1;
  let endB = b.length - 1;
  while (endA >= start && endB >= start && a[endA] === b[endB]) {
    endA--;
    endB--;
  }

  const midA = a.slice(start, endA + 1);
  const midB = b.slice(start, endB + 1);

  const ops = [];
  if (start > 0) ops.push({ type: "eq", text: a.slice(0, start).join("") });

  const n = midA.length;
  const m = midB.length;
  if (n === 0 && m > 0) {
    ops.push({ type: "ins", text: midB.join("") });
  } else if (m === 0 && n > 0) {
    ops.push({ type: "del", text: midA.join("") });
  } else if (n * m > 180000) {
    // Fallback for huge edits
    ops.push({ type: "del", text: midA.join("") });
    ops.push({ type: "ins", text: midB.join("") });
  } else {
    // DP LCS table
    const dp = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1));
    for (let i = n - 1; i >= 0; i--) {
      for (let j = m - 1; j >= 0; j--) {
        if (midA[i] === midB[j]) dp[i][j] = dp[i + 1][j + 1] + 1;
        else dp[i][j] = dp[i + 1][j] >= dp[i][j + 1] ? dp[i + 1][j] : dp[i][j + 1];
      }
    }
    let i = 0, j = 0;
    while (i < n && j < m) {
      if (midA[i] === midB[j]) {
        pushOp(ops, "eq", midA[i]);
        i++; j++;
      } else if (dp[i + 1][j] >= dp[i][j + 1]) {
        pushOp(ops, "del", midA[i]);
        i++;
      } else {
        pushOp(ops, "ins", midB[j]);
        j++;
      }
    }
    while (i < n) { pushOp(ops, "del", midA[i]); i++; }
    while (j < m) { pushOp(ops, "ins", midB[j]); j++; }
  }

  if (endA + 1 < a.length) {
    pushOp(ops, "eq", a.slice(endA + 1).join(""));
  }
  return ops;
}

function pushOp(ops, type, text) {
  if (!text) return;
  if (ops.length && ops[ops.length - 1].type === type) {
    ops[ops.length - 1].text += text;
  } else {
    ops.push({ type, text });
  }
}

function renderDiffHtml(oldStr, newStr) {
  return computeDiff(oldStr, newStr)
    .map((op) => {
      const t = escHtml(op.text);
      if (op.type === "del") return `<span class="diff-del">${t}</span>`;
      if (op.type === "ins") return `<span class="diff-ins">${t}</span>`;
      return t;
    })
    .join("");
}

function formatTime(iso) {
  const d = new Date(iso);
  const pad = (x) => String(x).padStart(2, "0");
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

// ============================================================================
// 3. Application State & Controller
// ============================================================================
const vault = new VaultCrypto();
let manifest = null;
let refsMap = new Map(); // refNum (int) -> text
let xrefIndex = new Map(); // "fig:3-1" | "tab:4-4" | "eq:4-1" -> { fileId, blockId }
let blockIndex = new Map(); // blockId -> { file, block }

let state = {
  annotations: [], // { id, kind: 'comment'|'suggest'|'global', fileId, blockId, section, startLine, endLine, quote, prefix, suffix, startOffset, endOffset, replacement, note, category, priority, resolved, createdAt }
  edits: {},       // blockId -> { blockId, fileId, section, startLine, endLine, originalRaw, editedRaw, note, resolved, updatedAt }
  reviewedFiles: {},
  activeFileId: null,
};

let ui = {
  leftOpen: true,
  rightOpen: true,
  pdfOpen: false,
  pdfUrl: null,
  pdfPage: 1,
  scopeFilter: "file", // "file" | "all"
  typeFilter: "all",   // "all" | "comment" | "suggest" | "edit" | "open"
  editingBlockId: null,
  diffViewBlocks: new Set(), // blocks currently showing diff instead of rendered edited text
  fontSize: 16.5,
  theme: "light",
  showGist: true,
  pendingSelection: null,
  composerMode: null,
  focusedAnnId: null,
};

// ============================================================================
// 4. Persistence
// ============================================================================
function stateKey() {
  return `rvw_studio_state_${manifest.docId}`;
}

function syncGistToggleUi() {
  const btn = document.getElementById("toggle-gist-btn");
  if (btn) btn.classList.toggle("active", ui.showGist);
  const canvas = document.getElementById("doc-canvas");
  if (canvas) canvas.classList.toggle("hide-gists", !ui.showGist);
}

function loadState() {
  const savedTheme = localStorage.getItem("rvw_studio_theme");
  if (savedTheme === "dark" || savedTheme === "light") {
    ui.theme = savedTheme;
    document.documentElement.dataset.theme = ui.theme;
  }
  const savedFont = parseFloat(localStorage.getItem("rvw_studio_fontsize"));
  if (savedFont >= 13 && savedFont <= 22) {
    ui.fontSize = savedFont;
    document.documentElement.style.setProperty("--doc-font-size", `${ui.fontSize}px`);
  }
  const savedGist = localStorage.getItem("rvw_studio_show_gist");
  if (savedGist === "0" || savedGist === "1") {
    ui.showGist = savedGist === "1";
  }
  syncGistToggleUi();

  try {
    const raw = localStorage.getItem(stateKey());
    if (raw) {
      const parsed = JSON.parse(raw);
      state.annotations = Array.isArray(parsed.annotations) ? parsed.annotations : [];
      state.edits = parsed.edits && typeof parsed.edits === "object" ? parsed.edits : {};
      state.reviewedFiles = parsed.reviewedFiles || {};
      state.activeFileId = parsed.activeFileId || manifest.files[0].id;
    } else {
      state.activeFileId = manifest.files[0].id;
    }
  } catch {
    state.activeFileId = manifest.files[0].id;
  }

  if (!manifest.files.some((f) => f.id === state.activeFileId)) {
    state.activeFileId = manifest.files[0].id;
  }
}

let saveTimer = null;
function saveState() {
  clearTimeout(saveTimer);
  const pill = document.getElementById("autosave-status");
  if (pill) pill.textContent = "保存中…";
  saveTimer = setTimeout(() => {
    try {
      localStorage.setItem(stateKey(), JSON.stringify(state));
      if (pill) pill.textContent = `已自动保存 ${formatTime(new Date().toISOString())}`;
    } catch {
      if (pill) pill.textContent = "本地保存受限";
    }
  }, 150);
}

function showToast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.remove("hidden");
  clearTimeout(el._t);
  el._t = setTimeout(() => el.classList.add("hidden"), 2400);
}

// ============================================================================
// 5. Indexing (Refs, Cross-Refs, Blocks)
// ============================================================================
function buildIndexes() {
  refsMap.clear();
  xrefIndex.clear();
  blockIndex.clear();

  for (const file of manifest.files) {
    for (const blk of file.blocks) {
      blockIndex.set(blk.id, { file, block: blk });
      if (blk.type === "ref") {
        const m = blk.raw.match(/^\[(\d+)\]\s*(.+)$/s);
        if (m) refsMap.set(parseInt(m[1], 10), m[2].trim());
      } else if (blk.type === "figure") {
        const m = (blk.caption || "").match(/^图\s*(\d+)\s*[-－]\s*(\d+)/);
        if (m) xrefIndex.set(`fig:${m[1]}-${m[2]}`, { fileId: file.id, blockId: blk.id });
      } else if (blk.type === "table_caption") {
        const m = blk.raw.match(/^表\s*(\d+)\s*[-－]\s*(\d+)/);
        if (m) xrefIndex.set(`tab:${m[1]}-${m[2]}`, { fileId: file.id, blockId: blk.id });
      } else if (blk.type === "formula") {
        const m = blk.raw.match(/[（(]\s*(\d+)\s*[-－]\s*(\d+)\s*[)）]\s*$/);
        if (m) xrefIndex.set(`eq:${m[1]}-${m[2]}`, { fileId: file.id, blockId: blk.id });
      }
    }
  }
}

// ============================================================================
// 6. Academic Markdown Inline & Block Renderer
// ============================================================================
function renderInline(text) {
  let s = escHtml(text);

  // Inline code
  s = s.replace(/`([^`]+)`/g, "<code>$1</code>");
  // Bold
  s = s.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
  // Italic (single *)
  s = s.replace(/(?<!\*)\*([^*]+)\*(?!\*)/g, "<em>$1</em>");

  // Citations like [16], [1-3], [12, 15]
  s = s.replace(/\[(\d+(?:\s*[-–—~～,，、]\s*\d+)*)\]/g, (full, inner) => {
    return `<sup class="cite-sup" data-cite="${escHtml(inner)}" title="点击查看参考文献">${full}</sup>`;
  });

  // Cross-references: 图3-1, 表4-4, 式（4-1）
  s = s.replace(/图\s?(\d+)\s?[-－]\s?(\d+)/g, (full, a, b) => {
    const key = `fig:${a}-${b}`;
    return xrefIndex.has(key)
      ? `<span class="xref-link" data-xref="${key}">${full}</span>`
      : full;
  });
  s = s.replace(/表\s?(\d+)\s?[-－]\s?(\d+)/g, (full, a, b) => {
    const key = `tab:${a}-${b}`;
    return xrefIndex.has(key)
      ? `<span class="xref-link" data-xref="${key}">${full}</span>`
      : full;
  });
  s = s.replace(/式\s?[（(]\s?(\d+)\s?[-－]\s?(\d+)\s?[)）]/g, (full, a, b) => {
    const key = `eq:${a}-${b}`;
    return xrefIndex.has(key)
      ? `<span class="xref-link" data-xref="${key}">${full}</span>`
      : full;
  });

  return s;
}

function renderTableMarkdown(raw) {
  const lines = raw.trim().split("\n").map((l) => l.trim()).filter(Boolean);
  if (lines.length < 2) return `<p>${renderInline(raw)}</p>`;

  const splitRow = (line) =>
    line.replace(/^\|/, "").replace(/\|$/, "").split("|").map((c) => c.trim());

  const headers = splitRow(lines[0]);
  const aligns = splitRow(lines[1]).map((cell) => {
    if (cell.startsWith(":") && cell.endsWith(":")) return "center";
    if (cell.endsWith(":")) return "right";
    return "left";
  });

  const rows = lines.slice(2).map(splitRow);

  const thead = headers
    .map((h, i) => `<th style="text-align:${aligns[i] || "left"}">${renderInline(h)}</th>`)
    .join("");
  const tbody = rows
    .map(
      (r) =>
        `<tr>${r
          .map((c, i) => `<td style="text-align:${aligns[i] || "left"}">${renderInline(c)}</td>`)
          .join("")}</tr>`
    )
    .join("");

  return `<div class="table-scroll"><table class="academic-table"><thead><tr>${thead}</tr></thead><tbody>${tbody}</tbody></table></div>`;
}

function renderListMarkdown(raw) {
  const lines = raw.split("\n");
  const isOrdered = /^\s*\d+\.\s+/.test(lines[0]);
  const tag = isOrdered ? "ol" : "ul";
  const items = [];
  let cur = null;

  for (const line of lines) {
    const mTop = line.match(/^(\s*)(?:[-*+]|\d+\.)\s+(.*)$/);
    if (mTop && mTop[1].length < 2) {
      if (cur !== null) items.push(cur);
      cur = { text: mTop[2], subs: [] };
    } else if (cur !== null) {
      const mSub = line.match(/^\s{2,}(?:[-*+]|\d+\.)\s+(.*)$/);
      if (mSub) {
        cur.subs.push(mSub[1]);
      } else {
        cur.text += " " + line.trim();
      }
    }
  }
  if (cur !== null) items.push(cur);

  const html = items
    .map((it) => {
      const subHtml = it.subs.length
        ? `<ul>${it.subs.map((s) => `<li>${renderInline(s)}</li>`).join("")}</ul>`
        : "";
      return `<li>${renderInline(it.text)}${subHtml}</li>`;
    })
    .join("");
  return `<${tag}>${html}</${tag}>`;
}

function renderBlockHtml(blk, rawText) {
  const text = rawText ?? blk.raw;
  switch (blk.type) {
    case "heading": {
      const m = text.match(/^(#{1,4})\s+(.*)$/);
      const lvl = m ? Math.min(3, m[1].length) : (blk.level || 2);
      const title = m ? m[2] : text;
      const pageChip = blk.pdfPage
        ? `<button class="pdf-jump-chip" data-pdf-page="${blk.pdfPage}" title="在 PDF 中定位到第 ${blk.pdfPage} 页">P.${blk.pdfPage}</button>`
        : "";
      return `<h${lvl}><span>${renderInline(title)}</span>${pageChip}</h${lvl}>`;
    }
    case "hr":
      return "<hr />";
    case "formula": {
      const m = text.match(/^(.*?)\s*([（(]\s*\d+\s*[-－]\s*\d+\s*[)）])\s*$/);
      if (m) {
        return `<div class="formula-row"><div class="formula-expr">${renderInline(m[1])}</div><div class="formula-num">${escHtml(m[2])}</div></div>`;
      }
      return `<div class="formula-row"><div class="formula-expr">${renderInline(text)}</div></div>`;
    }
    case "table":
      return renderTableMarkdown(text);
    case "table_caption":
    case "table_note":
    case "keywords":
      return `<div>${renderInline(text)}</div>`;
    case "ref": {
      const m = text.match(/^(\[\d+\])\s*(.*)$/s);
      if (m) {
        return `<div><strong>${escHtml(m[1])}</strong> ${escHtml(m[2])}</div>`;
      }
      return `<div>${escHtml(text)}</div>`;
    }
    case "list":
      return renderListMarkdown(text);
    case "figure": {
      const m = text.match(/^!\[([^\]]*)\]\(([^\)]+)\)/);
      const caption = m ? m[1] : (blk.caption || "");
      const asset = blk.assetKey && manifest?.assets?.[blk.assetKey];
      const cachedUrl = asset ? vault.getCachedBlobUrl(asset.enc) : null;
      const imgInner = cachedUrl
        ? `<img src="${cachedUrl}" alt="${escHtml(caption)}" />`
        : `<div class="figure-placeholder">正在解密插图…</div>`;
      return `
        <div class="figure-card">
          <div class="figure-img-wrap" data-fig-asset="${escHtml(blk.assetKey || "")}" data-fig-caption="${escHtml(caption)}">
            ${imgInner}
          </div>
          <div class="figure-caption">${renderInline(caption)}</div>
        </div>
      `;
    }
    default: {
      return `<p>${renderInline(text.replace(/\n/g, ""))}</p>`;
    }
  }
}

// ============================================================================
// 7. DOM TextNode Highlight Injector (for Selection-Anchored Comments & Suggests)
// ============================================================================
function getBlockTextOffset(container, node, offset) {
  const walker = document.createTreeWalker(container, NodeFilter.SHOW_TEXT);
  let total = 0;
  let cur;
  while ((cur = walker.nextNode())) {
    if (cur === node) return total + offset;
    total += cur.nodeValue.length;
  }
  return -1;
}

function locateAnnotationSpan(fullText, ann) {
  if (!ann.quote) return null;
  // 1. Exact offset match
  if (
    typeof ann.startOffset === "number" &&
    typeof ann.endOffset === "number" &&
    fullText.slice(ann.startOffset, ann.endOffset) === ann.quote
  ) {
    return { start: ann.startOffset, end: ann.endOffset };
  }
  // 2. Prefix + quote + suffix match
  const ctx = (ann.prefix || "") + ann.quote + (ann.suffix || "");
  if (ctx) {
    const idx = fullText.indexOf(ctx);
    if (idx !== -1) {
      const s = idx + (ann.prefix || "").length;
      return { start: s, end: s + ann.quote.length };
    }
  }
  // 3. First quote match
  const idx = fullText.indexOf(ann.quote);
  if (idx !== -1) return { start: idx, end: idx + ann.quote.length };
  return null;
}

function applyHighlightsToBlock(bodyEl, blockAnns) {
  const textAnns = blockAnns.filter((a) => a.quote && !a.resolved);
  if (!textAnns.length) return;

  const fullText = bodyEl.textContent || "";
  const ranges = [];
  for (const ann of textAnns) {
    const loc = locateAnnotationSpan(fullText, ann);
    if (loc && loc.end > loc.start) {
      ranges.push({ ...loc, ann });
    }
  }
  // Sort descending by start offset and skip overlaps so DOM splits don't interfere
  ranges.sort((a, b) => b.start - a.start);
  const nonOverlapping = [];
  let minStart = Infinity;
  for (const r of ranges) {
    if (r.end <= minStart) {
      nonOverlapping.push(r);
      minStart = r.start;
    }
  }

  for (const r of nonOverlapping) {
    wrapTextRange(bodyEl, r.start, r.end, r.ann);
  }
}

function wrapTextRange(container, start, end, ann) {
  const walker = document.createTreeWalker(container, NodeFilter.SHOW_TEXT);
  const nodes = [];
  let pos = 0;
  let cur;
  while ((cur = walker.nextNode())) {
    const len = cur.nodeValue.length;
    const nodeStart = pos;
    const nodeEnd = pos + len;
    if (nodeEnd > start && nodeStart < end) {
      nodes.push({
        node: cur,
        from: Math.max(0, start - nodeStart),
        to: Math.min(len, end - nodeStart),
      });
    }
    pos = nodeEnd;
    if (pos >= end) break;
  }

  // Wrap in reverse order to keep offsets stable
  for (let i = nodes.length - 1; i >= 0; i--) {
    const { node, from, to } = nodes[i];
    const text = node.nodeValue;
    const before = text.slice(0, from);
    const mid = text.slice(from, to);
    const after = text.slice(to);

    const frag = document.createDocumentFragment();
    if (before) frag.appendChild(document.createTextNode(before));

    if (ann.kind === "draft") {
      const mark = document.createElement("mark");
      mark.className = "hl-draft";
      mark.textContent = mid;
      frag.appendChild(mark);
    } else if (ann.kind === "suggest") {
      const span = document.createElement("span");
      span.className = "hl-suggest";
      span.dataset.annId = ann.id;
      const del = document.createElement("del");
      del.textContent = mid;
      span.appendChild(del);
      // Put insertion pill only at the last fragment of this suggestion
      if (i === nodes.length - 1 && ann.replacement) {
        const ins = document.createElement("ins");
        ins.textContent = ann.replacement;
        span.appendChild(ins);
      }
      frag.appendChild(span);
    } else {
      const mark = document.createElement("mark");
      mark.className = "hl-comment";
      mark.dataset.annId = ann.id;
      mark.textContent = mid;
      frag.appendChild(mark);
    }

    if (after) frag.appendChild(document.createTextNode(after));
    node.parentNode.replaceChild(frag, node);
  }
}

// ============================================================================
// 8. Rendering: Topbar, Left Rail, Document Stage, Right Inspector
// ============================================================================
function getTotalActionCount(onlyOpen = false) {
  const anns = state.annotations.filter((a) => !onlyOpen || !a.resolved).length;
  const edits = Object.values(state.edits).filter((e) => !onlyOpen || !e.resolved).length;
  return anns + edits;
}

function getFileActionCount(fileId) {
  const anns = state.annotations.filter((a) => a.fileId === fileId && !a.resolved).length;
  const edits = Object.values(state.edits).filter((e) => e.fileId === fileId && !e.resolved).length;
  return anns + edits;
}

function renderTopbar() {
  document.getElementById("doc-title-short").textContent =
    manifest.meta.model_label
      ? `${manifest.meta.model_label} · ${manifest.meta.title}`
      : manifest.meta.title;
  document.getElementById("doc-draft-badge").textContent = manifest.meta.draft_mark || "初稿";

  const reviewedCount = manifest.files.filter((f) => state.reviewedFiles[f.id]).length;
  document.getElementById("progress-pill").textContent =
    `已审 ${reviewedCount}/${manifest.files.length} · ${manifest.stats.pdfPages}页 · 核验通过`;

  const totalOpen = getTotalActionCount(true);
  document.getElementById("export-count").textContent = String(totalOpen);
}

function renderLeftRail() {
  const outlineEl = document.getElementById("outline-panel");
  const assetsEl = document.getElementById("assets-panel");

  outlineEl.innerHTML = manifest.files
    .map((file) => {
      const isActive = file.id === state.activeFileId;
      const done = !!state.reviewedFiles[file.id];
      const badgeCount = getFileActionCount(file.id);
      const headings = file.blocks.filter((b) => b.type === "heading" && b.level >= 2);

      const subHtml =
        isActive && headings.length
          ? `<div class="outline-sublist">${headings
              .map((h) => {
                const txt = h.raw.replace(/^#+\s+/, "");
                return `<button class="outline-sec-btn lvl-${h.level}" data-jump-file="${file.id}" data-jump-block="${h.id}">
                  <span class="outline-sec-label">${escHtml(txt)}</span>
                  ${h.pdfPage ? `<span class="outline-page-tag">P.${h.pdfPage}</span>` : ""}
                </button>`;
              })
              .join("")}</div>`
          : "";

      return `
        <div class="outline-file-group">
          <button class="outline-file-btn ${isActive ? "active" : ""}" data-select-file="${file.id}">
            <span class="outline-check ${done ? "done" : ""}" data-toggle-done="${file.id}" title="标记此文件已审阅">✓</span>
            <span class="outline-file-title">${escHtml(file.label)}</span>
            ${badgeCount ? `<span class="outline-badge">${badgeCount}</span>` : ""}
          </button>
          ${subHtml}
        </div>
      `;
    })
    .join("");

  // Figures & Tables index
  const figs = [];
  const tabs = [];
  for (const file of manifest.files) {
    for (const b of file.blocks) {
      if (b.type === "figure") figs.push({ fileId: file.id, blockId: b.id, label: b.caption || b.raw });
      if (b.type === "table_caption") tabs.push({ fileId: file.id, blockId: b.id, label: b.raw });
    }
  }
  assetsEl.innerHTML = `
    <div class="asset-group-title">插图 (${figs.length})</div>
    ${figs
      .map(
        (x) =>
          `<button class="asset-item" data-jump-file="${x.fileId}" data-jump-block="${x.blockId}">${escHtml(x.label)}</button>`
      )
      .join("")}
    <div class="asset-group-title">三线表 (${tabs.length})</div>
    ${tabs
      .map(
        (x) =>
          `<button class="asset-item" data-jump-file="${x.fileId}" data-jump-block="${x.blockId}">${escHtml(x.label)}</button>`
      )
      .join("")}
  `;
}

function renderDocument() {
  const docPane = document.getElementById("doc-pane");
  const prevScrollTop = docPane ? docPane.scrollTop : 0;
  const file = manifest.files.find((f) => f.id === state.activeFileId) || manifest.files[0];
  const canvas = document.getElementById("doc-canvas");
  const isDone = !!state.reviewedFiles[file.id];
  const fileIdx = manifest.files.findIndex((f) => f.id === file.id);
  const prevFile = fileIdx > 0 ? manifest.files[fileIdx - 1] : null;
  const nextFile = fileIdx < manifest.files.length - 1 ? manifest.files[fileIdx + 1] : null;

  const annsByBlock = new Map();
  for (const a of state.annotations) {
    if (a.blockId) {
      if (!annsByBlock.has(a.blockId)) annsByBlock.set(a.blockId, []);
      annsByBlock.get(a.blockId).push(a);
    }
  }

  const blocksHtml = file.blocks
    .map((blk) => {
      const edit = state.edits[blk.id];
      const bAnns = annsByBlock.get(blk.id) || [];
      const hasOpenAnn = bAnns.some((a) => !a.resolved);
      const isEditing = ui.editingBlockId === blk.id;
      const showDiff = ui.diffViewBlocks.has(blk.id);
      const isEnglish =
        blk.type === "paragraph" &&
        (/^[\x00-\x7F]/.test(blk.raw.trim()) || file.id === "midterm");

      const isDraftBlock = ui.composerMode && ui.composerMode.anchor === "block" && ui.composerMode.blockId === blk.id;
      const classes = [
        "doc-block",
        `block-${blk.type}`,
        isEnglish ? "no-indent" : "",
        edit ? "has-edit" : hasOpenAnn ? "has-comment" : "",
        isDraftBlock ? "is-draft-target" : "",
      ]
        .filter(Boolean)
        .join(" ");

      let inner = "";
      if (isEditing) {
        const curRaw = edit ? edit.editedRaw : blk.raw;
        const curNote = edit ? (edit.note || "") : "";
        const isProse = !["table", "formula", "figure"].includes(blk.type);
        inner = `
          <div class="inline-editor" data-editor-block="${blk.id}">
            <div class="inline-editor-head">
              <div class="inline-editor-tabs">
                <button class="ed-tab active" data-ed-tab="write">原地编辑</button>
                <button class="ed-tab" data-ed-tab="diff">实时 Diff</button>
                <button class="ed-tab" data-ed-tab="preview">排版预览</button>
              </div>
              <span class="blk-line-tag">${escHtml(file.relPath)} · L${blk.startLine}${blk.endLine > blk.startLine ? "-" + blk.endLine : ""}</span>
            </div>
            <div class="ed-pane-write">
              <textarea class="inline-editor-ta ${isProse ? "prose-mode" : ""}" id="ed-ta-${blk.id}">${escHtml(curRaw)}</textarea>
            </div>
            <div class="ed-pane-diff hidden"><div class="diff-box" id="ed-diff-${blk.id}"></div></div>
            <div class="ed-pane-preview hidden"><div class="block-body" id="ed-prev-${blk.id}"></div></div>
            <input type="text" class="inline-editor-note" id="ed-note-${blk.id}" value="${escHtml(curNote)}" placeholder="修改说明（可选，导出给 AI 时附带）…" />
            <div class="inline-editor-foot">
              <div>
                ${edit ? `<button class="btn-danger-ghost" data-ed-revert="${blk.id}">还原为初稿</button>` : ""}
              </div>
              <div class="foot-actions">
                <button class="btn-ghost" data-ed-cancel="${blk.id}">取消</button>
                <button class="btn-primary" data-ed-save="${blk.id}">保存修改 (⌘Enter)</button>
              </div>
            </div>
          </div>
        `;
      } else {
        const statusBar = edit
          ? `<div class="edit-status-bar">
              <div class="edit-status-left">
                <span>✎ 已手动修改</span>
                <span class="blk-line-tag">L${blk.startLine}</span>
                ${edit.note ? `<span class="edit-note-chip">${escHtml(edit.note)}</span>` : ""}
              </div>
              <div class="edit-view-tabs">
                <button class="edit-mini-btn ${!showDiff ? "active" : ""}" data-blk-mode="rendered" data-blk-id="${blk.id}">修改后</button>
                <button class="edit-mini-btn ${showDiff ? "active" : ""}" data-blk-mode="diff" data-blk-id="${blk.id}">Diff</button>
                <button class="edit-mini-btn" data-blk-edit="${blk.id}">继续改</button>
                <button class="edit-mini-btn" data-blk-comment="${blk.id}">批注</button>
                <button class="edit-mini-btn" data-ed-revert="${blk.id}">还原</button>
              </div>
            </div>`
          : "";

        const bodyContent =
          edit && showDiff
            ? `<div class="diff-box">${renderDiffHtml(blk.raw, edit.editedRaw)}</div>`
            : `<div class="block-body">${renderBlockHtml(blk, edit ? edit.editedRaw : blk.raw)}</div>`;

        // Render left-gutter icons ONLY on unedited blocks; edited blocks already have a full non-overlapping status bar
        const hoverTools =
          blk.type !== "hr" && !edit
            ? `<div class="block-hover-tools">
                <button class="blk-tool-btn" data-blk-edit="${blk.id}" title="原地编辑此段 (L${blk.startLine})" aria-label="原地编辑">
                  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"/><path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"/></svg>
                </button>
                <button class="blk-tool-btn" data-blk-comment="${blk.id}" title="在此段下方写批注 (L${blk.startLine})" aria-label="写批注">
                  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg>
                </button>
              </div>`
            : "";

        const inplaceComposerHtml = isDraftBlock
          ? `<div class="block-inplace-composer">${buildComposerCardHtml(ui.composerMode)}</div>`
          : "";

        const gistBar = blk.gist
          ? `<div class="block-gist"><span class="gist-pill">段意</span><span class="gist-text">${escHtml(blk.gist)}</span></div>`
          : "";

        inner = `${hoverTools}${statusBar}${gistBar}${bodyContent}${inplaceComposerHtml}`;
      }

      return `<div class="${classes}" id="blk-${blk.id}" data-block-id="${blk.id}">${inner}</div>`;
    })
    .join("");

  canvas.innerHTML = `
    <div class="chapter-banner">
      <div>
        <div class="chapter-path">${escHtml(file.relPath)} · 约 ${file.charCount.toLocaleString()} 字</div>
      </div>
      <div class="chapter-actions">
        <button class="btn-ghost-sm" id="chapter-note-btn">💬 添加本章整体意见</button>
        <button class="reviewed-toggle ${isDone ? "done" : ""}" id="chapter-done-btn">
          ${isDone ? "✓ 本文件已审阅" : "○ 标记为已审阅"}
        </button>
      </div>
    </div>
    ${blocksHtml}
    <div class="chapter-pager">
      ${
        prevFile
          ? `<button class="pager-btn prev" data-select-file="${prevFile.id}">
              <span class="pager-dir">← 上一部分</span>
              <span class="pager-name">${escHtml(prevFile.label)}</span>
            </button>`
          : "<div></div>"
      }
      ${
        nextFile
          ? `<button class="pager-btn next" data-select-file="${nextFile.id}">
              <span class="pager-dir">下一部分 →</span>
              <span class="pager-name">${escHtml(nextFile.label)}</span>
            </button>`
          : ""
      }
    </div>
  `;

  // Apply selection-anchored highlights on rendered blocks (including active draft selection)
  for (const blk of file.blocks) {
    if (ui.editingBlockId === blk.id || ui.diffViewBlocks.has(blk.id)) continue;
    const bAnns = [...(annsByBlock.get(blk.id) || [])];
    if (
      ui.composerMode &&
      ui.composerMode.mode === "new" &&
      ui.composerMode.blockId === blk.id &&
      ui.composerMode.selection?.quote
    ) {
      bAnns.push({
        id: "__draft__",
        kind: "draft",
        resolved: false,
        ...ui.composerMode.selection,
      });
    }
    if (!bAnns.length) continue;
    const bodyEl = canvas.querySelector(`#blk-${blk.id} .block-body`);
    if (bodyEl) applyHighlightsToBlock(bodyEl, bAnns);
  }

  // Lazy-decrypt only figures not yet cached synchronously
  canvas.querySelectorAll(".figure-img-wrap[data-fig-asset]").forEach((wrap) => {
    if (wrap.querySelector("img")) return;
    const key = wrap.dataset.figAsset;
    if (!key) return;
    const asset = manifest.assets[key];
    if (!asset) return;
    vault
      .getAssetBlobUrl(asset.enc, asset.mime)
      .then((url) => {
        wrap.innerHTML = `<img src="${url}" alt="${escHtml(wrap.dataset.figCaption || "")}" loading="lazy" />`;
      })
      .catch(() => {
        wrap.innerHTML = `<div class="figure-placeholder">图片解密失败</div>`;
      });
  });

  if (docPane) docPane.scrollTop = prevScrollTop;

  // Focus inline editor textarea if active
  if (ui.editingBlockId) {
    const ta = document.getElementById(`ed-ta-${ui.editingBlockId}`);
    if (ta) {
      ta.style.height = "auto";
      ta.style.height = Math.max(110, ta.scrollHeight + 8) + "px";
      ta.focus();
    }
  }
}

function renderRightRail() {
  const statsEl = document.getElementById("review-stats");
  const listEl = document.getElementById("review-list");

  const commentCount = state.annotations.filter((a) => a.kind === "comment" || a.kind === "global").length;
  const suggestCount = state.annotations.filter((a) => a.kind === "suggest").length;
  const editCount = Object.keys(state.edits).length;
  statsEl.textContent = `批注 ${commentCount} · 建议替换 ${suggestCount} · 手动改 ${editCount}`;

  // Combine annotations + edits into unified list
  const items = [];
  for (const a of state.annotations) {
    items.push({ source: "ann", kind: a.kind, data: a, time: a.createdAt || "" });
  }
  for (const e of Object.values(state.edits)) {
    items.push({ source: "edit", kind: "edit", data: e, time: e.updatedAt || "" });
  }

  // Filter
  const filtered = items.filter((it) => {
    const d = it.data;
    if (ui.scopeFilter === "file") {
      if (d.fileId && d.fileId !== state.activeFileId) return false;
      if (!d.fileId && it.kind === "global") return true; // always show global notes
    }
    if (ui.typeFilter === "comment" && it.kind !== "comment" && it.kind !== "global") return false;
    if (ui.typeFilter === "suggest" && it.kind !== "suggest") return false;
    if (ui.typeFilter === "edit" && it.kind !== "edit") return false;
    if (ui.typeFilter === "open" && d.resolved) return false;
    return true;
  });

  // Sort: unresolved first, then document order (file index, startLine)
  const fileOrder = new Map(manifest.files.map((f, i) => [f.id, i]));
  filtered.sort((a, b) => {
    if (!!a.data.resolved !== !!b.data.resolved) return a.data.resolved ? 1 : -1;
    const fa = a.data.fileId ? (fileOrder.get(a.data.fileId) ?? 99) : -1;
    const fb = b.data.fileId ? (fileOrder.get(b.data.fileId) ?? 99) : -1;
    if (fa !== fb) return fa - fb;
    return (a.data.startLine || 0) - (b.data.startLine || 0);
  });

  if (!filtered.length) {
    listEl.innerHTML = `
      <div class="review-empty">
        当前视图暂无批注或修改。<br/><br/>
        • <strong>划选正文任意词句</strong> 即可提意见或建议替换<br/>
        • <strong>悬停任意段落/图表</strong> 可直接手动修改原文<br/>
        • 完成后点击右上角 <strong>「导出修订方案」</strong> 发给我执行
      </div>
    `;
    return;
  }

  listEl.innerHTML = filtered
    .map((it) => {
      const d = it.data;
      const fileObj = d.fileId ? manifest.files.find((f) => f.id === d.fileId) : null;
      const loc =
        it.kind === "global"
          ? d.fileId
            ? `${fileObj?.name || d.fileId} · 章节整体意见`
            : "全文 · 全局意见"
          : `${fileObj?.name || d.fileId} · L${d.startLine}${d.section ? " · " + d.section.replace(/^#+\s*/, "").slice(0, 14) : ""}`;

      if (it.source === "edit") {
        return `
          <div class="review-card kind-edit ${d.resolved ? "resolved" : ""}" data-card-jump-file="${d.fileId}" data-card-jump-block="${d.blockId}">
            <div class="rc-top">
              <span class="rc-loc">${escHtml(loc)}</span>
              <div class="rc-badges"><span class="rc-tag">手动修改</span></div>
            </div>
            <div class="rc-diff-mini">${renderDiffHtml(d.originalRaw, d.editedRaw)}</div>
            ${d.note ? `<div class="rc-body">${escHtml(d.note)}</div>` : ""}
            <div class="rc-actions">
              <button class="rc-btn" data-edit-open="${d.blockId}">编辑</button>
              <button class="rc-btn" data-edit-resolve="${d.blockId}">${d.resolved ? "重开" : "标为完成"}</button>
              <button class="rc-btn danger" data-edit-delete="${d.blockId}">撤销修改</button>
            </div>
          </div>
        `;
      }

      // If this exact card is being edited in-place in the right rail, render editor right inside it!
      if (ui.composerMode && ui.composerMode.anchor === "card" && ui.composerMode.ann?.id === d.id) {
        return `<div id="rc-${d.id}">${buildComposerCardHtml(ui.composerMode)}</div>`;
      }

      const prioLabel = PRIORITIES.find((p) => p.id === d.priority)?.label || "建议";
      const quoteOrDiff =
        d.kind === "suggest"
          ? `<div class="rc-diff-mini"><span class="diff-del">${escHtml(d.quote)}</span> → <span class="diff-ins">${escHtml(d.replacement || "")}</span></div>`
          : d.quote
          ? `<div class="rc-quote">“${escHtml(d.quote)}”</div>`
          : "";

      return `
        <div class="review-card kind-${d.kind} ${d.resolved ? "resolved" : ""} ${ui.focusedAnnId === d.id ? "active-focus" : ""}" id="rc-${d.id}" data-ann-card="${d.id}" data-card-jump-file="${d.fileId || ""}" data-card-jump-block="${d.blockId || ""}">
          <div class="rc-top">
            <span class="rc-loc">${escHtml(loc)}</span>
            <div class="rc-badges">
              ${d.category ? `<span class="rc-tag">${escHtml(d.category)}</span>` : ""}
              <span class="rc-prio ${d.priority || "normal"}">${prioLabel}</span>
            </div>
          </div>
          ${quoteOrDiff}
          ${d.note ? `<div class="rc-body">${escHtml(d.note)}</div>` : ""}
          <div class="rc-actions">
            <button class="rc-btn" data-ann-edit="${d.id}">修改</button>
            <button class="rc-btn" data-ann-resolve="${d.id}">${d.resolved ? "重开" : "已解决"}</button>
            <button class="rc-btn danger" data-ann-delete="${d.id}">删除</button>
          </div>
        </div>
      `;
    })
    .join("");
}

function renderAll() {
  renderTopbar();
  renderLeftRail();
  renderDocument();
  renderRightRail();
}

// ============================================================================
// 9. Navigation & PDF Sync
// ============================================================================
function selectFile(fileId, scrollTop = true) {
  if (!manifest.files.some((f) => f.id === fileId)) return;
  state.activeFileId = fileId;
  ui.editingBlockId = null;
  hideSelectionToolbar();
  saveState();
  renderAll();
  if (scrollTop) {
    document.getElementById("doc-pane").scrollTop = 0;
  }
}

function jumpToBlock(fileId, blockId) {
  if (fileId && fileId !== state.activeFileId) {
    selectFile(fileId, false);
  }
  if (!blockId) return;
  requestAnimationFrame(() => {
    const el = document.getElementById(`blk-${blockId}`);
    if (!el) return;
    el.scrollIntoView({ behavior: "smooth", block: "center" });
    el.classList.remove("flash-focus");
    void el.offsetWidth;
    el.classList.add("flash-focus");
  });
}

async function openPdfPane(pageNum = null) {
  const pane = document.getElementById("pdf-pane");
  const resizer = document.getElementById("split-resizer");
  const btn = document.getElementById("toggle-pdf-btn");
  ui.pdfOpen = true;
  pane.classList.remove("hidden");
  resizer.classList.remove("hidden");
  btn.classList.add("active");

  if (!ui.pdfUrl) {
    const loading = document.getElementById("pdf-loading");
    loading.classList.remove("hidden");
    try {
      ui.pdfUrl = await vault.getAssetBlobUrl(manifest.pdf.enc, "application/pdf");
    } catch (err) {
      loading.textContent = "PDF 解密失败：" + err.message;
      return;
    }
    loading.classList.add("hidden");
  }

  const targetPage = pageNum || ui.pdfPage || 1;
  navigatePdfPage(targetPage);
}

function navigatePdfPage(pageNum) {
  if (!ui.pdfUrl) return;
  ui.pdfPage = pageNum;
  document.getElementById("pdf-page-indicator").textContent = `第 ${pageNum} 页 / ${manifest.stats.pdfPages}`;
  // Recreate iframe node so browser PDF viewer always honors #page= change
  const body = document.getElementById("pdf-body");
  const oldFrame = document.getElementById("pdf-frame");
  const newFrame = document.createElement("iframe");
  newFrame.id = "pdf-frame";
  newFrame.className = "pdf-frame";
  newFrame.title = "PDF Preview";
  newFrame.src = `${ui.pdfUrl}#page=${pageNum}&view=FitH`;
  oldFrame.replaceWith(newFrame);
}

function closePdfPane() {
  ui.pdfOpen = false;
  document.getElementById("pdf-pane").classList.add("hidden");
  document.getElementById("split-resizer").classList.add("hidden");
  document.getElementById("toggle-pdf-btn").classList.remove("active");
}

// ============================================================================
// 10. Selection Toolbar & Composer Modal
// ============================================================================
function hideSelectionToolbar() {
  document.getElementById("selection-toolbar").classList.add("hidden");
}

function handleDocumentMouseUp() {
  setTimeout(() => {
    const sel = window.getSelection();
    if (!sel || sel.isCollapsed) {
      hideSelectionToolbar();
      return;
    }
    const text = sel.toString().trim();
    if (!text) {
      hideSelectionToolbar();
      return;
    }
    const range = sel.getRangeAt(0);
    const startBlock = range.startContainer.parentElement?.closest?.(".doc-block");
    const endBlock = range.endContainer.parentElement?.closest?.(".doc-block");
    if (!startBlock || startBlock !== endBlock) {
      hideSelectionToolbar();
      return;
    }
    // Ignore selections inside inline editor or in-place composer
    if (
      range.startContainer.parentElement?.closest?.(".inline-editor") ||
      range.startContainer.parentElement?.closest?.(".inline-composer-card")
    ) {
      hideSelectionToolbar();
      return;
    }
    const bodyEl = startBlock.querySelector(".block-body");
    if (!bodyEl || !bodyEl.contains(range.startContainer) || !bodyEl.contains(range.endContainer)) {
      hideSelectionToolbar();
      return;
    }

    const startOffset = getBlockTextOffset(bodyEl, range.startContainer, range.startOffset);
    const endOffset = getBlockTextOffset(bodyEl, range.endContainer, range.endOffset);
    if (startOffset < 0 || endOffset <= startOffset) {
      hideSelectionToolbar();
      return;
    }

    const fullText = bodyEl.textContent || "";
    const quote = fullText.slice(startOffset, endOffset);
    const prefix = fullText.slice(Math.max(0, startOffset - 24), startOffset);
    const suffix = fullText.slice(endOffset, Math.min(fullText.length, endOffset + 24));

    ui.pendingSelection = {
      blockId: startBlock.dataset.blockId,
      quote,
      prefix,
      suffix,
      startOffset,
      endOffset,
    };

    const rect = range.getBoundingClientRect();
    const tb = document.getElementById("selection-toolbar");
    const left = Math.min(window.innerWidth - 130, Math.max(130, rect.left + rect.width / 2));
    const top = Math.max(58, rect.top - 10);
    tb.style.left = `${left}px`;
    tb.style.top = `${top}px`;
    tb.classList.remove("hidden");
  }, 10);
}

function buildComposerCardHtml(cfg) {
  const kind = cfg.kind;
  const canToggleMode = cfg.mode === "new" && !!cfg.selection?.quote;
  let titleText = "原地批注";
  if (kind === "suggest") titleText = cfg.mode === "edit" ? "原地编辑改写" : "原地改写";
  else if (kind === "global") titleText = cfg.fileId ? "本文件整体意见" : "全文全局意见";
  else if (cfg.mode === "edit") titleText = "编辑批注";

  const quoteText = cfg.ann ? cfg.ann.quote : cfg.selection?.quote;
  let ctxHtml = "";
  if (kind === "suggest" && quoteText) {
    ctxHtml = `<div class="ic-quote"><span class="diff-del">${escHtml(quoteText)}</span></div>`;
  } else if (quoteText) {
    ctxHtml = `<div class="ic-quote">“${escHtml(quoteText)}”</div>`;
  } else if (cfg.anchor === "rail") {
    if (cfg.fileId) {
      const f = manifest.files.find((x) => x.id === cfg.fileId);
      ctxHtml = `<div class="ic-quote"><strong>作用于本文件：</strong>${escHtml(f?.label || cfg.fileId)}</div>`;
    } else {
      ctxHtml = `<div class="ic-quote"><strong>作用于：</strong>整篇文档（全局级意见）</div>`;
    }
  }

  const headerControl = canToggleMode
    ? `<div class="ic-mode-switch">
         <button type="button" class="ic-mode-btn ${kind === "suggest" ? "active" : ""}" data-ic-kind="suggest">✏️ 原地改写</button>
         <button type="button" class="ic-mode-btn ${kind === "comment" ? "active" : ""}" data-ic-kind="comment">💬 原地批注</button>
       </div>`
    : `<span class="ic-title">${titleText}</span>`;

  let inputsHtml = "";
  if (kind === "suggest") {
    const showNote = !!(cfg.showNote || cfg.note);
    inputsHtml = `
      <div>
        <label class="ic-field-label" for="ic-replace">改为（Enter 直接保存 · Shift+Enter 换行）</label>
        <textarea id="ic-replace" class="ic-textarea ic-replace-box" rows="2" placeholder="直接输入改写后的文字…">${escHtml(cfg.replacement)}</textarea>
      </div>
      ${
        showNote
          ? `<div>
               <label class="ic-field-label" for="ic-note">附带说明（可选）</label>
               <textarea id="ic-note" class="ic-textarea" rows="2" placeholder="说明修改理由（可选）…">${escHtml(cfg.note)}</textarea>
             </div>`
          : `<button type="button" class="ic-add-note-link" data-ic-show-note="1">+ 附带修改理由（可选）</button>`
      }
    `;
  } else {
    inputsHtml = `
      <div>
        <textarea id="ic-note" class="ic-textarea" rows="3" placeholder="写下修改意见或指令（⌘/Ctrl + Enter 保存）…">${escHtml(cfg.note)}</textarea>
      </div>
    `;
  }

  const deleteBtn =
    cfg.mode === "edit" && cfg.ann
      ? `<button type="button" class="rc-btn danger" data-ic-delete="${cfg.ann.id}">删除</button>`
      : "";

  const hintText = kind === "suggest" ? "Enter 保存 · Esc 取消" : "⌘/Ctrl+Enter 保存 · Esc 取消";

  return `
    <div class="inline-composer-card">
      <div class="ic-head">
        ${headerControl}
        <button type="button" class="ic-close" data-ic-cancel="1" title="取消 (Esc)">✕</button>
      </div>
      ${ctxHtml}
      ${inputsHtml}
      <div class="ic-meta-row">
        <select id="ic-cat" class="ic-select" aria-label="意见分类">
          ${CATEGORIES.map((c) => `<option value="${c}" ${c === cfg.category ? "selected" : ""}>${c}</option>`).join("")}
        </select>
        <div class="ic-prio-group" id="ic-prio-group">
          ${PRIORITIES.map((p) => `<button type="button" class="ic-prio-btn ${p.id === cfg.priority ? "active" : ""}" data-ic-prio="${p.id}">${p.label}</button>`).join("")}
        </div>
      </div>
      <div class="ic-foot">
        <div class="ic-actions">${deleteBtn}<span class="ic-hint">${hintText}</span></div>
        <div class="ic-actions">
          <button type="button" class="btn-ghost" data-ic-cancel="1">取消</button>
          <button type="button" class="btn-primary" data-ic-submit="1">保存</button>
        </div>
      </div>
    </div>
  `;
}

function focusActiveComposer() {
  const cfg = ui.composerMode;
  if (!cfg) return;
  requestAnimationFrame(() => {
    const target = cfg.kind === "suggest" ? document.getElementById("ic-replace") : document.getElementById("ic-note");
    if (target) {
      target.focus({ preventScroll: true });
      if (cfg.kind === "suggest") target.select();
    }
  });
}

function openComposer({ mode = "new", kind = "comment", fileId = null, blockId = null, selection = null, ann = null, anchor = null }) {
  hideSelectionToolbar();
  const actualKind = ann ? ann.kind : kind;
  const resolvedBlockId = ann ? ann.blockId : blockId;
  const resolvedAnchor = anchor || (resolvedBlockId ? "block" : "rail");

  ui.composerMode = {
    mode,
    kind: actualKind,
    anchor: resolvedAnchor,
    fileId: ann ? ann.fileId : fileId,
    blockId: resolvedBlockId,
    selection,
    ann,
    category: ann?.category || "措辞润色",
    priority: ann?.priority || "normal",
    replacement: ann ? (ann.replacement || "") : (selection?.quote || ""),
    note: ann ? (ann.note || "") : "",
    showNote: !!(ann && ann.note),
  };

  if (resolvedAnchor === "rail") {
    if (!ui.rightOpen) {
      ui.rightOpen = true;
      document.getElementById("right-rail").classList.remove("collapsed");
    }
    renderInlineComposer(true);
  } else {
    // Clear top rail slot so only one composer exists at a time
    const slot = document.getElementById("inline-composer-slot");
    slot.innerHTML = "";
    slot.classList.add("hidden");
    if (resolvedAnchor === "block") {
      ui.editingBlockId = null;
      renderDocument();
    } else if (resolvedAnchor === "card") {
      renderRightRail();
    }
    focusActiveComposer();
  }
}

function closeComposer() {
  if (!ui.composerMode) return;
  const prevAnchor = ui.composerMode.anchor;
  ui.composerMode = null;
  const slot = document.getElementById("inline-composer-slot");
  slot.innerHTML = "";
  slot.classList.add("hidden");
  if (prevAnchor === "block") renderDocument();
  else if (prevAnchor === "card") renderRightRail();
}

function renderInlineComposer(autoFocus = false) {
  const slot = document.getElementById("inline-composer-slot");
  const cfg = ui.composerMode;
  if (!cfg || cfg.anchor !== "rail") {
    slot.innerHTML = "";
    slot.classList.add("hidden");
    return;
  }
  slot.innerHTML = buildComposerCardHtml(cfg);
  slot.classList.remove("hidden");
  if (autoFocus) focusActiveComposer();
}

function submitComposer() {
  const cfg = ui.composerMode;
  if (!cfg) return;
  const actualKind = cfg.kind;
  const note = (document.getElementById("ic-note")?.value ?? cfg.note ?? "").trim();
  const replacement = (document.getElementById("ic-replace")?.value ?? cfg.replacement ?? "").trim();
  const category = document.getElementById("ic-cat")?.value || cfg.category || "其他";
  const priority = cfg.priority || "normal";
  const origQuote = (cfg.ann ? cfg.ann.quote : cfg.selection?.quote) || "";

  if (actualKind === "suggest") {
    if (!replacement) {
      showToast("请填写改写后的文字");
      document.getElementById("ic-replace")?.focus({ preventScroll: true });
      return;
    }
    if (origQuote && replacement === origQuote) {
      showToast("改写后的文字与原文相同，请修改后再保存");
      const el = document.getElementById("ic-replace");
      if (el) {
        el.focus({ preventScroll: true });
        el.select();
      }
      return;
    }
  } else if (!note) {
    showToast("请填写修改意见或指令");
    document.getElementById("ic-note")?.focus({ preventScroll: true });
    return;
  }

  let savedId = null;
  if (cfg.mode === "edit" && cfg.ann) {
    cfg.ann.note = note;
    cfg.ann.category = category;
    cfg.ann.priority = priority;
    if (actualKind === "suggest") cfg.ann.replacement = replacement;
    cfg.ann.updatedAt = new Date().toISOString();
    savedId = cfg.ann.id;
  } else {
    const info = cfg.blockId ? blockIndex.get(cfg.blockId) : null;
    savedId = uid();
    state.annotations.push({
      id: savedId,
      kind: actualKind,
      fileId: info ? info.file.id : cfg.fileId,
      blockId: info ? info.block.id : null,
      section: info ? info.block.section : "",
      startLine: info ? info.block.startLine : 0,
      endLine: info ? info.block.endLine : 0,
      quote: cfg.selection?.quote || "",
      prefix: cfg.selection?.prefix || "",
      suffix: cfg.selection?.suffix || "",
      startOffset: cfg.selection?.startOffset ?? null,
      endOffset: cfg.selection?.endOffset ?? null,
      replacement: actualKind === "suggest" ? replacement : "",
      note,
      category,
      priority,
      resolved: false,
      createdAt: new Date().toISOString(),
    });
  }

  ui.composerMode = null;
  ui.focusedAnnId = savedId;
  const slot = document.getElementById("inline-composer-slot");
  slot.innerHTML = "";
  slot.classList.add("hidden");
  window.getSelection()?.removeAllRanges?.();
  saveState();
  renderAll();
  showToast("✓ 已原地保存");
}

function focusAnnotationCard(annId) {
  ui.focusedAnnId = annId;
  if (!ui.rightOpen) {
    ui.rightOpen = true;
    document.getElementById("right-rail").classList.remove("collapsed");
  }
  renderRightRail();
  requestAnimationFrame(() => {
    const card = document.getElementById(`rc-${annId}`);
    if (card) card.scrollIntoView({ behavior: "smooth", block: "nearest" });
  });
}

// ============================================================================
// 11. Export Action Plan Generator (Optimized for AI Agent Execution)
// ============================================================================
function generateActionPlanMarkdown() {
  const onlyOpen = document.getElementById("exp-only-open")?.checked ?? true;
  const includeProgress = document.getElementById("exp-include-progress")?.checked ?? true;

  const anns = state.annotations.filter((a) => !onlyOpen || !a.resolved);
  const edits = Object.values(state.edits).filter((e) => !onlyOpen || !e.resolved);

  const globalAnns = anns.filter((a) => a.kind === "global" && !a.fileId);
  const nowStr = new Date().toLocaleString("zh-CN", { hour12: false });

  const lines = [];
  const expCfg = manifest.exportConfig || {};
  lines.push(`# ${expCfg.planTitle || "文档修订执行方案"}（${manifest.meta.model_label || "Draft"}）`);
  lines.push("");
  lines.push(`请按以下审阅意见与手动修改内容，逐项更新 \`${expCfg.sourceRoot || "./"}\` 下的对应源稿文件：`);
  lines.push(`- **导出时间**：${nowStr}`);
  lines.push(`- **基线版本**：\`${manifest.docId}\`（共 ${manifest.stats.pdfPages} 页）`);
  lines.push(
    `- **修订汇总**：手动修改 **${edits.length}** 处 · 建议替换 **${anns.filter((a) => a.kind === "suggest").length}** 处 · 审阅批注 **${anns.filter((a) => a.kind === "comment" || a.kind === "global").length}** 条`
  );
  lines.push("");

  if (globalAnns.length) {
    lines.push("## 一、全文全局意见");
    lines.push("");
    globalAnns.forEach((a, idx) => {
      const p = PRIORITIES.find((x) => x.id === a.priority)?.label || "建议";
      lines.push(`${idx + 1}. **[${p} · ${a.category}]** ${a.note}`);
    });
    lines.push("");
  }

  lines.push("## 二、按文件逐项修订清单");
  lines.push("");

  let hasAnyFileItem = false;

  for (const file of manifest.files) {
    const fAnns = anns
      .filter((a) => a.fileId === file.id)
      .sort((a, b) => (a.startLine || 0) - (b.startLine || 0));
    const fEdits = edits
      .filter((e) => e.fileId === file.id)
      .sort((a, b) => (a.startLine || 0) - (b.startLine || 0));

    if (!fAnns.length && !fEdits.length) continue;
    hasAnyFileItem = true;

    lines.push(`### 文件：\`${file.relPath}\`（${file.label}）`);
    lines.push(`> 源稿基线 SHA-256 前12位：\`${file.sha256.slice(0, 12)}\``);
    lines.push("");

    // Merge and sort by startLine
    const merged = [
      ...fEdits.map((e) => ({ sortLine: e.startLine || 0, type: "edit", item: e })),
      ...fAnns.map((a) => ({ sortLine: a.startLine || 0, type: a.kind, item: a })),
    ].sort((a, b) => a.sortLine - b.sortLine);

    merged.forEach((entry, idx) => {
      const it = entry.item;
      const lineSpan =
        it.startLine > 0
          ? it.endLine > it.startLine
            ? `L${it.startLine}-L${it.endLine}`
            : `L${it.startLine}`
          : "全文件";
      const sec = it.section ? ` · ${it.section.replace(/^#+\s*/, "")}` : "";

      if (entry.type === "edit") {
        lines.push(`#### ${idx + 1}. [手动直接修改] \`${lineSpan}\`${sec}`);
        if (it.note) lines.push(`- **修改说明**：${it.note}`);
        lines.push("- **原稿内容**：");
        lines.push("```markdown");
        lines.push(it.originalRaw);
        lines.push("```");
        lines.push("- **直接替换为**：");
        lines.push("```markdown");
        lines.push(it.editedRaw);
        lines.push("```");
        lines.push("");
      } else if (entry.type === "suggest") {
        const p = PRIORITIES.find((x) => x.id === it.priority)?.label || "建议";
        lines.push(`#### ${idx + 1}. [建议替换 · ${p} · ${it.category}] \`${lineSpan}\`${sec}`);
        lines.push(`- **原表述**：\`${it.quote}\``);
        lines.push(`- **建议改为**：\`${it.replacement}\``);
        if (it.prefix || it.suffix) {
          lines.push(`- **定位上下文**：……${it.prefix}【${it.quote}】${it.suffix}……`);
        }
        if (it.note) lines.push(`- **补充说明**：${it.note}`);
        lines.push("");
      } else {
        const p = PRIORITIES.find((x) => x.id === it.priority)?.label || "建议";
        const tag = entry.type === "global" ? "章节整体意见" : "批注意见";
        lines.push(`#### ${idx + 1}. [${tag} · ${p} · ${it.category}] \`${lineSpan}\`${sec}`);
        if (it.quote) {
          lines.push(`- **锚定原文**：> ${it.quote}`);
        } else if (it.blockId) {
          const bInfo = blockIndex.get(it.blockId);
          if (bInfo) {
            const snippet = bInfo.block.raw.replace(/\n/g, " ").slice(0, 100);
            lines.push(`- **锚定段落/图表**：> ${snippet}${bInfo.block.raw.length > 100 ? "…" : ""}`);
          }
        }
        lines.push(`- **修改要求**：${it.note}`);
        lines.push("");
      }
    });
  }

  if (!hasAnyFileItem && !globalAnns.length) {
    lines.push("（当前尚未添加任何批注或手动修改。）");
    lines.push("");
  }

  if (includeProgress) {
    lines.push("## 三、当前审阅进度");
    lines.push("");
    manifest.files.forEach((f) => {
      lines.push(`- [${state.reviewedFiles[f.id] ? "x" : " "}] ${f.label}（\`${f.relPath}\`）`);
    });
    lines.push("");
  }

  lines.push("## 四、执行与核验要求");
  lines.push("");
  lines.push("1. 对 `[手动直接修改]` 条目，请严格按「直接替换为」内容落地；若存在笔误或格式冲突请向我说明。");
  lines.push("2. 对 `[建议替换]` 与 `[批注意见]` 条目，请结合上下文学术风格与实验数据核验后修改，不编造数据。");
  if (expCfg.postCommand) {
    lines.push(`3. 全部修改完成后，请运行 \`${expCfg.postCommand}\` 完成核验与重新排版，并同步更新加密审阅网页。`);
  }

  return lines.join("\n");
}

function openExportModal() {
  const md = generateActionPlanMarkdown();
  document.getElementById("export-preview").textContent = md;
  const onlyOpen = document.getElementById("exp-only-open").checked;
  const count = getTotalActionCount(onlyOpen);
  document.getElementById("export-summary-text").textContent = `共导出 ${count} 条修订项（${md.length.toLocaleString()} 字符）`;
  document.getElementById("export-backdrop").classList.remove("hidden");
}

// ============================================================================
// 12. Full-Text Search
// ============================================================================
function openSearchModal() {
  document.getElementById("search-backdrop").classList.remove("hidden");
  const input = document.getElementById("search-input");
  input.value = "";
  renderSearchResults("");
  setTimeout(() => input.focus(), 20);
}

function renderSearchResults(query) {
  const container = document.getElementById("search-results");
  const q = query.trim();
  if (!q) {
    container.innerHTML = `<div class="review-empty">输入关键词搜索全部文档内容…</div>`;
    return;
  }
  const qLower = q.toLowerCase();
  const hits = [];
  for (const file of manifest.files) {
    for (const blk of file.blocks) {
      const text = state.edits[blk.id]?.editedRaw || blk.raw;
      const idx = text.toLowerCase().indexOf(qLower);
      if (idx !== -1) {
        const start = Math.max(0, idx - 32);
        const end = Math.min(text.length, idx + q.length + 52);
        const rawSnippet = (start > 0 ? "…" : "") + text.slice(start, end) + (end < text.length ? "…" : "");
        const safeRegex = new RegExp(q.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "gi");
        const hi = escHtml(rawSnippet).replace(safeRegex, (m) => `<mark>${m}</mark>`);
        hits.push({
          fileId: file.id,
          fileLabel: file.label,
          blockId: blk.id,
          line: blk.startLine,
          section: blk.section,
          hi,
        });
        if (hits.length >= 40) break;
      }
    }
    if (hits.length >= 40) break;
  }

  if (!hits.length) {
    container.innerHTML = `<div class="review-empty">未找到包含 “${escHtml(q)}” 的内容</div>`;
    return;
  }

  container.innerHTML = hits
    .map(
      (h) => `
      <button class="search-item" data-search-file="${h.fileId}" data-search-block="${h.blockId}">
        <div class="search-item-meta">${escHtml(h.fileLabel)} · L${h.line}${h.section ? " · " + escHtml(h.section.replace(/^#+\s*/, "")) : ""}</div>
        <div class="search-item-snippet">${h.hi}</div>
      </button>
    `
    )
    .join("");
}

// ============================================================================
// 13. Citation Tooltip
// ============================================================================
function showCitePopover(targetEl, citeStr) {
  const pop = document.getElementById("cite-popover");
  const nums = new Set();
  for (const part of citeStr.split(/[,，、]/)) {
    const range = part.trim().match(/^(\d+)\s*[-–—~～]\s*(\d+)$/);
    if (range) {
      const a = parseInt(range[1], 10);
      const b = parseInt(range[2], 10);
      for (let k = a; k <= Math.min(b, a + 10); k++) nums.add(k);
    } else if (/^\d+$/.test(part.trim())) {
      nums.add(parseInt(part.trim(), 10));
    }
  }

  const items = [...nums].map((n) => {
    const txt = refsMap.get(n);
    return `<div class="cite-popover-item"><strong>[${n}]</strong> ${txt ? escHtml(txt) : "未找到对应参考文献条目"}</div>`;
  });
  pop.innerHTML = items.join("");
  pop.classList.remove("hidden");

  const rect = targetEl.getBoundingClientRect();
  const left = Math.min(window.innerWidth - 456, Math.max(12, rect.left - 40));
  const top = rect.bottom + 8 + pop.offsetHeight > window.innerHeight ? rect.top - pop.offsetHeight - 8 : rect.bottom + 8;
  pop.style.left = `${left}px`;
  pop.style.top = `${Math.max(12, top)}px`;
}

// ============================================================================
// 14. Event Bindings
// ============================================================================
function bindAppEvents() {
  // Topbar controls
  document.getElementById("toggle-left-btn").addEventListener("click", () => {
    ui.leftOpen = !ui.leftOpen;
    document.getElementById("left-rail").classList.toggle("collapsed", !ui.leftOpen);
  });

  document.getElementById("toggle-right-btn").addEventListener("click", () => {
    ui.rightOpen = !ui.rightOpen;
    document.getElementById("right-rail").classList.toggle("collapsed", !ui.rightOpen);
  });

  document.getElementById("toggle-pdf-btn").addEventListener("click", () => {
    if (ui.pdfOpen) closePdfPane();
    else openPdfPane();
  });

  document.getElementById("pdf-close-btn").addEventListener("click", closePdfPane);
  document.getElementById("pdf-alert-btn").addEventListener("click", () => {
    if (manifest?.pdf?.alertPage) navigatePdfPage(manifest.pdf.alertPage);
  });
  document.getElementById("pdf-open-tab-btn").addEventListener("click", () => {
    if (ui.pdfUrl) window.open(`${ui.pdfUrl}#page=${ui.pdfPage}`, "_blank");
  });
  document.getElementById("pdf-download-btn").addEventListener("click", () => {
    if (!ui.pdfUrl) return;
    const a = document.createElement("a");
    a.href = ui.pdfUrl;
    a.download = manifest.pdf.downloadName || "draft.pdf";
    a.click();
  });

  // Draggable split resizer
  const resizer = document.getElementById("split-resizer");
  const pdfPane = document.getElementById("pdf-pane");
  const centerStage = document.getElementById("center-stage");
  resizer.addEventListener("mousedown", (e) => {
    e.preventDefault();
    resizer.classList.add("dragging");
    const iframe = document.getElementById("pdf-frame");
    if (iframe) iframe.style.pointerEvents = "none";

    const onMove = (ev) => {
      const rect = centerStage.getBoundingClientRect();
      const pdfWidth = Math.max(280, Math.min(rect.width - 320, rect.right - ev.clientX));
      pdfPane.style.width = `${pdfWidth}px`;
    };
    const onUp = () => {
      resizer.classList.remove("dragging");
      const ifr = document.getElementById("pdf-frame");
      if (ifr) ifr.style.pointerEvents = "";
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
  });

  // Theme, Gist toggle & Font size
  document.getElementById("toggle-gist-btn").addEventListener("click", () => {
    ui.showGist = !ui.showGist;
    localStorage.setItem("rvw_studio_show_gist", ui.showGist ? "1" : "0");
    syncGistToggleUi();
  });

  document.getElementById("theme-btn").addEventListener("click", () => {
    ui.theme = ui.theme === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = ui.theme;
    localStorage.setItem("rvw_studio_theme", ui.theme);
  });

  document.getElementById("font-dec-btn").addEventListener("click", () => {
    ui.fontSize = Math.max(13.5, ui.fontSize - 1);
    document.documentElement.style.setProperty("--doc-font-size", `${ui.fontSize}px`);
    localStorage.setItem("rvw_studio_fontsize", String(ui.fontSize));
  });

  document.getElementById("font-inc-btn").addEventListener("click", () => {
    ui.fontSize = Math.min(21, ui.fontSize + 1);
    document.documentElement.style.setProperty("--doc-font-size", `${ui.fontSize}px`);
    localStorage.setItem("rvw_studio_fontsize", String(ui.fontSize));
  });

  // Lock button
  document.getElementById("lock-btn").addEventListener("click", () => {
    localStorage.removeItem(LS_KEY_PW);
    sessionStorage.removeItem(SS_KEY_PW);
    vault.clear();
    ui.pdfUrl = null;
    closePdfPane();
    document.getElementById("app").classList.add("hidden");
    document.getElementById("lock-screen").classList.remove("hidden");
    document.getElementById("passphrase-input").value = "";
    document.getElementById("passphrase-input").focus();
  });

  // Search & Report & Export modals
  document.getElementById("search-open-btn").addEventListener("click", openSearchModal);
  document.getElementById("search-input").addEventListener("input", (e) => renderSearchResults(e.target.value));
  document.getElementById("search-results").addEventListener("click", (e) => {
    const btn = e.target.closest(".search-item");
    if (!btn) return;
    document.getElementById("search-backdrop").classList.add("hidden");
    jumpToBlock(btn.dataset.searchFile, btn.dataset.searchBlock);
  });

  document.getElementById("progress-pill").addEventListener("click", () => {
    const body = document.getElementById("report-body");
    body.innerHTML = `
      <p><strong>文档标题：</strong>${escHtml(manifest.meta.title)}</p>
      <p><strong>作者 / 导师：</strong>${escHtml(manifest.meta.author)} / ${escHtml(manifest.meta.advisor)}（${escHtml(manifest.meta.college)} · ${escHtml(manifest.meta.major)}）</p>
      <p><strong>构建时间：</strong>${escHtml(manifest.builtAt)} · <strong>基线 ID：</strong><code>${escHtml(manifest.docId)}</code></p>
      <hr/>
      <h4>排版与数据核验报告摘要</h4>
      <pre>${escHtml(manifest.report || "无报告")}</pre>
    `;
    document.getElementById("report-backdrop").classList.remove("hidden");
  });

  const clearAllBtn = document.getElementById("clear-all-btn");
  clearAllBtn.addEventListener("click", () => {
    if (clearAllBtn.dataset.armed !== "1") {
      clearAllBtn.dataset.armed = "1";
      clearAllBtn.textContent = "再次点击确认清空全部";
      clearTimeout(clearAllBtn._t);
      clearAllBtn._t = setTimeout(() => {
        clearAllBtn.dataset.armed = "0";
        clearAllBtn.textContent = "清空全部本地批注与修改";
      }, 3500);
      return;
    }
    clearAllBtn.dataset.armed = "0";
    clearAllBtn.textContent = "清空全部本地批注与修改";
    state.annotations = [];
    state.edits = {};
    state.reviewedFiles = {};
    closeComposer();
    saveState();
    renderAll();
    document.getElementById("report-backdrop").classList.add("hidden");
    showToast("已清空全部本地修订记录");
  });

  document.getElementById("export-btn").addEventListener("click", openExportModal);
  document.getElementById("exp-only-open").addEventListener("change", openExportModal);
  document.getElementById("exp-include-progress").addEventListener("change", openExportModal);

  document.getElementById("copy-plan-btn").addEventListener("click", async () => {
    const md = generateActionPlanMarkdown();
    try {
      await navigator.clipboard.writeText(md);
      showToast("✓ 修订方案已复制，直接粘贴发给我即可！");
    } catch {
      const ta = document.createElement("textarea");
      ta.value = md;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
      showToast("✓ 修订方案已复制！");
    }
  });

  document.getElementById("download-md-btn").addEventListener("click", () => {
    const md = generateActionPlanMarkdown();
    const d = new Date();
    const stamp = `${d.getFullYear()}${String(d.getMonth() + 1).padStart(2, "0")}${String(d.getDate()).padStart(2, "0")}-${String(d.getHours()).padStart(2, "0")}${String(d.getMinutes()).padStart(2, "0")}`;
    const blob = new Blob([md], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${manifest.meta.model_label || "draft"}-修订方案-${stamp}.md`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });

  document.getElementById("export-json-btn").addEventListener("click", () => {
    const payload = { docId: manifest.docId, exportedAt: new Date().toISOString(), state };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `review-backup-${manifest.docId}.json`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    showToast("已下载进度备份 .json");
  });

  document.getElementById("import-json-btn").addEventListener("click", () => {
    document.getElementById("import-json-file").click();
  });

  document.getElementById("import-json-file").addEventListener("change", async (e) => {
    const f = e.target.files?.[0];
    if (!f) return;
    try {
      const parsed = JSON.parse(await f.text());
      const st = parsed.state || parsed;
      if (!Array.isArray(st.annotations) || typeof st.edits !== "object") {
        throw new Error("格式不正确");
      }
      state.annotations = st.annotations;
      state.edits = st.edits;
      state.reviewedFiles = st.reviewedFiles || {};
      saveState();
      renderAll();
      openExportModal();
      showToast("✓ 已导入审阅进度备份");
    } catch (err) {
      showToast("导入失败：" + err.message);
    }
    e.target.value = "";
  });

  // Left rail tabs & navigation
  document.querySelectorAll(".rail-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".rail-tab").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      const tab = btn.dataset.tab;
      document.getElementById("outline-panel").classList.toggle("hidden", tab !== "outline");
      document.getElementById("assets-panel").classList.toggle("hidden", tab !== "assets");
    });
  });

  document.getElementById("left-rail").addEventListener("click", (e) => {
    const chk = e.target.closest("[data-toggle-done]");
    if (chk) {
      e.stopPropagation();
      const fid = chk.dataset.toggleDone;
      state.reviewedFiles[fid] = !state.reviewedFiles[fid];
      saveState();
      renderTopbar();
      renderLeftRail();
      if (fid === state.activeFileId) renderDocument();
      return;
    }
    const fBtn = e.target.closest("[data-select-file]");
    if (fBtn) {
      selectFile(fBtn.dataset.selectFile);
      return;
    }
    const jBtn = e.target.closest("[data-jump-block]");
    if (jBtn) {
      jumpToBlock(jBtn.dataset.jumpFile, jBtn.dataset.jumpBlock);
    }
  });

  // Document Canvas interactions
  const canvas = document.getElementById("doc-canvas");
  canvas.addEventListener("mouseup", handleDocumentMouseUp);

  canvas.addEventListener("click", (e) => {
    if (e.target.closest(".inline-composer-card")) return;

    // Close cite popover unless clicking a cite
    if (!e.target.closest(".cite-sup")) {
      document.getElementById("cite-popover").classList.add("hidden");
    }

    const cite = e.target.closest(".cite-sup");
    if (cite) {
      e.stopPropagation();
      showCitePopover(cite, cite.dataset.cite);
      return;
    }

    const xref = e.target.closest(".xref-link");
    if (xref) {
      const target = xrefIndex.get(xref.dataset.xref);
      if (target) jumpToBlock(target.fileId, target.blockId);
      return;
    }

    const pdfChip = e.target.closest("[data-pdf-page]");
    if (pdfChip) {
      openPdfPane(parseInt(pdfChip.dataset.pdfPage, 10));
      return;
    }

    const figWrap = e.target.closest(".figure-img-wrap");
    if (figWrap) {
      const img = figWrap.querySelector("img");
      if (img) {
        document.getElementById("lightbox-img").src = img.src;
        document.getElementById("lightbox-caption").textContent = figWrap.dataset.figCaption || "";
        document.getElementById("lightbox").classList.remove("hidden");
      }
      return;
    }

    // Highlight click -> edit right in-place under this exact paragraph (zero jumping!)
    const hl = e.target.closest("[data-ann-id]");
    if (hl) {
      const ann = state.annotations.find((a) => a.id === hl.dataset.annId);
      if (ann) openComposer({ mode: "edit", ann, anchor: "block" });
      return;
    }

    // Chapter actions
    if (e.target.closest("#chapter-done-btn")) {
      state.reviewedFiles[state.activeFileId] = !state.reviewedFiles[state.activeFileId];
      saveState();
      renderAll();
      return;
    }
    if (e.target.closest("#chapter-note-btn")) {
      openComposer({ mode: "new", kind: "global", fileId: state.activeFileId });
      return;
    }

    const pager = e.target.closest(".pager-btn[data-select-file]");
    if (pager) {
      selectFile(pager.dataset.selectFile);
      return;
    }

    // Block hover tools
    const cmtBtn = e.target.closest("[data-blk-comment]");
    if (cmtBtn) {
      openComposer({ mode: "new", kind: "comment", blockId: cmtBtn.dataset.blkComment });
      return;
    }

    const editBtn = e.target.closest("[data-blk-edit]");
    if (editBtn) {
      ui.composerMode = null;
      ui.editingBlockId = editBtn.dataset.blkEdit;
      hideSelectionToolbar();
      renderDocument();
      return;
    }

    const modeBtn = e.target.closest("[data-blk-mode]");
    if (modeBtn) {
      const bid = modeBtn.dataset.blkId;
      if (modeBtn.dataset.blkMode === "diff") ui.diffViewBlocks.add(bid);
      else ui.diffViewBlocks.delete(bid);
      renderDocument();
      return;
    }

    // Inline editor tabs & buttons
    const edTab = e.target.closest(".ed-tab");
    if (edTab) {
      const ed = edTab.closest(".inline-editor");
      const bid = ed.dataset.editorBlock;
      const tab = edTab.dataset.edTab;
      ed.querySelectorAll(".ed-tab").forEach((t) => t.classList.toggle("active", t === edTab));
      ed.querySelector(".ed-pane-write").classList.toggle("hidden", tab !== "write");
      ed.querySelector(".ed-pane-diff").classList.toggle("hidden", tab !== "diff");
      ed.querySelector(".ed-pane-preview").classList.toggle("hidden", tab !== "preview");
      const info = blockIndex.get(bid);
      const val = document.getElementById(`ed-ta-${bid}`).value;
      if (tab === "diff" && info) {
        document.getElementById(`ed-diff-${bid}`).innerHTML = renderDiffHtml(info.block.raw, val);
      } else if (tab === "preview" && info) {
        document.getElementById(`ed-prev-${bid}`).innerHTML = renderBlockHtml(info.block, val);
      }
      return;
    }

    const edCancel = e.target.closest("[data-ed-cancel]");
    if (edCancel) {
      ui.editingBlockId = null;
      renderDocument();
      return;
    }

    const edRevert = e.target.closest("[data-ed-revert]");
    if (edRevert) {
      const bid = edRevert.dataset.edRevert;
      delete state.edits[bid];
      ui.diffViewBlocks.delete(bid);
      ui.editingBlockId = null;
      saveState();
      renderAll();
      showToast("已还原为初稿原文");
      return;
    }

    const edSave = e.target.closest("[data-ed-save]");
    if (edSave) {
      saveInlineEdit(edSave.dataset.edSave);
    }
  });

  // Cmd+Enter inside inline editor
  canvas.addEventListener("keydown", (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key === "Enter" && ui.editingBlockId) {
      e.preventDefault();
      saveInlineEdit(ui.editingBlockId);
    }
  });

  // Selection toolbar actions
  document.getElementById("sel-comment-btn").addEventListener("click", () => {
    if (!ui.pendingSelection) return;
    openComposer({
      mode: "new",
      kind: "comment",
      blockId: ui.pendingSelection.blockId,
      selection: ui.pendingSelection,
    });
  });

  document.getElementById("sel-suggest-btn").addEventListener("click", () => {
    if (!ui.pendingSelection) return;
    openComposer({
      mode: "new",
      kind: "suggest",
      blockId: ui.pendingSelection.blockId,
      selection: ui.pendingSelection,
    });
  });

  document.getElementById("sel-copy-btn").addEventListener("click", async () => {
    if (ui.pendingSelection?.quote) {
      await navigator.clipboard.writeText(ui.pendingSelection.quote).catch(() => {});
      showToast("已复制选中文字");
    }
    hideSelectionToolbar();
  });

  // Unified In-Place Composer delegation across workspace (block / right-card / rail-slot)
  const workspaceEl = document.getElementById("workspace");
  workspaceEl.addEventListener("click", (e) => {
    const card = e.target.closest(".inline-composer-card");
    if (!card || !ui.composerMode) return;
    if (e.target.closest("[data-ic-cancel]")) {
      e.stopPropagation();
      closeComposer();
      return;
    }
    if (e.target.closest("[data-ic-submit]")) {
      e.stopPropagation();
      submitComposer();
      return;
    }
    const delBtn = e.target.closest("[data-ic-delete]");
    if (delBtn) {
      e.stopPropagation();
      const id = delBtn.dataset.icDelete;
      state.annotations = state.annotations.filter((a) => a.id !== id);
      ui.composerMode = null;
      const slot = document.getElementById("inline-composer-slot");
      slot.innerHTML = "";
      slot.classList.add("hidden");
      saveState();
      renderAll();
      showToast("已删除");
      return;
    }
    const showNoteBtn = e.target.closest("[data-ic-show-note]");
    if (showNoteBtn) {
      e.stopPropagation();
      ui.composerMode.replacement = document.getElementById("ic-replace")?.value ?? ui.composerMode.replacement;
      ui.composerMode.showNote = true;
      if (ui.composerMode.anchor === "block") renderDocument();
      else if (ui.composerMode.anchor === "card") renderRightRail();
      else renderInlineComposer(false);
      requestAnimationFrame(() => document.getElementById("ic-note")?.focus({ preventScroll: true }));
      return;
    }
    const modeBtn = e.target.closest("[data-ic-kind]");
    if (modeBtn) {
      e.stopPropagation();
      if (document.getElementById("ic-note")) ui.composerMode.note = document.getElementById("ic-note").value;
      if (document.getElementById("ic-replace")) ui.composerMode.replacement = document.getElementById("ic-replace").value;
      ui.composerMode.kind = modeBtn.dataset.icKind;
      if (ui.composerMode.anchor === "block") renderDocument();
      else if (ui.composerMode.anchor === "card") renderRightRail();
      else renderInlineComposer(false);
      focusActiveComposer();
      return;
    }
    const prioBtn = e.target.closest("[data-ic-prio]");
    if (prioBtn) {
      e.stopPropagation();
      ui.composerMode.priority = prioBtn.dataset.icPrio;
      card.querySelectorAll(".ic-prio-btn").forEach((b) => b.classList.toggle("active", b === prioBtn));
    }
  });
  workspaceEl.addEventListener("change", (e) => {
    if (e.target.id === "ic-cat" && ui.composerMode) {
      ui.composerMode.category = e.target.value;
    }
  });
  workspaceEl.addEventListener("keydown", (e) => {
    if (!e.target.closest?.(".inline-composer-card") || !ui.composerMode) return;
    if (e.isComposing || e.keyCode === 229) return;
    if (e.key === "Escape") {
      e.preventDefault();
      e.stopPropagation();
      closeComposer();
      return;
    }
    if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
      e.preventDefault();
      submitComposer();
      return;
    }
    // Single-box Enter submits immediately in 原地改写 (#ic-replace) unless Shift+Enter
    if (e.target.id === "ic-replace" && e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      submitComposer();
    }
  });

  // Right rail controls
  document.getElementById("add-global-note-btn").addEventListener("click", () => {
    openComposer({ mode: "new", kind: "global", fileId: null, anchor: "rail" });
  });

  document.getElementById("scope-filter").addEventListener("click", (e) => {
    const btn = e.target.closest(".seg-btn");
    if (!btn) return;
    ui.scopeFilter = btn.dataset.scope;
    document.querySelectorAll("#scope-filter .seg-btn").forEach((b) => b.classList.toggle("active", b === btn));
    renderRightRail();
  });

  document.getElementById("type-filter").addEventListener("change", (e) => {
    ui.typeFilter = e.target.value;
    renderRightRail();
  });

  document.getElementById("review-list").addEventListener("click", (e) => {
    if (e.target.closest(".inline-composer-card")) return;
    const annEdit = e.target.closest("[data-ann-edit]");
    if (annEdit) {
      e.stopPropagation();
      const ann = state.annotations.find((a) => a.id === annEdit.dataset.annEdit);
      if (ann) openComposer({ mode: "edit", ann, anchor: "card" });
      return;
    }
    const annRes = e.target.closest("[data-ann-resolve]");
    if (annRes) {
      e.stopPropagation();
      const ann = state.annotations.find((a) => a.id === annRes.dataset.annResolve);
      if (ann) {
        ann.resolved = !ann.resolved;
        saveState();
        renderAll();
      }
      return;
    }
    const annDel = e.target.closest("[data-ann-delete]");
    if (annDel) {
      e.stopPropagation();
      state.annotations = state.annotations.filter((a) => a.id !== annDel.dataset.annDelete);
      saveState();
      renderAll();
      showToast("已删除批注");
      return;
    }
    const editOpen = e.target.closest("[data-edit-open]");
    if (editOpen) {
      e.stopPropagation();
      const bid = editOpen.dataset.editOpen;
      const info = blockIndex.get(bid);
      if (info) {
        if (info.file.id !== state.activeFileId) selectFile(info.file.id, false);
        ui.editingBlockId = bid;
        renderDocument();
        jumpToBlock(info.file.id, bid);
      }
      return;
    }
    const editRes = e.target.closest("[data-edit-resolve]");
    if (editRes) {
      e.stopPropagation();
      const ed = state.edits[editRes.dataset.editResolve];
      if (ed) {
        ed.resolved = !ed.resolved;
        saveState();
        renderAll();
      }
      return;
    }
    const editDel = e.target.closest("[data-edit-delete]");
    if (editDel) {
      e.stopPropagation();
      const bid = editDel.dataset.editDelete;
      delete state.edits[bid];
      ui.diffViewBlocks.delete(bid);
      saveState();
      renderAll();
      showToast("已撤销手动修改");
      return;
    }

    const card = e.target.closest(".review-card");
    if (card) {
      const fid = card.dataset.cardJumpFile;
      const bid = card.dataset.cardJumpBlock;
      if (fid) jumpToBlock(fid, bid);
    }
  });

  // Modal close buttons & backdrop clicks
  document.querySelectorAll("[data-close]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.getElementById(btn.dataset.close).classList.add("hidden");
    });
  });

  document.querySelectorAll(".modal-backdrop").forEach((bd) => {
    bd.addEventListener("click", (e) => {
      if (e.target === bd) bd.classList.add("hidden");
    });
  });

  // Lightbox close
  document.getElementById("lightbox").addEventListener("click", (e) => {
    if (e.target.id === "lightbox" || e.target.id === "lightbox-close") {
      document.getElementById("lightbox").classList.add("hidden");
    }
  });

  // Global keyboard shortcuts
  window.addEventListener("keydown", (e) => {
    if (!manifest) return;
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      openSearchModal();
      return;
    }
    if (e.key === "Escape") {
      hideSelectionToolbar();
      document.getElementById("cite-popover").classList.add("hidden");
      document.getElementById("lightbox").classList.add("hidden");
      document.querySelectorAll(".modal-backdrop").forEach((m) => m.classList.add("hidden"));
      if (ui.composerMode) {
        closeComposer();
      }
      if (ui.editingBlockId) {
        ui.editingBlockId = null;
        renderDocument();
      }
    }
  });

  // Hide floating toolbar / cite popover on outside click
  document.addEventListener("mousedown", (e) => {
    if (!e.target.closest("#selection-toolbar") && !e.target.closest("#doc-canvas")) {
      hideSelectionToolbar();
    }
    if (!e.target.closest("#cite-popover") && !e.target.closest(".cite-sup")) {
      document.getElementById("cite-popover").classList.add("hidden");
    }
  });
}

function saveInlineEdit(blockId) {
  const info = blockIndex.get(blockId);
  if (!info) return;
  const newRaw = document.getElementById(`ed-ta-${blockId}`).value.replace(/\r\n/g, "\n").trimEnd();
  const note = document.getElementById(`ed-note-${blockId}`).value.trim();

  if (newRaw === info.block.raw) {
    delete state.edits[blockId];
    ui.diffViewBlocks.delete(blockId);
  } else {
    state.edits[blockId] = {
      blockId,
      fileId: info.file.id,
      section: info.block.section,
      startLine: info.block.startLine,
      endLine: info.block.endLine,
      originalRaw: info.block.raw,
      editedRaw: newRaw,
      note,
      resolved: false,
      updatedAt: new Date().toISOString(),
    };
  }
  ui.editingBlockId = null;
  saveState();
  renderAll();
  showToast("✓ 修改已保存");
}

// ============================================================================
// 15. Unlock Flow & Bootstrap
// ============================================================================
let appInitialized = false;

async function performUnlock(passphrase, rememberDevice = false) {
  const btn = document.getElementById("unlock-btn");
  const spinner = document.getElementById("unlock-spinner");
  const errEl = document.getElementById("unlock-error");
  btn.disabled = true;
  spinner.classList.remove("hidden");
  errEl.classList.add("hidden");

  try {
    manifest = await vault.unlock(passphrase);
    if (rememberDevice) {
      localStorage.setItem(LS_KEY_PW, passphrase);
    } else {
      sessionStorage.setItem(SS_KEY_PW, passphrase);
    }

    buildIndexes();
    loadState();
    if (!appInitialized) {
      bindAppEvents();
      appInitialized = true;
    }

    // Collapse side rails on narrow screens initially
    if (window.innerWidth <= 880) {
      ui.leftOpen = false;
      ui.rightOpen = false;
      document.getElementById("left-rail").classList.add("collapsed");
      document.getElementById("right-rail").classList.add("collapsed");
    }

    const alertBtn = document.getElementById("pdf-alert-btn");
    if (manifest.pdf?.alertPage) {
      alertBtn.textContent = manifest.pdf.alertLabel || `跳至第${manifest.pdf.alertPage}页`;
      alertBtn.title = manifest.pdf.alertTitle || "";
      alertBtn.classList.remove("hidden");
    } else {
      alertBtn.classList.add("hidden");
    }

    document.getElementById("lock-screen").classList.add("hidden");
    document.getElementById("app").classList.remove("hidden");
    renderAll();
  } catch (err) {
    localStorage.removeItem(LS_KEY_PW);
    sessionStorage.removeItem(SS_KEY_PW);
    errEl.textContent = "密钥错误或文件校验失败，请重试。";
    errEl.classList.remove("hidden");
  } finally {
    btn.disabled = false;
    spinner.classList.add("hidden");
  }
}

function initLockScreen() {
  const form = document.getElementById("unlock-form");
  const pwInput = document.getElementById("passphrase-input");
  const toggleBtn = document.getElementById("toggle-pw-btn");
  const rememberChk = document.getElementById("remember-device");

  toggleBtn.addEventListener("click", () => {
    pwInput.type = pwInput.type === "password" ? "text" : "password";
  });

  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const pw = pwInput.value.trim();
    if (!pw) return;
    performUnlock(pw, rememberChk.checked);
  });

  // Check optional #key=... fragment (never sent to server; stripped immediately)
  const hashMatch = window.location.hash.match(/key=([^&]+)/);
  if (hashMatch) {
    const pw = decodeURIComponent(hashMatch[1]);
    history.replaceState(null, "", window.location.pathname + window.location.search);
    performUnlock(pw, false);
    return;
  }

  // Check saved key
  const saved = localStorage.getItem(LS_KEY_PW) || sessionStorage.getItem(SS_KEY_PW);
  if (saved) {
    performUnlock(saved, !!localStorage.getItem(LS_KEY_PW));
  } else {
    pwInput.focus();
  }
}

initLockScreen();
