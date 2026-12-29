const REGIONS = {
  mldsa65: {
    totalBytes: 5293,
    cols: 96,
    address: "0x0000000000000000000000000000000000000071",
    regions: [
      { key: "pk_rho", short: "rho", label: "PK.rho (32 B)", start: 0, end: 32, group: "pubkey", tint: "#f0e8d4" },
      { key: "pk_t1", short: "PK.t1", label: "PK.t1 (1,920 B)", start: 32, end: 1952, group: "pubkey", tint: "#f4f0e6" },
      { key: "msg", short: "Msg", label: "Message (32 B)", start: 1952, end: 1984, group: "message", tint: "#fcedc5" },
      { key: "sig_ctilde", short: "c~", label: "Sig.c~ (48 B)", start: 1984, end: 2032, group: "signature", tint: "#dfe9fc" },
      { key: "sig_z", short: "Sig.z (5 polys)", label: "Sig.z (3,200 B)", start: 2032, end: 5232, group: "signature", tint: "#edf2fb" },
      { key: "sig_h", short: "h", label: "Sig.h (61 B)", start: 5232, end: 5293, group: "signature", tint: "#dce4f7" },
    ],
  },
  slhdsa: {
    totalBytes: 7920,
    cols: 112,
    address: "0x0000000000000000000000000000000000000072",
    regions: [
      { key: "pk_seed", short: "seed", label: "PK.seed (16 B)", start: 0, end: 16, group: "pubkey", tint: "#f0e8d4" },
      { key: "pk_root", short: "root", label: "PK.root (16 B)", start: 16, end: 32, group: "pubkey", tint: "#e9dfc5" },
      { key: "msg", short: "Msg", label: "Message (32 B)", start: 32, end: 64, group: "message", tint: "#fcedc5" },
      { key: "sig_r", short: "R", label: "Sig.R (16 B)", start: 64, end: 80, group: "signature", tint: "#dfe9fc" },
      { key: "sig_fors", short: "Sig.FORS (14 trees)", label: "Sig.FORS (2,912 B)", start: 80, end: 2992, group: "signature", tint: "#edf2fb" },
      { key: "sig_ht", short: "Sig.HT (7 layers)", label: "Sig.HT (4,928 B)", start: 2992, end: 7920, group: "signature", tint: "#e4ebf9" },
    ],
  },
};

const state = {
  corpus: null,
  report: null,
  vectors: [],
  vectorById: new Map(),
  baseBytesCache: new Map(),
  outcomes: new Map(), // id -> { pass, latencyMs, pending }
  offsetMap: { mldsa65: new Map(), slhdsa: new Map() }, // offset -> vector[]
  filtered: [],
  page: 0,
  pageSize: 50,
  selectedId: null,
  running: false,
  abortCtrl: null,
  byosLast: null,
  pqMod: null,
};

function esc(s) {
  return String(s ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function hexToBytes(hex) {
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex;
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function resolveInputHex(v) {
  if (typeof v.input === "string") return v.input;
  let base = state.baseBytesCache.get(v.baseId);
  if (!base) {
    base = hexToBytes(state.corpus.baseInputs[v.baseId]);
    state.baseBytesCache.set(v.baseId, base);
  }
  const copy = new Uint8Array(base);
  if (Array.isArray(v.patches)) {
    for (const [off, val, mode] of v.patches) {
      if (mode === "set") copy[off] = val & 0xff;
      else copy[off] ^= val & 0xff;
    }
  }
  return bytesToHex(copy);
}

function describeByteAnatomy(alg, offset) {
  const spec = REGIONS[alg];
  let reg = spec.regions.find((r) => offset >= r.start && offset < r.end);
  if (!reg) return `Byte ${offset}`;
  if (alg === "mldsa65") {
    if (reg.key === "sig_z") {
      const rel = offset - 2032;
      const poly = Math.floor(rel / 640);
      const inPoly = rel % 640;
      const approxCoeff = Math.min(255, Math.floor((inPoly * 8) / 20));
      return `Sig.z · Poly ${poly}/4 · ~Coeff ${approxCoeff}`;
    }
    if (reg.key === "sig_h") {
      const rel = offset - 5232;
      return rel < 55 ? `Sig.h · Hint index slot ${rel}/54` : `Sig.h · Cumulative count y[${rel - 55}]`;
    }
    if (reg.key === "pk_t1") {
      const rel = offset - 32;
      const poly = Math.floor(rel / 320);
      return `PK.t1 · Poly ${poly}/5 (byte ${rel % 320}/319)`;
    }
  } else if (alg === "slhdsa") {
    if (reg.key === "sig_fors") {
      const rel = offset - 80;
      const tree = Math.floor(rel / 208);
      const inTree = rel % 208;
      if (inTree < 16) return `Sig.FORS · Tree ${tree}/13 · Secret leaf sk`;
      const level = Math.floor((inTree - 16) / 16);
      return `Sig.FORS · Tree ${tree}/13 · Auth level ${level}/11`;
    }
    if (reg.key === "sig_ht") {
      const rel = offset - 2992;
      const layer = Math.floor(rel / 704);
      const inLayer = rel % 704;
      if (inLayer < 560) {
        const chain = Math.floor(inLayer / 16);
        return `Sig.HT · Layer ${layer}/6 · WOTS+ chain ${chain}/34`;
      }
      const xmssLvl = Math.floor((inLayer - 560) / 16);
      return `Sig.HT · Layer ${layer}/6 · XMSS auth level ${xmssLvl}/8`;
    }
  }
  return reg.label;
}

async function rpcCall(url, method, params, signal = null) {
  const t0 = performance.now();
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    signal,
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const json = await res.json();
  if (json.error) throw new Error(json.error.message || JSON.stringify(json.error));
  return { result: json.result, latencyMs: Math.round(performance.now() - t0) };
}

function formatUtc3(iso) {
  try {
    const d = new Date(iso);
    return (
      new Intl.DateTimeFormat("en-GB", {
        timeZone: "Etc/GMT-3",
        year: "numeric",
        month: "short",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        hour12: false,
      }).format(d) + " UTC+3"
    );
  } catch {
    return iso;
  }
}

function getSelectedRpc() {
  const sel = document.getElementById("rpc-select").value;
  if (sel === "custom") {
    return document.getElementById("rpc-custom").value.trim() || "https://data-seed-prebsc-1-s1.bnbchain.org:8545";
  }
  return sel;
}

function renderHero() {
  const r = state.report;
  const c = state.corpus;
  if (!r || !c) return;

  document.getElementById("hero-run-time").textContent = formatUtc3(r.finishedAt);
  document.getElementById("hero-block").textContent = `#${r.blockNumber.toLocaleString("en-US")} · chainId ${r.chainId}`;

  const mnEl = document.getElementById("hero-mainnet");
  if (r.mainnetStatus && !r.mainnetStatus.error) {
    mnEl.innerHTML = r.mainnetStatus.activated
      ? `<span class="pill pill-pass">Activated</span>`
      : `<span class="pill pill-warn">Not Activated</span> <span class="mono muted-sm">#${r.mainnetStatus.blockNumber.toLocaleString("en-US")}</span>`;
  } else {
    mnEl.textContent = "Unprobed";
  }

  document.getElementById("stat-geth").textContent = `${r.summary.passed.toLocaleString("en-US")} / ${r.summary.total.toLocaleString("en-US")} PASS`;
  const shortVer = (r.primaryClientVersion || "Geth").split("/").slice(0, 2).join("/");
  document.getElementById("stat-geth-sub").textContent = `${shortVer} · median ${r.summary.medianLatencyMs ?? "-"} ms`;

  if (r.clientDifferential) {
    const cd = r.clientDifferential;
    document.getElementById("stat-reth").textContent = `${cd.agreements.toLocaleString("en-US")} / ${cd.tested.toLocaleString("en-US")} AGREE`;
    const rVer = (cd.secondaryClient.clientVersion || "reth-bsc").split("/").slice(0, 2).join("/");
    document.getElementById("stat-reth-sub").textContent = `${rVer} · ${cd.divergencesCount} divergences`;
  }

  document.getElementById("stat-oracles").textContent = `${c.counts.total.toLocaleString("en-US")} / ${c.counts.total.toLocaleString("en-US")} AGREE`;
}

function buildOffsetIndex() {
  state.offsetMap.mldsa65.clear();
  state.offsetMap.slhdsa.clear();
  for (const v of state.vectors) {
    if (v.mutation && typeof v.mutation.offset === "number") {
      const m = state.offsetMap[v.alg];
      if (!m.has(v.mutation.offset)) m.set(v.mutation.offset, []);
      m.get(v.mutation.offset).push(v);
    }
  }
}

function renderRegionBars(alg) {
  const spec = REGIONS[alg];
  const bar = document.getElementById(`regions-${alg}`);
  bar.innerHTML = spec.regions
    .map((r) => {
      const pct = Math.max(6, ((r.end - r.start) / spec.totalBytes) * 100);
      return `<div class="region-seg g-${r.group}" style="flex:${pct} 1 0" title="${esc(r.label)}: bytes ${r.start}..${r.end - 1}">${esc(r.short)}</div>`;
    })
    .join("");

  // Region stats
  const statsEl = document.getElementById(`region-stats-${alg}`);
  const counts = {};
  for (const r of spec.regions) counts[r.key] = { flips: 0, struct: 0 };
  for (const v of state.vectors) {
    if (v.alg !== alg || !v.mutation?.regionKey) continue;
    const bucket = counts[v.mutation.regionKey];
    if (!bucket) continue;
    if (v.category === "bitflip-sweep") bucket.flips++;
    else bucket.struct++;
  }
  statsEl.innerHTML = spec.regions
    .map((r) => {
      const c = counts[r.key];
      const total = c.flips + c.struct;
      return `<div class="rstat"><div class="rstat-name">${esc(r.short)}</div><div class="rstat-val">${total} tests (${c.flips} flips, ${c.struct} struct)</div></div>`;
    })
    .join("");
}

function drawAnatomyCanvas(alg) {
  const spec = REGIONS[alg];
  const canvas = document.getElementById(`canvas-${alg}`);
  if (!canvas) return;
  const wrap = canvas.parentElement;
  const cssW = Math.max(240, wrap.clientWidth - 16);
  const cols = spec.cols;
  const rows = Math.ceil(spec.totalBytes / cols);
  const cell = Math.max(2.6, cssW / cols);
  const cssH = Math.ceil(rows * cell);

  const dpr = window.devicePixelRatio || 1;
  canvas.width = Math.round(cssW * dpr);
  canvas.height = Math.round(cssH * dpr);
  canvas.style.width = cssW + "px";
  canvas.style.height = cssH + "px";

  const ctx = canvas.getContext("2d");
  ctx.scale(dpr, dpr);
  ctx.clearRect(0, 0, cssW, cssH);

  const oMap = state.offsetMap[alg];
  let algPassed = 0;
  let algTotal = 0;
  for (const v of state.vectors) {
    if (v.alg !== alg) continue;
    algTotal++;
    const o = state.outcomes.get(v.id);
    if (o && o.pass) algPassed++;
  }
  document.getElementById(`plate-${alg}-count`).textContent = `${algPassed.toLocaleString("en-US")} / ${algTotal.toLocaleString("en-US")} PASS`;

  const gap = cell >= 5 ? 0.8 : 0.35;
  const drawSize = Math.max(1.5, cell - gap);

  for (let i = 0; i < spec.totalBytes; i++) {
    const col = i % cols;
    const row = Math.floor(i / cols);
    const x = col * cell;
    const y = row * cell;

    const vecs = oMap.get(i);
    let fill = null;
    if (vecs && vecs.length > 0) {
      let hasFail = false;
      let hasPending = false;
      let hasStruct = false;
      for (const v of vecs) {
        const o = state.outcomes.get(v.id);
        if (o?.pending) hasPending = true;
        else if (o && !o.pass) hasFail = true;
        if (v.category !== "bitflip-sweep") hasStruct = true;
      }
      if (hasFail) fill = "#c4314b";
      else if (hasPending) fill = "#d97706";
      else if (hasStruct) fill = "#1d4ed8";
      else fill = "#0e7a4b";
    } else {
      const reg = spec.regions.find((r) => i >= r.start && i < r.end);
      fill = reg ? reg.tint : "#eae6dd";
    }
    ctx.fillStyle = fill;
    ctx.fillRect(x, y, drawSize, drawSize);
  }

  // Highlight region start markers subtly
  ctx.strokeStyle = "rgba(18, 21, 28, 0.45)";
  ctx.lineWidth = 1;
  for (const r of spec.regions) {
    if (r.start === 0) continue;
    const col = r.start % cols;
    const row = Math.floor(r.start / cols);
    const x = col * cell;
    const y = row * cell;
    ctx.beginPath();
    ctx.moveTo(x, y);
    ctx.lineTo(x, y + cell);
    ctx.stroke();
  }

  // Spotlight currently selected vector's byte offset on the anatomy canvas
  if (state.selectedId) {
    const sel = state.vectorById.get(state.selectedId);
    if (sel && sel.alg === alg && sel.mutation && typeof sel.mutation.offset === "number") {
      const idx = sel.mutation.offset;
      const col = idx % cols;
      const row = Math.floor(idx / cols);
      const cx = col * cell + drawSize / 2;
      const cy = row * cell + drawSize / 2;
      ctx.strokeStyle = "#c98a00";
      ctx.lineWidth = 2;
      ctx.beginPath();
      ctx.arc(cx, cy, Math.max(5, cell * 1.15), 0, Math.PI * 2);
      ctx.stroke();
    }
  }

  canvas._layout = { cols, rows, cell, cssW, cssH };
}

function attachAnatomyInteraction(alg) {
  const canvas = document.getElementById(`canvas-${alg}`);
  const tooltip = document.getElementById(`tooltip-${alg}`);
  const spec = REGIONS[alg];

  function getOffsetFromEvent(e) {
    const rect = canvas.getBoundingClientRect();
    const layout = canvas._layout;
    if (!layout) return null;
    const x = e.clientX - rect.left;
    const y = e.clientY - rect.top;
    const col = Math.floor(x / layout.cell);
    const row = Math.floor(y / layout.cell);
    if (col < 0 || col >= layout.cols || row < 0) return null;
    const offset = row * layout.cols + col;
    if (offset < 0 || offset >= spec.totalBytes) return null;
    return { offset, x, y };
  }

  canvas.addEventListener("mousemove", (e) => {
    const hit = getOffsetFromEvent(e);
    if (!hit) {
      tooltip.classList.add("hidden");
      return;
    }
    const { offset, x, y } = hit;
    const desc = describeByteAnatomy(alg, offset);
    const vecs = state.offsetMap[alg].get(offset) || [];
    let detail = `<div class="mono">Byte ${offset.toLocaleString("en-US")} / ${(spec.totalBytes - 1).toLocaleString("en-US")}</div>`;
    detail += `<div><strong>${esc(desc)}</strong></div>`;
    if (vecs.length > 0) {
      const v = vecs[0];
      const o = state.outcomes.get(v.id);
      const st = o?.pending ? "RUNNING" : o ? (o.pass ? "PASS" : "FAIL") : "READY";
      detail += `<div class="mono" style="margin-top:4px;color:#86efac">${esc(v.id)} [${st}]</div>`;
      if (vecs.length > 1) detail += `<div style="opacity:0.8">+${vecs.length - 1} more vector(s) at this offset</div>`;
      detail += `<div style="opacity:0.75;margin-top:2px">Click to inspect vector</div>`;
    } else {
      detail += `<div style="opacity:0.75;margin-top:2px">Untested byte position</div>`;
    }
    tooltip.innerHTML = detail;
    tooltip.classList.remove("hidden");

    const wrapRect = canvas.parentElement.getBoundingClientRect();
    const left = Math.min(wrapRect.width - 270, Math.max(8, x + 16));
    const top = Math.max(8, y - 10);
    tooltip.style.left = left + "px";
    tooltip.style.top = top + "px";
  });

  canvas.addEventListener("mouseleave", () => {
    tooltip.classList.add("hidden");
  });

  canvas.addEventListener("click", (e) => {
    const hit = getOffsetFromEvent(e);
    if (!hit) return;
    const vecs = state.offsetMap[alg].get(hit.offset);
    if (vecs && vecs.length > 0) {
      selectVector(vecs[0].id);
      document.getElementById("inspector-pane").scrollIntoView({ behavior: "smooth", block: "nearest" });
    }
  });
}

function renderGasTable() {
  const tbody = document.getElementById("gas-tbody");
  const eg = state.report?.exactGas;
  if (!eg) {
    tbody.innerHTML = `<tr><td colspan="8" class="muted">No exact gas data in report.</td></tr>`;
    return;
  }
  tbody.innerHTML = Object.values(eg)
    .map((g) => {
      const obs =
        g.precompileGasObserved !== null
          ? `<span class="pill pill-pass">${g.precompileGasObserved.toLocaleString("en-US")}</span>`
          : `<span class="pill pill-info">Floor-dominated</span>`;
      const ret = g.returnHex
        ? g.returnHex.endsWith("01")
          ? `<span class="pill pill-pass">32B 1</span>`
          : `<span class="pill pill-warn">32B 0</span>`
        : "—";
      const errText = g.outOfGasErrorAtMinus1 ? esc(g.outOfGasErrorAtMinus1) : "out of gas";
      return `<tr>
        <td><strong>${esc(g.label)}</strong></td>
        <td class="num">${g.exactMinGas?.toLocaleString("en-US") ?? "—"}</td>
        <td class="num">${g.intrinsicGas?.toLocaleString("en-US") ?? "—"}</td>
        <td class="num">${g.eip7623FloorGas?.toLocaleString("en-US") ?? "—"}</td>
        <td class="num">${obs}</td>
        <td class="num">${g.specPrecompileGas.toLocaleString("en-US")}</td>
        <td>${ret}</td>
        <td class="mono muted-sm" style="max-width:260px;overflow-wrap:anywhere">${errText}</td>
      </tr>`;
    })
    .join("");
}

function renderClientTable() {
  const tbody = document.getElementById("client-tbody");
  const list = state.report?.clientDiversity;
  if (!list || !list.length) {
    tbody.innerHTML = `<tr><td colspan="4" class="muted">No client diversity probe data.</td></tr>`;
    return;
  }
  tbody.innerHTML = list
    .map((c) => {
      const st = c.reachable
        ? `<span class="pill pill-pass">Reachable</span>`
        : `<span class="pill pill-fail">${esc(c.error || "Unreachable")}</span>`;
      const isReth = /reth/i.test(c.clientVersion || "");
      const verCell = c.clientVersion
        ? `<code${isReth ? ' style="background:#e8effe;color:#1d4ed8"' : ""}>${esc(c.clientVersion)}</code>`
        : "—";
      return `<tr>
        <td><strong>${esc(c.label)}</strong></td>
        <td style="overflow-wrap:anywhere">${verCell}</td>
        <td class="num">${c.blockNumber ? "#" + c.blockNumber.toLocaleString("en-US") : "—"}</td>
        <td>${st}</td>
      </tr>`;
    })
    .join("");

  const cd = state.report?.clientDifferential;
  if (cd) {
    document.getElementById("diff-summary").innerHTML = `
      <div class="insp-live mono">
        <strong>Committed Full Differential:</strong> ${cd.agreements.toLocaleString("en-US")} / ${cd.tested.toLocaleString("en-US")} agree (${cd.divergencesCount} divergences)<br/>
        Primary: ${esc(cd.primaryClient.clientVersion || cd.primaryClient.rpc)}<br/>
        Secondary: ${esc(cd.secondaryClient.clientVersion || cd.secondaryClient.rpc)}
      </div>`;
  }
}

function populateCategoryFilter() {
  const sel = document.getElementById("filter-cat");
  const cats = [...new Set(state.vectors.map((v) => v.category))].sort();
  sel.innerHTML =
    `<option value="all">All Categories (${cats.length})</option>` +
    cats.map((c) => `<option value="${esc(c)}">${esc(c)}</option>`).join("");
}

function applyFilters() {
  const alg = document.getElementById("filter-alg").value;
  const cat = document.getElementById("filter-cat").value;
  const st = document.getElementById("filter-status").value;
  const q = document.getElementById("filter-search").value.trim().toLowerCase();

  state.filtered = state.vectors.filter((v) => {
    if (alg !== "all" && v.alg !== alg) return false;
    if (cat !== "all" && v.category !== cat) return false;
    const o = state.outcomes.get(v.id);
    if (st === "pass" && !(o && o.pass)) return false;
    if (st === "fail" && !(o && !o.pass && !o.pending)) return false;
    if (q) {
      const hay = `${v.id} ${v.name} ${v.category} ${v.why} ${v.mutation?.regionLabel || ""}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  state.page = 0;
  renderVectorTable();
}

function renderVectorTable() {
  const tbody = document.getElementById("vector-tbody");
  const total = state.filtered.length;
  const totalPages = Math.max(1, Math.ceil(total / state.pageSize));
  state.page = Math.min(state.page, totalPages - 1);

  const start = state.page * state.pageSize;
  const slice = state.filtered.slice(start, start + state.pageSize);

  document.getElementById("filter-count").textContent = `${total.toLocaleString("en-US")} matching vectors`;
  document.getElementById("page-info").textContent = `Page ${state.page + 1} of ${totalPages}`;
  document.getElementById("btn-prev-page").disabled = state.page === 0;
  document.getElementById("btn-next-page").disabled = state.page >= totalPages - 1;

  if (!slice.length) {
    tbody.innerHTML = `<tr><td colspan="6" class="muted">No vectors match the current filters.</td></tr>`;
    return;
  }

  tbody.innerHTML = slice
    .map((v) => {
      const o = state.outcomes.get(v.id);
      const pill = o?.pending
        ? `<span class="pill pill-warn">RUN</span>`
        : o
          ? o.pass
            ? `<span class="pill pill-pass">PASS</span>`
            : `<span class="pill pill-fail">FAIL</span>`
          : `<span class="pill pill-info">READY</span>`;
      const exp = v.expectedBool ? `<span class="pill pill-pass">1 (valid)</span>` : `<span class="pill pill-warn">0 (invalid)</span>`;
      const selClass = v.id === state.selectedId ? " selected" : "";
      return `<tr class="clickable${selClass}" data-id="${esc(v.id)}">
        <td class="mono" style="font-size:0.78rem">${esc(v.id)}</td>
        <td class="mono">${v.alg === "mldsa65" ? "0x71" : "0x72"}</td>
        <td>${esc(v.category)}</td>
        <td class="num">${v.inputBytes.toLocaleString("en-US")}</td>
        <td>${exp}</td>
        <td>${pill}</td>
      </tr>`;
    })
    .join("");

  tbody.querySelectorAll("tr.clickable").forEach((tr) => {
    tr.addEventListener("click", () => selectVector(tr.dataset.id));
  });
}

function selectVector(id) {
  const v = state.vectorById.get(id);
  if (!v) return;
  state.selectedId = id;
  renderVectorTable();
  drawAnatomyCanvas("mldsa65");
  drawAnatomyCanvas("slhdsa");

  document.getElementById("insp-id").textContent = v.id;
  document.getElementById("insp-why").textContent = v.why;
  document.getElementById("btn-insp-run").disabled = false;
  document.getElementById("insp-live").classList.add("hidden");

  const mutDesc = v.mutation && typeof v.mutation.offset === "number"
    ? `Byte ${v.mutation.offset} (${describeByteAnatomy(v.alg, v.mutation.offset)})`
    : "Whole payload / length";

  const o = state.outcomes.get(v.id);
  const statusStr = o ? (o.pass ? `PASS (${o.latencyMs ?? "-"} ms)` : "FAIL") : "Ready";

  document.getElementById("insp-meta").innerHTML = `
    <dt>Precompile</dt><dd>${esc(v.precompile)} (${esc(v.address)})</dd>
    <dt>Category</dt><dd>${esc(v.category)}</dd>
    <dt>Source</dt><dd>${esc(v.source)}</dd>
    <dt>Input Length</dt><dd>${v.inputBytes.toLocaleString("en-US")} bytes (fixed gas: ${v.gas.toLocaleString("en-US")})</dd>
    <dt>Expected Return</dt><dd>${v.expectedBool ? "0x...01 (valid)" : "0x...00 (invalid)"}</dd>
    <dt>Dual Oracles</dt><dd>node:crypto=${v.oracles.nodeCrypto} · noble=${v.oracles.noble} (agree: ${v.oracles.agree})</dd>
    <dt>Target Region</dt><dd>${esc(mutDesc)}</dd>
    <dt>Latest Status</dt><dd>${esc(statusStr)}</dd>
  `;

  const hexWrap = document.getElementById("insp-hex-wrap");
  const fullHex = resolveInputHex(v);
  if (v.mutation && typeof v.mutation.offset === "number") {
    const start = Math.max(0, v.mutation.offset - 12);
    const end = Math.min(fullHex.length / 2, v.mutation.offset + 13);
    const slice = fullHex.slice(start * 2, end * 2);
    const extra = v.mutation.type === "bitflip"
      ? `Offset ${v.mutation.offset}: 0x${v.mutation.origByte.toString(16).padStart(2, "0")} -> 0x${v.mutation.mutByte.toString(16).padStart(2, "0")} (bit ${v.mutation.bit}, XOR 0x${v.mutation.xorMask.toString(16).padStart(2, "0")})\n`
      : `Window bytes [${start}..${end - 1}]:\n`;
    document.getElementById("insp-hex").textContent = extra + slice;
    hexWrap.classList.remove("hidden");
  } else {
    document.getElementById("insp-hex").textContent =
      fullHex.length > 160 ? `${fullHex.slice(0, 80)}... (${v.inputBytes} bytes) ...${fullHex.slice(-40)}` : fullHex || "(empty 0 bytes)";
    hexWrap.classList.remove("hidden");
  }

  const rpc = getSelectedRpc();
  const cmdWrap = document.getElementById("insp-cmd-wrap");
  const shortData = fullHex.length > 120 ? `0x${fullHex.slice(0, 48)}...<${v.inputBytes}B>` : `0x${fullHex}`;
  document.getElementById("insp-cmd").textContent =
    `curl -s -X POST ${rpc} -H "Content-Type: application/json" \\\n  -d '{"jsonrpc":"2.0","id":1,"method":"eth_call","params":[{"to":"${v.address}","data":"${shortData}"},"latest"]}'`;
  cmdWrap.classList.remove("hidden");
}

async function runSingleInspectorVector() {
  const v = state.vectorById.get(state.selectedId);
  if (!v) return;
  const liveEl = document.getElementById("insp-live");
  liveEl.classList.remove("hidden");
  liveEl.textContent = "Calling live Chapel RPC...";
  const rpc = getSelectedRpc();
  try {
    const hex = resolveInputHex(v);
    const res = await rpcCall(rpc, "eth_call", [{ to: v.address, data: "0x" + hex }, "latest"]);
    const expected = "0x" + v.expected;
    const pass = (res.result || "").toLowerCase() === expected;
    state.outcomes.set(v.id, { pass, latencyMs: res.latencyMs });
    liveEl.innerHTML = `<strong>${pass ? "PASS" : "FAIL"}</strong> in ${res.latencyMs} ms on ${esc(rpc)}<br/>Return: ${esc(res.result)}`;
    drawAnatomyCanvas(v.alg);
    renderVectorTable();
  } catch (err) {
    liveEl.textContent = "RPC error: " + err.message;
  }
}

async function runLiveSuite() {
  if (state.running) return;
  const mode = document.getElementById("run-mode").value;
  const rpc = getSelectedRpc();
  const subset = mode === "full" ? state.vectors : state.vectors.filter((v) => v.curated);

  state.running = true;
  state.abortCtrl = new AbortController();
  const btnRun = document.getElementById("btn-run-live");
  const btnStop = document.getElementById("btn-stop-live");
  const dot = document.getElementById("status-dot");
  const stText = document.getElementById("status-text");
  const track = document.getElementById("progress-track");
  const fill = document.getElementById("progress-fill");

  btnRun.disabled = true;
  btnStop.classList.remove("hidden");
  track.classList.remove("hidden");
  fill.style.width = "0%";
  dot.className = "status-dot dot-run";
  stText.textContent = `Streaming ${subset.length.toLocaleString("en-US")} vectors live against ${rpc}...`;

  for (const v of subset) {
    state.outcomes.set(v.id, { pending: true });
  }
  drawAnatomyCanvas("mldsa65");
  drawAnatomyCanvas("slhdsa");

  let nextIdx = 0;
  let done = 0;
  let passed = 0;
  let failed = 0;
  const tStart = performance.now();

  async function worker() {
    while (state.running) {
      const i = nextIdx++;
      if (i >= subset.length) return;
      const v = subset[i];
      try {
        const hex = resolveInputHex(v);
        const res = await rpcCall(rpc, "eth_call", [{ to: v.address, data: "0x" + hex }, "latest"], state.abortCtrl.signal);
        const ok = (res.result || "").toLowerCase() === "0x" + v.expected;
        state.outcomes.set(v.id, { pass: ok, latencyMs: res.latencyMs });
        if (ok) passed++;
        else failed++;
      } catch (err) {
        if (state.abortCtrl.signal.aborted) return;
        state.outcomes.set(v.id, { pass: false, latencyMs: null });
        failed++;
      }
      done++;
      if (done % 10 === 0 || done === subset.length) {
        fill.style.width = ((done / subset.length) * 100).toFixed(1) + "%";
        stText.textContent = `Live run: ${done.toLocaleString("en-US")} / ${subset.length.toLocaleString("en-US")} (${passed} PASS, ${failed} FAIL) on ${rpc}`;
        drawAnatomyCanvas("mldsa65");
        drawAnatomyCanvas("slhdsa");
      }
    }
  }

  await Promise.all(Array.from({ length: 6 }, () => worker()));
  const elapsed = ((performance.now() - tStart) / 1000).toFixed(1);
  state.running = false;
  btnRun.disabled = false;
  btnStop.classList.add("hidden");
  dot.className = failed === 0 ? "status-dot dot-ok" : "status-dot dot-err";
  stText.textContent = `Completed ${done.toLocaleString("en-US")} / ${subset.length.toLocaleString("en-US")} in ${elapsed}s on ${rpc}: ${passed} PASS, ${failed} FAIL.`;
  drawAnatomyCanvas("mldsa65");
  drawAnatomyCanvas("slhdsa");
  renderVectorTable();
}

async function runDifferentialCompare() {
  const rpcA = document.getElementById("diff-rpc-a").value.trim();
  const rpcB = document.getElementById("diff-rpc-b").value.trim();
  const statusEl = document.getElementById("diff-status");
  const summaryEl = document.getElementById("diff-summary");
  const btn = document.getElementById("btn-run-diff");
  if (!rpcA || !rpcB) return;

  btn.disabled = true;
  const subset = state.vectors.filter((v) => v.curated);
  statusEl.textContent = `Comparing ${subset.length} vectors...`;

  let agreements = 0;
  let divergences = 0;
  let done = 0;
  let nextIdx = 0;

  async function worker() {
    while (true) {
      const i = nextIdx++;
      if (i >= subset.length) return;
      const v = subset[i];
      const hex = resolveInputHex(v);
      try {
        const [a, b] = await Promise.all([
          rpcCall(rpcA, "eth_call", [{ to: v.address, data: "0x" + hex }, "latest"]),
          rpcCall(rpcB, "eth_call", [{ to: v.address, data: "0x" + hex }, "latest"]),
        ]);
        if ((a.result || "").toLowerCase() === (b.result || "").toLowerCase()) agreements++;
        else divergences++;
      } catch {
        divergences++;
      }
      done++;
      if (done % 20 === 0 || done === subset.length) {
        statusEl.textContent = `Compared ${done}/${subset.length}: ${agreements} agree, ${divergences} diverge`;
      }
    }
  }

  await Promise.all(Array.from({ length: 4 }, () => worker()));
  btn.disabled = false;
  summaryEl.innerHTML = `<div class="insp-live mono"><strong>Live Browser Differential:</strong> ${agreements} / ${subset.length} agree (${divergences} divergences)<br/>A: ${esc(rpcA)}<br/>B: ${esc(rpcB)}</div>`;
}

async function runByos(flipBit = false) {
  const alg = document.getElementById("byos-alg").value;
  const msgText = document.getElementById("byos-msg").value;
  const outEl = document.getElementById("byos-output");
  const btnSign = document.getElementById("btn-byos-sign");
  const btnFlip = document.getElementById("btn-byos-flip");
  const rpc = getSelectedRpc();

  btnSign.disabled = true;
  btnFlip.disabled = true;

  try {
    if (!state.pqMod) {
      outEl.innerHTML = `<p class="muted-sm">Loading <code>@noble/post-quantum</code> browser bundle...</p>`;
      state.pqMod = await import("./pq-bundle.js");
    }

    let payload;
    let algLabel;
    let toAddr;
    let flipNote = "";

    if (flipBit && state.byosLast) {
      payload = new Uint8Array(state.byosLast.payload);
      const flipIdx = payload.length - 10;
      payload[flipIdx] ^= 0x01;
      algLabel = state.byosLast.algLabel;
      toAddr = state.byosLast.toAddr;
      flipNote = `Flipped bit 0 at byte ${flipIdx} of signature.`;
    } else {
      outEl.innerHTML = `<p class="muted-sm">Generating fresh ${alg === "mldsa65" ? "ML-DSA-65" : "SLH-DSA-SHA2-128s"} keypair and signing locally...</p>`;
      const digestBuf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(msgText));
      const msg32 = new Uint8Array(digestBuf);

      let pk, sig;
      if (alg === "mldsa65") {
        const kp = state.pqMod.ml_dsa65.keygen();
        pk = kp.publicKey;
        sig = state.pqMod.ml_dsa65.sign(msg32, kp.secretKey);
        algLabel = "0x71 ML-DSA-65";
        toAddr = REGIONS.mldsa65.address;
      } else {
        const kp = state.pqMod.slh_dsa_sha2_128s.keygen();
        pk = kp.publicKey;
        sig = state.pqMod.slh_dsa_sha2_128s.sign(msg32, kp.secretKey);
        algLabel = "0x72 SLH-DSA-SHA2-128s";
        toAddr = REGIONS.slhdsa.address;
      }
      payload = new Uint8Array(pk.length + msg32.length + sig.length);
      payload.set(pk, 0);
      payload.set(msg32, pk.length);
      payload.set(sig, pk.length + msg32.length);
      state.byosLast = { payload, algLabel, toAddr };
    }

    const res = await rpcCall(rpc, "eth_call", [{ to: toAddr, data: "0x" + bytesToHex(payload) }, "latest"]);
    const ok = (res.result || "").toLowerCase().endsWith("01");
    outEl.innerHTML = `
      <div class="byos-grid">
        <div class="byos-card">
          <div class="muted-sm">Precompile</div>
          <div class="mono"><strong>${esc(algLabel)}</strong> (${payload.length.toLocaleString("en-US")} B)</div>
        </div>
        <div class="byos-card">
          <div class="muted-sm">Chapel Live Result (${res.latencyMs} ms)</div>
          <div>${ok ? '<span class="pill pill-pass">VALID (0x...01)</span>' : '<span class="pill pill-warn">REJECTED (0x...00)</span>'} ${esc(flipNote)}</div>
        </div>
        <div class="byos-card">
          <div class="muted-sm">RPC Endpoint</div>
          <div class="mono" style="font-size:0.76rem;overflow-wrap:anywhere">${esc(rpc)}</div>
        </div>
      </div>
    `;
    btnFlip.disabled = false;
  } catch (err) {
    outEl.innerHTML = `<p style="color:var(--crimson)">Error: ${esc(err.message)}</p>`;
  } finally {
    btnSign.disabled = false;
  }
}

async function init() {
  try {
    const [corpusRes, reportRes] = await Promise.all([
      fetch("./data/corpus.json"),
      fetch("./data/latest-report.json"),
    ]);
    if (!corpusRes.ok) throw new Error("Failed to load corpus.json");
    state.corpus = await corpusRes.json();
    state.report = reportRes.ok ? await reportRes.json() : null;
    state.vectors = state.corpus.vectors;
    for (const v of state.vectors) state.vectorById.set(v.id, v);

    if (state.report?.vectorOutcomes) {
      for (const o of state.report.vectorOutcomes) {
        state.outcomes.set(o.id, { pass: o.pass, latencyMs: o.latencyMs });
      }
    }

    buildOffsetIndex();
    renderHero();
    renderRegionBars("mldsa65");
    renderRegionBars("slhdsa");
    drawAnatomyCanvas("mldsa65");
    drawAnatomyCanvas("slhdsa");
    attachAnatomyInteraction("mldsa65");
    attachAnatomyInteraction("slhdsa");
    renderGasTable();
    renderClientTable();
    populateCategoryFilter();
    applyFilters();

    // Select a rich structural vector by default in the inspector
    const firstStruct = state.vectors.find((v) => v.category === "structure-z-norm") || state.vectors[0];
    if (firstStruct) selectVector(firstStruct.id);

    let rafPending = false;
    let lastW1 = 0;
    let lastW2 = 0;
    const ro = new ResizeObserver(() => {
      const w1 = document.getElementById("plate-mldsa65")?.clientWidth || 0;
      const w2 = document.getElementById("plate-slhdsa")?.clientWidth || 0;
      if (w1 === lastW1 && w2 === lastW2) return;
      lastW1 = w1;
      lastW2 = w2;
      if (rafPending) return;
      rafPending = true;
      requestAnimationFrame(() => {
        rafPending = false;
        drawAnatomyCanvas("mldsa65");
        drawAnatomyCanvas("slhdsa");
      });
    });
    ro.observe(document.getElementById("plate-mldsa65"));
    ro.observe(document.getElementById("plate-slhdsa"));
  } catch (err) {
    document.getElementById("status-text").textContent = "Failed to initialize lab: " + err.message;
  }
}

// Event listeners
document.getElementById("rpc-select").addEventListener("change", (e) => {
  document.getElementById("rpc-custom").classList.toggle("hidden", e.target.value !== "custom");
});
document.getElementById("btn-run-live").addEventListener("click", runLiveSuite);
document.getElementById("btn-stop-live").addEventListener("click", () => {
  state.running = false;
  if (state.abortCtrl) state.abortCtrl.abort();
});
document.getElementById("btn-run-diff").addEventListener("click", runDifferentialCompare);
document.getElementById("btn-insp-run").addEventListener("click", runSingleInspectorVector);
document.getElementById("filter-alg").addEventListener("change", applyFilters);
document.getElementById("filter-cat").addEventListener("change", applyFilters);
document.getElementById("filter-status").addEventListener("change", applyFilters);
document.getElementById("filter-search").addEventListener("input", applyFilters);
document.getElementById("btn-prev-page").addEventListener("click", () => {
  if (state.page > 0) {
    state.page--;
    renderVectorTable();
  }
});
document.getElementById("btn-next-page").addEventListener("click", () => {
  state.page++;
  renderVectorTable();
});
document.getElementById("btn-byos-sign").addEventListener("click", () => runByos(false));
document.getElementById("btn-byos-flip").addEventListener("click", () => runByos(true));
document.getElementById("btn-copy-curl")?.addEventListener("click", async () => {
  const txt = document.getElementById("insp-cmd").textContent;
  try {
    await navigator.clipboard.writeText(txt);
    const btn = document.getElementById("btn-copy-curl");
    btn.textContent = "Copied";
    setTimeout(() => (btn.textContent = "Copy"), 1500);
  } catch {
    // ignore clipboard errors in non-HTTPS contexts
  }
});

init();
