import { ml_dsa65, slh_dsa_sha2_128s } from "./pq-bundle.js";

const PRECOMPILE_SPEC = {
  mldsa65: {
    name: "MLDSA65VERIFY",
    address: "0x0000000000000000000000000000000000000071",
    short: "0x71",
    pkBytes: 1952,
    msgBytes: 32,
    sigBytes: 3309,
    totalBytes: 5293,
    gas: 9000,
    regions: [
      { key: "pk_rho", label: "PK.rho (32B)", start: 0, end: 32, group: "pubkey", tab: "pk" },
      { key: "pk_t1", label: "PK.t1 (1920B)", start: 32, end: 1952, group: "pubkey", tab: "pk" },
      { key: "msg", label: "Message (32B)", start: 1952, end: 1984, group: "message", tab: "msg" },
      { key: "sig_ctilde", label: "Sig.c~ (48B)", start: 1984, end: 2032, group: "signature", tab: "sig" },
      { key: "sig_z", label: "Sig.z (3200B)", start: 2032, end: 5232, group: "signature", tab: "sig" },
      { key: "sig_h", label: "Sig.h (61B)", start: 5232, end: 5293, group: "signature", tab: "sig" },
    ],
  },
  slhdsa: {
    name: "SLHDSASHA2128SVERIFY",
    address: "0x0000000000000000000000000000000000000072",
    short: "0x72",
    pkBytes: 32,
    msgBytes: 32,
    sigBytes: 7856,
    totalBytes: 7920,
    gas: 30000,
    regions: [
      { key: "pk_seed", label: "PK.seed (16B)", start: 0, end: 16, group: "pubkey", tab: "pk" },
      { key: "pk_root", label: "PK.root (16B)", start: 16, end: 32, group: "pubkey", tab: "pk" },
      { key: "msg", label: "Message (32B)", start: 32, end: 64, group: "message", tab: "msg" },
      { key: "sig_r", label: "Sig.R (16B)", start: 64, end: 80, group: "signature", tab: "sig" },
      { key: "sig_fors", label: "Sig.FORS (2944B)", start: 80, end: 3024, group: "signature", tab: "sig" },
      { key: "sig_ht", label: "Sig.HT (4896B)", start: 3024, end: 7920, group: "signature", tab: "sig" },
    ],
  },
};

const CAT_LABELS = {
  "wycheproof-valid": "Wycheproof Valid",
  "wycheproof-invalid": "Wycheproof Invalid",
  "local-kat-valid": "Local KATs",
  "length-malformed": "Length Malformed",
  "bitflip-mutation": "Bit-Flip Mutations",
  "encoding-adversarial": "Adversarial Encodings",
};

const state = {
  corpus: null,
  report: null,
  resultsMap: new Map(),
  selectedId: null,
  activeCategory: "all",
  searchQuery: "",
  cmdTab: "curl",
  hexTab: "diff",
  running: false,
  abortCtrl: null,
  byosMode: "generate",
  byosData: null,
};

const $ = (id) => document.getElementById(id);

function bytesToHex(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, "0");
  return s;
}

function hexToBytes(hex) {
  const clean = hex.trim().replace(/^0x/i, "").replace(/\s+/g, "");
  if (!clean.length) return new Uint8Array(0);
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function concatBytes(...arrs) {
  const total = arrs.reduce((a, b) => a + b.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrs) { out.set(a, off); off += a.length; }
  return out;
}

function getSelectedRpc() {
  const sel = $("rpcSelect").value;
  if (sel === "custom") return $("customRpcInput").value.trim() || "https://data-seed-prebsc-1-s1.bnbchain.org:8545";
  return sel;
}

function getCompareRpc() {
  const sel = $("rpcCompareSelect").value;
  if (sel === "none") return null;
  if (sel === "custom") return $("customCompareInput").value.trim() || null;
  return sel;
}

async function browserRpcCall(url, method, params, signal) {
  const t0 = performance.now();
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    signal,
  });
  if (!res.ok) throw new Error("HTTP " + res.status);
  const json = await res.json();
  if (json.error) throw new Error(json.error.message || JSON.stringify(json.error));
  return { result: json.result, latencyMs: Math.round(performance.now() - t0) };
}

async function rpcWithRetry(url, method, params, signal, retries = 3) {
  let lastErr;
  for (let i = 0; i <= retries; i++) {
    try { return await browserRpcCall(url, method, params, signal); }
    catch (err) {
      if (signal?.aborted) throw err;
      lastErr = err;
      if (i < retries) await new Promise((r) => setTimeout(r, 250 * 2 ** i));
    }
  }
  throw lastErr;
}

function renderLatencyStrip() {
  const container = $("latencyBars");
  container.innerHTML = "";
  const vals = state.corpus.vectors.map((v) => ({
    v,
    r: state.resultsMap.get(v.id),
  }));
  const maxLat = Math.max(25, ...vals.map((x) => x.r?.latencyMs || 0));

  for (const { v, r } of vals) {
    const bar = document.createElement("button");
    bar.type = "button";
    const lat = r?.latencyMs || 0;
    const hPct = r && typeof r.latencyMs === "number" ? Math.max(10, Math.round((lat / maxLat) * 100)) : 8;
    bar.className = `lat-bar ${r?.pass === false ? "fail" : v.alg === "mldsa65" ? "ml" : "slh"} ${v.id === state.selectedId ? "selected" : ""}`;
    bar.style.height = hPct + "%";
    bar.dataset.id = v.id;
    bar.title = `${v.id}: ${lat ? lat + " ms" : "pending"}`;
    bar.addEventListener("click", () => selectVector(v.id));
    container.appendChild(bar);
  }
}

function updateSummaryUI(modeLabel, meta) {
  $("runModeBadge").textContent = modeLabel;
  if (meta.date) $("runDateLabel").textContent = meta.date.slice(0, 19).replace("T", " ") + " UTC";

  let mlPass = 0, mlTotal = 0, slhPass = 0, slhTotal = 0, diffMismatches = 0, diffChecked = 0;
  const latencies = [];
  for (const v of state.corpus.vectors) {
    const r = state.resultsMap.get(v.id);
    if (v.alg === "mldsa65") mlTotal++;
    else slhTotal++;
    if (r && !r.running) {
      if (v.alg === "mldsa65" && r.pass) mlPass++;
      if (v.alg === "slhdsa" && r.pass) slhPass++;
      if (typeof r.latencyMs === "number") latencies.push(r.latencyMs);
      if (r.compareActual !== undefined) {
        diffChecked++;
        if (r.compareActual !== r.actual) diffMismatches++;
      }
    }
  }
  const totalDone = Array.from(state.resultsMap.values()).filter((x) => !x.running).length;
  const totalPass = mlPass + slhPass;
  const totalFail = totalDone - totalPass;

  $("scoreNum").textContent = totalDone ? `${totalPass}/${totalDone}` : "0/0";
  $("scoreNum").classList.toggle("has-fail", totalFail > 0 || diffMismatches > 0);
  $("scoreTitle").textContent =
    totalFail === 0 && diffMismatches === 0 && totalDone === state.corpus.vectors.length
      ? "100% Conformance — Zero Mismatches"
      : totalFail > 0 || diffMismatches > 0
        ? `${totalFail + diffMismatches} Mismatch(es) Detected`
        : `Streaming live… ${totalDone} / ${state.corpus.vectors.length}`;
  $("scoreSub").textContent = `Block #${(meta.blockNumber || 0).toLocaleString()} · chainId ${meta.chainId || "—"}`;
  $("progressFill").style.width = `${Math.round((totalDone / state.corpus.vectors.length) * 100)}%`;

  $("kpiMl").textContent = `${mlPass} / ${mlTotal}`;
  $("kpiSlh").textContent = `${slhPass} / ${slhTotal}`;
  $("mlPanelStat").textContent = `${mlPass}/${mlTotal} pass`;
  $("slhPanelStat").textContent = `${slhPass}/${slhTotal} pass`;
  $("kpiDisagree").textContent = String(state.corpus.disagreements + totalFail + diffMismatches);

  if (latencies.length) {
    latencies.sort((a, b) => a - b);
    const p50 = latencies[Math.floor(latencies.length / 2)];
    const p95 = latencies[Math.min(latencies.length - 1, Math.floor(latencies.length * 0.95))];
    $("kpiLatency").textContent = `${p50} / ${p95} ms`;
  } else {
    $("kpiLatency").textContent = "—";
  }

  $("diffSummaryBadge").textContent = diffChecked
    ? `Differential RPC: ${diffChecked - diffMismatches}/${diffChecked} identical`
    : "Single-RPC mode";
}

function renderMatrix() {
  const q = state.searchQuery.trim().toLowerCase();
  const catFilter = state.activeCategory;

  for (const [alg, containerId] of [["mldsa65", "mlMatrix"], ["slhdsa", "slhMatrix"]]) {
    const container = $(containerId);
    container.innerHTML = "";
    const filtered = state.corpus.vectors.filter((v) => {
      if (v.alg !== alg) return false;
      if (catFilter !== "all" && v.category !== catFilter) return false;
      if (q) {
        const hay = `${v.id} ${v.name} ${v.why} ${v.category} ${v.mutation?.detail || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (!filtered.length) {
      const empty = document.createElement("p");
      empty.className = "panel-sub";
      empty.textContent = "No vectors match the current filter.";
      container.appendChild(empty);
      continue;
    }

    const groups = new Map();
    for (const v of filtered) {
      if (!groups.has(v.category)) groups.set(v.category, []);
      groups.get(v.category).push(v);
    }

    for (const [cat, items] of groups) {
      const wrap = document.createElement("div");
      const passCount = items.filter((v) => state.resultsMap.get(v.id)?.pass).length;
      const head = document.createElement("div");
      head.className = "cat-group-head";
      head.innerHTML = `<span>${CAT_LABELS[cat] || cat}</span><span>${passCount}/${items.length}</span>`;
      wrap.appendChild(head);

      const grid = document.createElement("div");
      grid.className = "tile-grid";
      items.forEach((v, idx) => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "tile";
        btn.dataset.id = v.id;
        btn.title = `${v.id}: ${v.name}`;
        btn.textContent = String(idx + 1).padStart(2, "0");
        if (v.expectedBool) btn.classList.add("expect-1");
        if (v.id === state.selectedId) btn.classList.add("selected");
        const r = state.resultsMap.get(v.id);
        if (r?.running) btn.classList.add("running");
        else if (r?.pass === true) btn.classList.add("pass");
        else if (r?.pass === false) btn.classList.add("fail");
        btn.addEventListener("click", () => selectVector(v.id));
        grid.appendChild(btn);
      });
      wrap.appendChild(grid);
      container.appendChild(wrap);
    }
  }
}

function updateTileStatus(id) {
  const tile = document.querySelector(`.tile[data-id="${id}"]`);
  if (!tile) return;
  tile.classList.remove("pass", "fail", "running");
  const r = state.resultsMap.get(id);
  if (r?.running) tile.classList.add("running");
  else if (r?.pass === true) tile.classList.add("pass");
  else if (r?.pass === false) tile.classList.add("fail");
}

function renderBitDiff(origByte, mutByte) {
  const ob = origByte.toString(2).padStart(8, "0");
  const mb = mutByte.toString(2).padStart(8, "0");
  const row = (label, hex, bits, compare) => {
    let cells = "";
    for (let i = 0; i < 8; i++) {
      const flipped = compare && bits[i] !== compare[i];
      cells += `<span class="bit-cell ${flipped ? "flipped" : ""}">${bits[i]}</span>`;
    }
    return `<div class="bit-row"><span class="bit-label">${label} 0x${hex.toString(16).padStart(2, "0")}</span><span class="bits">${cells}</span></div>`;
  };
  return `<div class="bit-diff">${row("Before", origByte, ob, null)}${row("After", mutByte, mb, ob)}</div>`;
}

function renderHexSlice(hexStr, byteOffset, maxBytes = 48, highlightOffset = -1) {
  const sliceBytes = Math.min(hexStr.length / 2, maxBytes);
  let html = `<span class="hb" style="color:var(--dim)">@${byteOffset}:</span>`;
  for (let i = 0; i < sliceBytes * 2; i += 2) {
    const idx = byteOffset + i / 2;
    html += `<span class="hb ${idx === highlightOffset ? "mut" : ""}">${hexStr.slice(i, i + 2)}</span>`;
  }
  if (hexStr.length / 2 > maxBytes) {
    html += `<span class="hb" style="color:var(--dim)">… (+${(hexStr.length / 2 - maxBytes).toLocaleString()} B)</span>`;
  }
  return html;
}

function renderHexInspector(v) {
  const spec = PRECOMPILE_SPEC[v.alg];
  const bitBox = $("bitDiffBox");
  const hexWin = $("hexWindow");
  bitBox.innerHTML = "";
  hexWin.innerHTML = "";

  if (state.hexTab === "pk") {
    const pkHex = v.input.slice(0, spec.pkBytes * 2);
    $("inspMutSummary").textContent = `Public key slice (bytes 0..${Math.min(v.inputBytesLen, spec.pkBytes) - 1})`;
    hexWin.innerHTML = pkHex.length ? renderHexSlice(pkHex, 0, 48, v.mutation?.offset ?? -1) : `<span class="hb">Empty (0 bytes)</span>`;
    return;
  }
  if (state.hexTab === "msg") {
    const msgHex = v.input.slice(spec.pkBytes * 2, (spec.pkBytes + 32) * 2);
    $("inspMutSummary").textContent = `32-byte message digest (bytes ${spec.pkBytes}..${spec.pkBytes + 31})`;
    hexWin.innerHTML = msgHex.length ? renderHexSlice(msgHex, spec.pkBytes, 32, v.mutation?.offset ?? -1) : `<span class="hb">Missing (input truncated before message)</span>`;
    return;
  }
  if (state.hexTab === "sig") {
    const sigStart = spec.pkBytes + 32;
    const sigHex = v.input.slice(sigStart * 2);
    $("inspMutSummary").textContent = `Signature slice (bytes ${sigStart}..${v.inputBytesLen - 1})`;
    hexWin.innerHTML = sigHex.length ? renderHexSlice(sigHex, sigStart, 48, v.mutation?.offset ?? -1) : `<span class="hb">Missing (input truncated before signature)</span>`;
    return;
  }

  // Default: diff tab
  if (!v.mutation) {
    $("inspMutSummary").textContent = "Unmodified valid signature";
    hexWin.innerHTML = renderHexSlice(v.input, 0, 40, -1);
    return;
  }
  $("inspMutSummary").textContent = v.mutation.detail || v.mutation.kind;
  if (typeof v.mutation.originalByte === "number" && typeof v.mutation.mutatedByte === "number") {
    bitBox.innerHTML = renderBitDiff(v.mutation.originalByte, v.mutation.mutatedByte);
  } else if (v.mutation.kind === "length") {
    const ratio = Math.min(100, Math.round((v.mutation.actualLen / v.mutation.expectedLen) * 100));
    bitBox.innerHTML = `<div class="len-bar-wrap">Actual ${v.mutation.actualLen.toLocaleString()} B vs. Spec ${v.mutation.expectedLen.toLocaleString()} B (delta ${v.mutation.lengthDelta >= 0 ? "+" : ""}${v.mutation.lengthDelta} B)<div class="len-bar-track"><div class="len-bar-fill" style="width:${Math.max(2, ratio)}%"></div></div></div>`;
  }
  if (v.mutation.snippet?.hex) {
    hexWin.innerHTML = renderHexSlice(v.mutation.snippet.hex, v.mutation.snippet.start, 64, v.mutation.offset);
  } else {
    hexWin.innerHTML = `<span class="hb">${v.mutation.detail}</span>`;
  }
}

function buildReproCommand(v, tab, full = false) {
  const rpc = getSelectedRpc();
  const dataStr = full || v.input.length <= 160 ? v.input : v.input.slice(0, 76) + "…" + v.input.slice(-36);
  if (tab === "cast") return `cast call ${v.address} 0x${dataStr} --rpc-url ${rpc}`;
  return `curl -sS -X POST ${rpc} -H "Content-Type: application/json" -d '{"jsonrpc":"2.0","id":1,"method":"eth_call","params":[{"to":"${v.address}","data":"0x${dataStr}"},"latest"]}'`;
}

function selectVector(id) {
  state.selectedId = id;
  document.querySelectorAll(".tile.selected, .lat-bar.selected").forEach((el) => el.classList.remove("selected"));
  document.querySelector(`.tile[data-id="${id}"]`)?.classList.add("selected");
  document.querySelector(`.lat-bar[data-id="${id}"]`)?.classList.add("selected");

  const v = state.corpus.vectors.find((x) => x.id === id);
  if (!v) return;
  const r = state.resultsMap.get(id);
  const spec = PRECOMPILE_SPEC[v.alg];

  $("inspId").textContent = v.id;
  $("inspName").textContent = v.name;
  $("inspWhy").textContent = v.why;
  $("inspPrecompile").textContent = `${spec.short} ${spec.name}`;
  $("inspCategory").textContent = CAT_LABELS[v.category] || v.category;
  $("inspLen").textContent = `${v.inputBytesLen.toLocaleString()} B (spec ${spec.totalBytes.toLocaleString()} B)`;
  $("inspLatency").textContent = r && typeof r.latencyMs === "number" ? `${r.latencyMs} ms` : "—";
  $("inspExpected").textContent = v.expectedBool ? "0x00…01 (VALID)" : "0x00…00 (REJECT)";

  // 4-Way Verifier Strip
  const expText = v.expectedBool ? "1 (VALID)" : "0 (REJECT)";
  const rpcText = !r ? "PENDING" : r.running ? "RUNNING" : r.pass ? expText : "MISMATCH";
  $("inspVerifiers").innerHTML = `
    <div class="v-chip"><span>Node 24 OpenSSL</span><strong>${v.verifiers.nodeCrypto ? "1 (VALID)" : "0 (REJECT)"}</strong></div>
    <div class="v-chip"><span>@noble/pq JS</span><strong>${v.verifiers.noblePostQuantum ? "1 (VALID)" : "0 (REJECT)"}</strong></div>
    <div class="v-chip ${r && !r.running && !r.pass ? "bad" : ""}"><span>Chapel RPC</span><strong>${rpcText}</strong></div>
    <div class="v-chip"><span>bsc Go 51bc0a1</span><strong>${expText}</strong></div>
  `;

  const badge = $("inspBadge");
  badge.classList.remove("pass", "fail");
  if (!r) { badge.textContent = "PENDING"; $("inspActual").textContent = "—"; }
  else if (r.running) { badge.textContent = "RUNNING"; $("inspActual").textContent = "Querying RPC…"; }
  else if (r.pass) {
    badge.textContent = "PASS";
    badge.classList.add("pass");
    $("inspActual").textContent = r.actual.endsWith("1") ? "0x00…01 (MATCH)" : "0x00…00 (MATCH)";
  } else {
    badge.textContent = "FAIL";
    badge.classList.add("fail");
    $("inspActual").textContent = r.rpcError ? `ERR: ${r.rpcError}` : `0x${(r.actual || "").slice(-8)} (MISMATCH)`;
  }

  // Structural Byte Map (clickable segments switch hex tab!)
  const bm = $("byteMap");
  const bmLabels = $("byteMapLabels");
  bm.innerHTML = "";
  bmLabels.innerHTML = "";
  for (const reg of spec.regions) {
    const pct = Math.max(2.5, ((reg.end - reg.start) / spec.totalBytes) * 100);
    const seg = document.createElement("div");
    seg.className = `bm-seg ${reg.group}`;
    seg.style.width = pct + "%";
    seg.title = `${reg.label}: bytes ${reg.start}..${reg.end - 1} (click to inspect)`;
    seg.addEventListener("click", () => {
      state.hexTab = reg.tab;
      document.querySelectorAll("#hexTabs .cmd-tab").forEach((b) => b.classList.toggle("active", b.dataset.hextab === reg.tab));
      renderHexInspector(v);
    });
    bm.appendChild(seg);
  }
  if (v.mutation && typeof v.mutation.offset === "number") {
    const pinPct = Math.min(99.5, Math.max(0.5, (v.mutation.offset / spec.totalBytes) * 100));
    const pin = document.createElement("div");
    pin.className = "bm-pin";
    pin.style.left = pinPct + "%";
    bm.appendChild(pin);
    $("inspMapNote").textContent = `Pin @ byte ${v.mutation.offset.toLocaleString()}`;
  } else {
    $("inspMapNote").textContent = "Clean unmodified valid payload";
  }
  bmLabels.innerHTML = `
    <span class="bm-tag"><i style="background:rgba(56,189,248,0.6)"></i>PK (${spec.pkBytes.toLocaleString()}B)</span>
    <span class="bm-tag"><i style="background:rgba(240,185,11,0.75)"></i>Msg (32B)</span>
    <span class="bm-tag"><i style="background:rgba(168,85,247,0.6)"></i>Sig (${spec.sigBytes.toLocaleString()}B)</span>
  `;

  renderHexInspector(v);
  $("reproCmd").textContent = buildReproCommand(v, state.cmdTab, false);
}

function stepVector(delta) {
  const list = state.corpus.vectors;
  const idx = list.findIndex((v) => v.id === state.selectedId);
  const next = list[(idx + delta + list.length) % list.length];
  if (next) selectVector(next.id);
}

async function runLiveSuite() {
  if (state.running) return;
  const rpc = getSelectedRpc();
  const compareRpc = getCompareRpc();
  const scope = $("algScopeSelect").value;
  const targetVectors = state.corpus.vectors.filter((v) => scope === "all" || v.alg === scope);

  state.running = true;
  state.abortCtrl = new AbortController();
  $("runLiveBtn").disabled = true;
  $("stopLiveBtn").hidden = false;
  $("runLiveLabel").textContent = compareRpc ? "Differential Streaming…" : "Streaming Live…";

  for (const v of targetVectors) state.resultsMap.delete(v.id);
  renderMatrix();

  try {
    const [chainRes, blockRes] = await Promise.all([
      rpcWithRetry(rpc, "eth_chainId", [], state.abortCtrl.signal),
      rpcWithRetry(rpc, "eth_blockNumber", [], state.abortCtrl.signal),
    ]);
    const chainId = parseInt(chainRes.result, 16);
    const blockNumber = parseInt(blockRes.result, 16);
    const meta = { date: new Date().toISOString(), chainId, blockNumber };
    const modeLabel = compareRpc ? "LIVE DIFFERENTIAL RUN" : "LIVE BROWSER RUN";
    updateSummaryUI(modeLabel, meta);

    let nextIdx = 0;
    const concurrency = 4;

    async function worker() {
      while (!state.abortCtrl.signal.aborted) {
        const i = nextIdx++;
        if (i >= targetVectors.length) break;
        const v = targetVectors[i];
        state.resultsMap.set(v.id, { id: v.id, running: true });
        updateTileStatus(v.id);
        if (state.selectedId === v.id) selectVector(v.id);

        try {
          const calls = [rpcWithRetry(rpc, "eth_call", [{ to: v.address, data: "0x" + v.input }, "latest"], state.abortCtrl.signal)];
          if (compareRpc) {
            calls.push(rpcWithRetry(compareRpc, "eth_call", [{ to: v.address, data: "0x" + v.input }, "latest"], state.abortCtrl.signal));
          }
          const [callRes, cmpRes] = await Promise.all(calls);
          const actual = (callRes.result || "").replace(/^0x/, "").toLowerCase();
          const compareActual = cmpRes ? (cmpRes.result || "").replace(/^0x/, "").toLowerCase() : undefined;
          const pass = actual === v.expected && (compareActual === undefined || compareActual === actual);

          state.resultsMap.set(v.id, {
            id: v.id,
            alg: v.alg,
            category: v.category,
            name: v.name,
            expected: v.expected,
            actual,
            compareActual,
            pass,
            latencyMs: callRes.latencyMs,
            rpcUsed: rpc,
          });
        } catch (err) {
          if (state.abortCtrl.signal.aborted) break;
          state.resultsMap.set(v.id, {
            id: v.id,
            alg: v.alg,
            category: v.category,
            name: v.name,
            expected: v.expected,
            actual: null,
            pass: false,
            rpcError: err.message,
            latencyMs: null,
          });
        }
        updateTileStatus(v.id);
        updateSummaryUI(modeLabel, meta);
        if (state.selectedId === v.id) selectVector(v.id);
      }
    }

    await Promise.all(Array.from({ length: concurrency }, () => worker()));
    renderMatrix();
    renderLatencyStrip();
    state.report = {
      ...state.report,
      rpc,
      compareRpc,
      chainId,
      blockNumber,
      finishedAt: new Date().toISOString(),
      results: Array.from(state.resultsMap.values()),
    };
  } catch (err) {
    if (!state.abortCtrl.signal.aborted) $("scoreTitle").textContent = "RPC error: " + err.message;
  } finally {
    state.running = false;
    $("runLiveBtn").disabled = false;
    $("stopLiveBtn").hidden = true;
    $("runLiveLabel").textContent = "Run 126 Vectors Live on Chapel";
  }
}

async function rerunSingleVector() {
  const v = state.corpus.vectors.find((x) => x.id === state.selectedId);
  if (!v) return;
  const rpc = getSelectedRpc();
  state.resultsMap.set(v.id, { id: v.id, running: true });
  updateTileStatus(v.id);
  selectVector(v.id);
  try {
    const res = await rpcWithRetry(rpc, "eth_call", [{ to: v.address, data: "0x" + v.input }, "latest"]);
    const actual = (res.result || "").replace(/^0x/, "").toLowerCase();
    state.resultsMap.set(v.id, {
      id: v.id, alg: v.alg, category: v.category, name: v.name,
      expected: v.expected, actual, pass: actual === v.expected, latencyMs: res.latencyMs, rpcUsed: rpc,
    });
  } catch (err) {
    state.resultsMap.set(v.id, { id: v.id, expected: v.expected, actual: null, pass: false, rpcError: err.message });
  }
  updateTileStatus(v.id);
  renderLatencyStrip();
  selectVector(v.id);
}

function renderGasTable(samples) {
  const tbody = $("gasTable").querySelector("tbody");
  tbody.innerHTML = "";
  for (const g of samples || []) {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td><code>${g.id}</code></td>
      <td>${(g.inputBytes ?? 0).toLocaleString()} B</td>
      <td>${(g.specFixedGas ?? 0).toLocaleString()}</td>
      <td>${(g.eip7623FloorGas ?? 0).toLocaleString()}</td>
      <td><strong>${(g.estimatedGas ?? 0).toLocaleString()}</strong></td>
    `;
    tbody.appendChild(tr);
  }
}

// ---- Bring Your Own Signature (BYOS) ----
async function sha256Bytes(text) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return new Uint8Array(buf);
}

function updateByosButtons() {
  const has = Boolean(state.byosData);
  for (const id of ["byosFlipPkBtn", "byosFlipMsgBtn", "byosFlipSigBtn", "byosAppendBtn", "byosTruncBtn", "byosResetBtn", "byosVerifyBtn"]) {
    $(id).disabled = !has;
  }
}

function updatePasteSummary() {
  const spec = PRECOMPILE_SPEC[$("byosAlg").value];
  const byteLen = (val) => Math.floor(val.trim().replace(/^0x/i, "").replace(/\s+/g, "").length / 2);
  const pk = byteLen($("pastePk").value);
  const msg = byteLen($("pasteMsg").value);
  const sig = byteLen($("pasteSig").value);
  $("pasteLenSummary").textContent = `PK ${pk.toLocaleString()}/${spec.pkBytes.toLocaleString()} B · Msg ${msg}/32 B · Sig ${sig.toLocaleString()}/${spec.sigBytes.toLocaleString()} B`;
}

async function handleByosGenerate() {
  const alg = $("byosAlg").value;
  const spec = PRECOMPILE_SPEC[alg];
  $("byosGenBtn").disabled = true;
  $("byosStatus").textContent =
    alg === "slhdsa"
      ? "Generating SLH-DSA-SHA2-128s keypair & signing in browser (~2–4 seconds)…"
      : "Generating ML-DSA-65 keypair & signing in browser…";

  await new Promise((r) => setTimeout(r, 30));
  const t0 = performance.now();
  try {
    const msg = await sha256Bytes($("byosMsgText").value || "BEP-736");
    let pk, sig;
    if (alg === "mldsa65") {
      const keys = ml_dsa65.keygen(crypto.getRandomValues(new Uint8Array(32)));
      pk = keys.publicKey;
      sig = ml_dsa65.sign(msg, keys.secretKey);
    } else {
      const keys = slh_dsa_sha2_128s.keygen(crypto.getRandomValues(new Uint8Array(48)));
      pk = keys.publicKey;
      sig = slh_dsa_sha2_128s.sign(msg, keys.secretKey);
    }
    const origInput = concatBytes(pk, msg, sig);
    state.byosData = { alg, pk, msg, sig, origInput, currentInput: new Uint8Array(origInput), note: "Clean valid signature" };
    const ms = Math.round(performance.now() - t0);
    $("byosStatus").textContent = `Signed with ${spec.name} in ${ms} ms. Click Verify Live on Chapel Testnet.`;
    $("byosPayloadMeta").textContent = state.byosData.note;
    $("byosDigestVal").textContent = "0x" + bytesToHex(msg);
    $("byosPkVal").textContent = "0x" + bytesToHex(pk.subarray(0, 16)) + "…";
    $("byosLenVal").textContent = `${origInput.length.toLocaleString()} B`;
    $("byosVerdict").textContent = "Ready — click Verify Live on Chapel Testnet.";
    $("byosVerdict").className = "byos-verdict";
    $("byosRpcVal").textContent = "—";
    $("byosLocalVal").textContent = "—";
    updateByosButtons();
  } catch (err) {
    $("byosStatus").textContent = "Error: " + err.message;
  } finally {
    $("byosGenBtn").disabled = false;
  }
}

function mutateByos(kind) {
  if (!state.byosData) return;
  const spec = PRECOMPILE_SPEC[state.byosData.alg];
  if (kind === "reset") {
    state.byosData.currentInput = new Uint8Array(state.byosData.origInput);
    state.byosData.note = "Clean valid signature";
  } else if (kind === "flip-pk") {
    const next = new Uint8Array(state.byosData.origInput);
    next[0] ^= 0x01;
    state.byosData.currentInput = next;
    state.byosData.note = "Flipped 1 bit at PK byte 0";
  } else if (kind === "flip-msg") {
    const next = new Uint8Array(state.byosData.origInput);
    next[spec.pkBytes] ^= 0x01;
    state.byosData.currentInput = next;
    state.byosData.note = `Flipped 1 bit at Msg byte 0 (offset ${spec.pkBytes})`;
  } else if (kind === "flip-sig") {
    const next = new Uint8Array(state.byosData.origInput);
    next[spec.pkBytes + 32] ^= 0x01;
    state.byosData.currentInput = next;
    state.byosData.note = `Flipped 1 bit at Sig byte 0 (offset ${spec.pkBytes + 32})`;
  } else if (kind === "append") {
    state.byosData.currentInput = concatBytes(state.byosData.origInput, new Uint8Array([0x00]));
    state.byosData.note = "Appended +1 trailing 0x00 byte";
  } else if (kind === "trunc") {
    state.byosData.currentInput = state.byosData.origInput.subarray(0, state.byosData.origInput.length - 1);
    state.byosData.note = "Truncated -1 byte from end";
  }
  $("byosPayloadMeta").textContent = state.byosData.note;
  $("byosLenVal").textContent = `${state.byosData.currentInput.length.toLocaleString()} B`;
}

async function handleByosVerify() {
  const alg = $("byosAlg").value;
  const spec = PRECOMPILE_SPEC[alg];
  let inputBytes, digestHex = "—", pkPreview = "—";

  try {
    if (state.byosMode === "generate") {
      if (!state.byosData) return;
      inputBytes = state.byosData.currentInput;
      digestHex = "0x" + bytesToHex(state.byosData.msg);
      pkPreview = "0x" + bytesToHex(state.byosData.pk.subarray(0, 16)) + "…";
    } else {
      const pk = hexToBytes($("pastePk").value);
      const msg = hexToBytes($("pasteMsg").value);
      const sig = hexToBytes($("pasteSig").value);
      inputBytes = concatBytes(pk, msg, sig);
      digestHex = msg.length ? "0x" + bytesToHex(msg) : "—";
      pkPreview = pk.length ? "0x" + bytesToHex(pk.subarray(0, 16)) + "…" : "—";
      $("byosPayloadMeta").textContent = "Custom pasted hex";
    }
  } catch (err) {
    $("byosVerdict").textContent = "Invalid hex input: " + err.message;
    $("byosVerdict").className = "byos-verdict bad";
    return;
  }

  $("byosVerifyBtn").disabled = true;
  $("byosPasteVerifyBtn").disabled = true;
  $("byosVerdict").textContent = "Calling " + spec.short + " on Chapel…";
  $("byosVerdict").className = "byos-verdict";

  let localOk = false;
  if (inputBytes.length === spec.totalBytes) {
    const pk = inputBytes.subarray(0, spec.pkBytes);
    const msg = inputBytes.subarray(spec.pkBytes, spec.pkBytes + 32);
    const sig = inputBytes.subarray(spec.pkBytes + 32);
    try { localOk = alg === "mldsa65" ? ml_dsa65.verify(sig, msg, pk) : slh_dsa_sha2_128s.verify(sig, msg, pk); }
    catch { localOk = false; }
  }

  try {
    const rpc = getSelectedRpc();
    const res = await rpcWithRetry(rpc, "eth_call", [{ to: spec.address, data: "0x" + bytesToHex(inputBytes) }, "latest"]);
    const raw = (res.result || "").replace(/^0x/, "").toLowerCase();
    const rpcOk = raw === "0000000000000000000000000000000000000000000000000000000000000001";
    const agree = rpcOk === localOk;

    $("byosLatency").textContent = res.latencyMs + " ms";
    $("byosRpcVal").textContent = rpcOk ? "1 (VALID)" : "0 (REJECTED)";
    $("byosLocalVal").textContent = localOk ? "1 (VALID)" : "0 (REJECTED)";
    $("byosDigestVal").textContent = digestHex;
    $("byosPkVal").textContent = pkPreview;
    $("byosLenVal").textContent = `${inputBytes.length.toLocaleString()} B (spec ${spec.totalBytes.toLocaleString()} B)`;
    $("byosVerdict").textContent = agree
      ? rpcOk
        ? "VERIFIED (1) — Chapel & @noble/post-quantum agree"
        : "REJECTED (0) — Chapel & @noble/post-quantum agree"
      : "DISAGREEMENT — Chapel and local verifier differed!";
    $("byosVerdict").className = "byos-verdict " + (agree && rpcOk ? "ok" : "bad");
  } catch (err) {
    $("byosVerdict").textContent = "RPC error: " + err.message;
    $("byosVerdict").className = "byos-verdict bad";
  } finally {
    updateByosButtons();
    $("byosPasteVerifyBtn").disabled = false;
  }
}

function downloadFile(filename, content, mime) {
  const blob = new Blob([content], { type: mime });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  URL.revokeObjectURL(a.href);
}

function exportMarkdown() {
  const r = state.report;
  const rows = Array.from(state.resultsMap.values());
  const passed = rows.filter((x) => x.pass).length;
  const lines = [
    "# BSC Post-Quantum Conformance Report (BEP-736)",
    "",
    `- Date: ${new Date().toISOString()}`,
    `- RPC: ${r?.rpc || getSelectedRpc()}`,
    `- Block: ${r?.blockNumber || "—"} (chainId ${r?.chainId || "—"})`,
    `- Result: ${passed}/${rows.length} passed`,
    "",
    "| Vector | Precompile | Category | Status | Latency |",
    "|---|---|---|---|---|",
    ...rows.map((x) => `| ${x.id} | ${x.alg} | ${x.category} | ${x.pass ? "PASS" : "FAIL"} | ${x.latencyMs ?? "-"} ms |`),
  ];
  downloadFile(`bsc-pq-conformance-${new Date().toISOString().slice(0, 10)}.md`, lines.join("\n"), "text/markdown");
}

async function init() {
  const [corpusRes, reportRes] = await Promise.all([
    fetch("./data/corpus.json"),
    fetch("./data/latest-report.json"),
  ]);
  state.corpus = await corpusRes.json();
  state.report = await reportRes.json();

  for (const r of state.report.results || []) state.resultsMap.set(r.id, r);

  updateSummaryUI("COMMITTED CHAPEL BASELINE", {
    date: state.report.finishedAt,
    blockNumber: state.report.blockNumber,
    chainId: state.report.chainId,
  });

  if (state.report.mainnetStatus && !state.report.mainnetStatus.error) {
    const ms = state.report.mainnetStatus;
    $("mainnetText").textContent = `Block #${ms.blockNumber.toLocaleString()} (chainId ${ms.chainId}): 0x71 returned "${ms.mldsa65Return}", 0x72 returned "${ms.slhdsaReturn}" — not activated on Mainnet as of ${state.report.finishedAt.slice(0, 10)}.`;
  }

  renderGasTable(state.report.gasSamples);
  renderMatrix();
  renderLatencyStrip();
  selectVector("mldsa65-flip-msg-start");

  // Events
  $("runLiveBtn").addEventListener("click", runLiveSuite);
  $("stopLiveBtn").addEventListener("click", () => state.abortCtrl?.abort());
  $("rerunSingleBtn").addEventListener("click", rerunSingleVector);
  $("prevVecBtn").addEventListener("click", () => stepVector(-1));
  $("nextVecBtn").addEventListener("click", () => stepVector(1));

  document.addEventListener("keydown", (e) => {
    if (["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement?.tagName)) return;
    if (e.key === "ArrowLeft") stepVector(-1);
    else if (e.key === "ArrowRight") stepVector(1);
  });

  $("exportJsonBtn").addEventListener("click", () =>
    downloadFile(`bsc-pq-conformance-${new Date().toISOString().slice(0, 10)}.json`, JSON.stringify(state.report, null, 2), "application/json")
  );
  $("exportMdBtn").addEventListener("click", exportMarkdown);

  $("rpcSelect").addEventListener("change", () => {
    $("customRpcWrap").hidden = $("rpcSelect").value !== "custom";
    if (state.selectedId) selectVector(state.selectedId);
  });
  $("rpcCompareSelect").addEventListener("change", () => {
    $("customCompareWrap").hidden = $("rpcCompareSelect").value !== "custom";
  });

  $("catPills").addEventListener("click", (e) => {
    const btn = e.target.closest(".cat-pill");
    if (!btn) return;
    document.querySelectorAll(".cat-pill").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    state.activeCategory = btn.dataset.cat;
    renderMatrix();
  });

  $("searchInput").addEventListener("input", (e) => {
    state.searchQuery = e.target.value;
    renderMatrix();
  });

  document.querySelectorAll("#hexTabs .cmd-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("#hexTabs .cmd-tab").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.hexTab = btn.dataset.hextab;
      const v = state.corpus.vectors.find((x) => x.id === state.selectedId);
      if (v) renderHexInspector(v);
    });
  });

  document.querySelectorAll(".cmd-tab[data-cmd]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".cmd-tab[data-cmd]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.cmdTab = btn.dataset.cmd;
      if (state.selectedId) selectVector(state.selectedId);
    });
  });

  $("copyCmdBtn").addEventListener("click", async () => {
    const v = state.corpus.vectors.find((x) => x.id === state.selectedId);
    if (!v) return;
    await navigator.clipboard.writeText(buildReproCommand(v, state.cmdTab, true));
    $("copyCmdBtn").textContent = "Copied!";
    setTimeout(() => ($("copyCmdBtn").textContent = "Copy Full Cmd"), 1400);
  });

  // BYOS events
  document.querySelectorAll(".mode-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".mode-tab").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.byosMode = btn.dataset.byos;
      $("byosGenMode").hidden = state.byosMode !== "generate";
      $("byosPasteMode").hidden = state.byosMode !== "paste";
      updatePasteSummary();
    });
  });

  $("byosAlg").addEventListener("change", () => {
    const spec = PRECOMPILE_SPEC[$("byosAlg").value];
    $("pastePkExpect").textContent = spec.pkBytes.toLocaleString();
    $("pasteSigExpect").textContent = spec.sigBytes.toLocaleString();
    state.byosData = null;
    updateByosButtons();
    updatePasteSummary();
  });

  $("byosGenBtn").addEventListener("click", handleByosGenerate);
  $("byosFlipPkBtn").addEventListener("click", () => mutateByos("flip-pk"));
  $("byosFlipMsgBtn").addEventListener("click", () => mutateByos("flip-msg"));
  $("byosFlipSigBtn").addEventListener("click", () => mutateByos("flip-sig"));
  $("byosAppendBtn").addEventListener("click", () => mutateByos("append"));
  $("byosTruncBtn").addEventListener("click", () => mutateByos("trunc"));
  $("byosResetBtn").addEventListener("click", () => mutateByos("reset"));
  $("byosVerifyBtn").addEventListener("click", handleByosVerify);
  $("byosPasteVerifyBtn").addEventListener("click", handleByosVerify);

  for (const id of ["pastePk", "pasteMsg", "pasteSig"]) {
    $(id).addEventListener("input", updatePasteSummary);
  }
  $("loadSamplePasteBtn").addEventListener("click", () => {
    const alg = $("byosAlg").value;
    const spec = PRECOMPILE_SPEC[alg];
    const sample = state.corpus.vectors.find((v) => v.alg === alg && v.expectedBool);
    if (!sample) return;
    $("pastePk").value = sample.input.slice(0, spec.pkBytes * 2);
    $("pasteMsg").value = sample.input.slice(spec.pkBytes * 2, (spec.pkBytes + 32) * 2);
    $("pasteSig").value = sample.input.slice((spec.pkBytes + 32) * 2);
    updatePasteSummary();
  });
}

init().catch((err) => {
  console.error(err);
  $("scoreTitle").textContent = "Failed to load corpus: " + err.message;
});
