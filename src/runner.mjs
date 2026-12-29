import { performance } from "node:perf_hooks";
import {
  CHAPEL_RPCS,
  CHAPEL_CLIENT_ENDPOINTS,
  MAINNET_RPCS,
  PRECOMPILES,
  calcIntrinsicGas,
} from "./spec.mjs";

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function rpcCall(urls, method, params, opts = {}) {
  const retries = opts.retries ?? 4;
  const timeoutMs = opts.timeoutMs ?? 15000;
  const list = Array.isArray(urls) ? urls : [urls];
  const startOffset = opts.startOffset ?? 0;
  let lastErr = null;

  for (let attempt = 0; attempt <= retries; attempt++) {
    const url = list[(startOffset + attempt) % list.length];
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    const t0 = performance.now();
    try {
      const res = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
        signal: controller.signal,
      });
      clearTimeout(timer);
      if (!res.ok) {
        throw new Error(`HTTP ${res.status} from ${url}`);
      }
      const json = await res.json();
      if (json.error) {
        const msg = json.error.message || JSON.stringify(json.error);
        if (json.error.code === -32005 || /rate|limit|busy|timeout|too many/i.test(msg)) {
          throw new Error(`RPC transient error (${json.error.code}): ${msg}`);
        }
        return { error: json.error, url, latencyMs: Math.round(performance.now() - t0) };
      }
      return { result: json.result, url, latencyMs: Math.round(performance.now() - t0) };
    } catch (err) {
      clearTimeout(timer);
      lastErr = err;
      if (attempt < retries) {
        const backoff = Math.min(4000, 250 * 2 ** attempt) + Math.floor(Math.random() * 150);
        await sleep(backoff);
      }
    }
  }
  throw new Error(`RPC failed after ${retries + 1} attempts (${method}): ${lastErr?.message || lastErr}`);
}

export async function probeClientVersions(endpoints = CHAPEL_CLIENT_ENDPOINTS, opts = {}) {
  const timeoutMs = opts.timeoutMs ?? 8000;
  const rows = await Promise.all(
    endpoints.map(async (ep) => {
      try {
        const [ver, cid, blk] = await Promise.all([
          rpcCall([ep.url], "web3_clientVersion", [], { retries: 1, timeoutMs }),
          rpcCall([ep.url], "eth_chainId", [], { retries: 1, timeoutMs }),
          rpcCall([ep.url], "eth_blockNumber", [], { retries: 1, timeoutMs }),
        ]);
        return {
          id: ep.id,
          label: ep.label,
          url: ep.url,
          reachable: !ver.error && !cid.error && !blk.error,
          clientVersion: ver.result || null,
          chainId: cid.result ? parseInt(cid.result, 16) : null,
          blockNumber: blk.result ? parseInt(blk.result, 16) : null,
          latencyMs: ver.latencyMs ?? null,
          error: ver.error?.message || cid.error?.message || blk.error?.message || null,
        };
      } catch (err) {
        return {
          id: ep.id,
          label: ep.label,
          url: ep.url,
          reachable: false,
          clientVersion: null,
          chainId: null,
          blockNumber: null,
          latencyMs: null,
          error: err.message,
        };
      }
    })
  );
  return rows;
}

export async function findExactMinGas(rpcs, to, dataHex, opts = {}) {
  const retries = opts.retries ?? 3;
  let lo = 21000;
  let hi = 500000;
  const hiRes = await rpcCall(rpcs, "eth_call", [{ to, data: "0x" + dataHex, gas: "0x" + hi.toString(16) }, "latest"], { retries });
  if (hiRes.error) return { error: hiRes.error.message || JSON.stringify(hiRes.error) };

  while (lo < hi) {
    const mid = Math.floor((lo + hi) / 2);
    const res = await rpcCall(rpcs, "eth_call", [{ to, data: "0x" + dataHex, gas: "0x" + mid.toString(16) }, "latest"], { retries });
    if (res.error) lo = mid + 1;
    else hi = mid;
  }

  const [failRes, okRes] = await Promise.all([
    rpcCall(rpcs, "eth_call", [{ to, data: "0x" + dataHex, gas: "0x" + (lo - 1).toString(16) }, "latest"], { retries }),
    rpcCall(rpcs, "eth_call", [{ to, data: "0x" + dataHex, gas: "0x" + lo.toString(16) }, "latest"], { retries }),
  ]);

  const bd = calcIntrinsicGas(dataHex);
  const precompileGasObserved = lo > bd.eip7623FloorGas ? lo - bd.intrinsicGas : null;
  return {
    exactMinGas: lo,
    ...bd,
    precompileGasObserved,
    floorDominated: lo === bd.eip7623FloorGas,
    outOfGasErrorAtMinus1: failRes.error?.message || null,
    returnHex: okRes.result || null,
  };
}

export async function measureExactGasMatrix(rpcs, vectors, opts = {}) {
  const mlValid = vectors.find((v) => v.alg === "mldsa65" && v.expectedBool);
  const mlInvalid = vectors.find((v) => v.alg === "mldsa65" && !v.expectedBool && v.input.length === 5293 * 2);
  const slhValid = vectors.find((v) => v.alg === "slhdsa" && v.expectedBool);
  const slhInvalid = vectors.find((v) => v.alg === "slhdsa" && !v.expectedBool && v.input.length === 7920 * 2);

  const probes = [
    { key: "mldsa65_empty", alg: "mldsa65", label: "0x71 empty (0 B)", specGas: 9000, to: PRECOMPILES.mldsa65.address, data: "" },
    { key: "mldsa65_100b", alg: "mldsa65", label: "0x71 malformed (100 B)", specGas: 9000, to: PRECOMPILES.mldsa65.address, data: "ab".repeat(100) },
    { key: "mldsa65_valid", alg: "mldsa65", label: "0x71 valid (5,293 B)", specGas: 9000, to: PRECOMPILES.mldsa65.address, data: mlValid?.input || "" },
    { key: "mldsa65_invalid", alg: "mldsa65", label: "0x71 invalid (5,293 B)", specGas: 9000, to: PRECOMPILES.mldsa65.address, data: mlInvalid?.input || "" },
    { key: "slhdsa_empty", alg: "slhdsa", label: "0x72 empty (0 B)", specGas: 30000, to: PRECOMPILES.slhdsa.address, data: "" },
    { key: "slhdsa_100b", alg: "slhdsa", label: "0x72 malformed (100 B)", specGas: 30000, to: PRECOMPILES.slhdsa.address, data: "ab".repeat(100) },
    { key: "slhdsa_valid", alg: "slhdsa", label: "0x72 valid (7,920 B)", specGas: 30000, to: PRECOMPILES.slhdsa.address, data: slhValid?.input || "" },
    { key: "slhdsa_invalid", alg: "slhdsa", label: "0x72 invalid (7,920 B)", specGas: 30000, to: PRECOMPILES.slhdsa.address, data: slhInvalid?.input || "" },
  ];

  const out = {};
  for (const p of probes) {
    const res = await findExactMinGas(rpcs, p.to, p.data, opts);
    out[p.key] = {
      alg: p.alg,
      label: p.label,
      specPrecompileGas: p.specGas,
      ...res,
    };
  }
  return out;
}

export async function probeMainnet(vectors, opts = {}) {
  const rpcs = opts.mainnetRpcs || MAINNET_RPCS;
  const [chainRes, blockRes] = await Promise.all([
    rpcCall(rpcs, "eth_chainId", [], opts),
    rpcCall(rpcs, "eth_blockNumber", [], opts),
  ]);
  const mlSample = vectors.find((v) => v.alg === "mldsa65" && v.expectedBool);
  const slhSample = vectors.find((v) => v.alg === "slhdsa" && v.expectedBool);

  const [mlCall, slhCall] = await Promise.all([
    mlSample
      ? rpcCall(rpcs, "eth_call", [{ to: mlSample.address, data: "0x" + mlSample.input }, "latest"], opts)
      : Promise.resolve({ result: null }),
    slhSample
      ? rpcCall(rpcs, "eth_call", [{ to: slhSample.address, data: "0x" + slhSample.input }, "latest"], opts)
      : Promise.resolve({ result: null }),
  ]);

  const mlRaw = mlCall.result ?? null;
  const slhRaw = slhCall.result ?? null;
  const activated = Boolean(mlRaw && mlRaw !== "0x" && slhRaw && slhRaw !== "0x");

  return {
    rpc: blockRes.url,
    chainId: parseInt(chainRes.result, 16),
    blockNumber: parseInt(blockRes.result, 16),
    blockNumberHex: blockRes.result,
    mldsa65Return: mlRaw,
    slhdsaReturn: slhRaw,
    activated,
    note: activated
      ? "BEP-736 precompiles returned non-empty output on BSC Mainnet."
      : "Not activated on BSC Mainnet as of this run: eth_call to 0x71 and 0x72 returns empty 0x.",
  };
}

async function runVectorsAgainstRpcs(vectors, rpcs, { concurrency = 6, retries = 4, onProgress = null }) {
  const results = new Array(vectors.length);
  let nextIdx = 0;
  let completed = 0;

  async function worker() {
    while (true) {
      const i = nextIdx++;
      if (i >= vectors.length) return;
      const v = vectors[i];
      const expectedFull = "0x" + v.expected;
      try {
        const res = await rpcCall(
          rpcs,
          "eth_call",
          [{ to: v.address, data: "0x" + v.input }, "latest"],
          { retries, startOffset: i }
        );
        if (res.error) {
          results[i] = {
            id: v.id,
            alg: v.alg,
            category: v.category,
            expected: expectedFull,
            actual: null,
            pass: false,
            rpcError: res.error,
            latencyMs: res.latencyMs,
            rpc: res.url,
          };
        } else {
          const actual = (res.result || "").toLowerCase();
          results[i] = {
            id: v.id,
            alg: v.alg,
            category: v.category,
            expected: expectedFull,
            actual,
            pass: actual === expectedFull,
            latencyMs: res.latencyMs,
            rpc: res.url,
          };
        }
      } catch (err) {
        results[i] = {
          id: v.id,
          alg: v.alg,
          category: v.category,
          expected: expectedFull,
          actual: null,
          pass: false,
          rpcError: { message: err.message },
          latencyMs: null,
          rpc: null,
        };
      }
      completed++;
      if (onProgress) onProgress(completed, vectors.length, results[i]);
    }
  }

  await Promise.all(Array.from({ length: Math.min(concurrency, vectors.length) }, () => worker()));
  return results;
}

export async function runSuite({
  vectors,
  rpcs = CHAPEL_RPCS,
  network = "chapel",
  concurrency = 6,
  retries = 4,
  measureGas = true,
  probeMainnetStatus = true,
  probeClients = false,
  diffSecondaryRpc = null,
  diffVectors = null,
  onProgress = null,
  onDiffProgress = null,
}) {
  const startedAt = new Date().toISOString();
  const [chainRes, blockRes, verRes] = await Promise.all([
    rpcCall(rpcs, "eth_chainId", [], { retries }),
    rpcCall(rpcs, "eth_blockNumber", [], { retries }),
    rpcCall(rpcs, "web3_clientVersion", [], { retries }).catch(() => ({ result: null })),
  ]);
  const chainId = parseInt(chainRes.result, 16);
  const blockNumber = parseInt(blockRes.result, 16);
  const primaryRpc = blockRes.url;
  const primaryClientVersion = verRes.result || null;

  const results = await runVectorsAgainstRpcs(vectors, rpcs, { concurrency, retries, onProgress });

  let exactGas = null;
  if (measureGas) {
    exactGas = await measureExactGasMatrix([primaryRpc], vectors, { retries });
  }

  let mainnetStatus = null;
  if (probeMainnetStatus) {
    try {
      mainnetStatus = await probeMainnet(vectors, { retries: 3 });
    } catch (err) {
      mainnetStatus = { error: err.message };
    }
  }

  let clientDiversity = null;
  if (probeClients) {
    clientDiversity = await probeClientVersions(CHAPEL_CLIENT_ENDPOINTS);
  }

  let clientDifferential = null;
  if (diffSecondaryRpc) {
    const targetVecs = diffVectors || vectors;
    const [secVer, secBlk] = await Promise.all([
      rpcCall([diffSecondaryRpc], "web3_clientVersion", [], { retries: 2 }).catch(() => ({ result: null })),
      rpcCall([diffSecondaryRpc], "eth_blockNumber", [], { retries: 2 }).catch(() => ({ result: null })),
    ]);
    const secResults = await runVectorsAgainstRpcs(targetVecs, [diffSecondaryRpc], {
      concurrency: Math.min(concurrency, 4),
      retries,
      onProgress: onDiffProgress,
    });
    const primaryMap = new Map(results.map((r) => [r.id, r]));
    let agreements = 0;
    let divergences = [];
    let secPassed = 0;
    for (const sr of secResults) {
      if (sr.pass) secPassed++;
      const pr = primaryMap.get(sr.id);
      if (pr && pr.actual === sr.actual) {
        agreements++;
      } else {
        divergences.push({
          id: sr.id,
          primaryActual: pr?.actual ?? null,
          secondaryActual: sr.actual,
          expected: sr.expected,
        });
      }
    }
    const secGas = measureGas
      ? await measureExactGasMatrix([diffSecondaryRpc], targetVecs, { retries: 3 }).catch(() => null)
      : null;

    clientDifferential = {
      primaryClient: { rpc: primaryRpc, clientVersion: primaryClientVersion },
      secondaryClient: {
        rpc: diffSecondaryRpc,
        clientVersion: secVer.result || null,
        blockNumber: secBlk.result ? parseInt(secBlk.result, 16) : null,
      },
      tested: targetVecs.length,
      secondaryPassed: secPassed,
      agreements,
      divergencesCount: divergences.length,
      divergences,
      secondaryExactGas: secGas,
    };
  }

  const finishedAt = new Date().toISOString();

  // Summarize
  let passed = 0;
  let failed = 0;
  const byAlgorithm = {};
  const byCategory = {};
  const latencies = [];
  const failures = [];

  for (const r of results) {
    if (r.pass) passed++;
    else {
      failed++;
      failures.push(r);
    }
    if (typeof r.latencyMs === "number") latencies.push(r.latencyMs);

    if (!byAlgorithm[r.alg]) byAlgorithm[r.alg] = { total: 0, passed: 0, failed: 0 };
    byAlgorithm[r.alg].total++;
    if (r.pass) byAlgorithm[r.alg].passed++;
    else byAlgorithm[r.alg].failed++;

    const ck = `${r.alg}:${r.category}`;
    if (!byCategory[ck]) byCategory[ck] = { alg: r.alg, category: r.category, total: 0, passed: 0, failed: 0 };
    byCategory[ck].total++;
    if (r.pass) byCategory[ck].passed++;
    else byCategory[ck].failed++;
  }

  latencies.sort((a, b) => a - b);
  const medianLatencyMs = latencies.length ? latencies[Math.floor(latencies.length / 2)] : null;
  const p95LatencyMs = latencies.length ? latencies[Math.floor(latencies.length * 0.95)] : null;

  // Compact per-vector status map for the browser coverage map
  const vectorOutcomes = results.map((r) => ({
    id: r.id,
    pass: r.pass,
    latencyMs: r.latencyMs,
  }));

  return {
    schemaVersion: 2,
    network,
    primaryRpc,
    primaryClientVersion,
    rpcs,
    chainId,
    blockNumber,
    startedAt,
    finishedAt,
    summary: {
      total: results.length,
      passed,
      failed,
      medianLatencyMs,
      p95LatencyMs,
      byAlgorithm,
      byCategory,
    },
    exactGas,
    clientDiversity,
    clientDifferential,
    mainnetStatus,
    failures,
    vectorOutcomes,
  };
}

export function formatMarkdownReport(report) {
  const lines = [];
  const d = new Date(report.finishedAt);
  const utc3 = new Intl.DateTimeFormat("en-GB", {
    timeZone: "Etc/GMT-3",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  }).format(d);

  lines.push(`# BSC BEP-736 Conformance Report — ${report.network.toUpperCase()}`);
  lines.push("");
  lines.push(`- **Date (UTC+3):** ${utc3} UTC+3 (${report.finishedAt})`);
  lines.push(`- **Chain ID:** ${report.chainId}`);
  lines.push(`- **Block Number:** #${report.blockNumber.toLocaleString("en-US")}`);
  lines.push(`- **Primary RPC:** ${report.primaryRpc}`);
  if (report.primaryClientVersion) {
    lines.push(`- **Primary Client:** \`${report.primaryClientVersion}\``);
  }
  lines.push(`- **Result:** **${report.summary.passed} / ${report.summary.total} PASS** (${report.summary.failed} failed)`);
  lines.push(`- **Latency:** median ${report.summary.medianLatencyMs ?? "-"} ms, p95 ${report.summary.p95LatencyMs ?? "-"} ms`);
  lines.push("");

  lines.push("## Results by Category");
  lines.push("");
  lines.push("| Algorithm | Category | Passed | Total |");
  lines.push("|---|---|---:|---:|");
  for (const c of Object.values(report.summary.byCategory)) {
    lines.push(`| ${c.alg} | ${c.category} | ${c.passed} | ${c.total} |`);
  }
  lines.push("");

  if (report.exactGas) {
    lines.push("## Exact Gas Verification (Binary Search via `eth_call`)");
    lines.push("");
    lines.push("| Probe | Exact Min Gas | Intrinsic Gas | EIP-7623 Floor | Observed Precompile Gas | Spec Gas | Return |");
    lines.push("|---|---:|---:|---:|---:|---:|---|");
    for (const g of Object.values(report.exactGas)) {
      const obs = g.precompileGasObserved !== null ? g.precompileGasObserved.toLocaleString("en-US") : "floor-dominated";
      const ret = g.returnHex ? (g.returnHex.endsWith("01") ? "32B `1`" : "32B `0`") : "-";
      lines.push(`| ${g.label} | ${g.exactMinGas?.toLocaleString("en-US") ?? "-"} | ${g.intrinsicGas?.toLocaleString("en-US") ?? "-"} | ${g.eip7623FloorGas?.toLocaleString("en-US") ?? "-"} | ${obs} | ${g.specPrecompileGas.toLocaleString("en-US")} | ${ret} |`);
    }
    lines.push("");
  }

  if (report.clientDifferential) {
    const cd = report.clientDifferential;
    lines.push("## Live Multi-Client Differential (Geth vs reth-bsc)");
    lines.push("");
    lines.push(`- **Primary:** \`${cd.primaryClient.clientVersion}\` (${cd.primaryClient.rpc})`);
    lines.push(`- **Secondary:** \`${cd.secondaryClient.clientVersion}\` (${cd.secondaryClient.rpc}, block #${cd.secondaryClient.blockNumber?.toLocaleString("en-US") ?? "-"})`);
    lines.push(`- **Tested:** ${cd.tested} vectors · **Agreements:** ${cd.agreements}/${cd.tested} · **Divergences:** ${cd.divergencesCount}`);
    lines.push("");
  }

  if (report.clientDiversity) {
    lines.push("## Public Chapel RPC Client Versions");
    lines.push("");
    lines.push("| Endpoint | Client Version | Block | Status |");
    lines.push("|---|---|---:|---|");
    for (const c of report.clientDiversity) {
      lines.push(`| ${c.label} | ${c.clientVersion ? `\`${c.clientVersion}\`` : "-"} | ${c.blockNumber?.toLocaleString("en-US") ?? "-"} | ${c.reachable ? "Reachable" : c.error || "Unreachable"} |`);
    }
    lines.push("");
  }

  if (report.mainnetStatus && !report.mainnetStatus.error) {
    lines.push("## BSC Mainnet Activation Probe");
    lines.push("");
    lines.push(`- Block #${report.mainnetStatus.blockNumber.toLocaleString("en-US")} (chainId ${report.mainnetStatus.chainId}): ${report.mainnetStatus.note}`);
    lines.push("");
  }

  return lines.join("\n");
}
