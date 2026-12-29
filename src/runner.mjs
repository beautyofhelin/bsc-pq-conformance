import { performance } from "node:perf_hooks";
import { CHAPEL_RPCS, MAINNET_RPCS, PRECOMPILES, calcIntrinsicGas } from "./spec.mjs";

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function rpcCall(urls, method, params, opts = {}) {
  const retries = opts.retries ?? 4;
  const timeoutMs = opts.timeoutMs ?? 15000;
  const list = Array.isArray(urls) ? urls : [urls];
  let lastErr = null;

  for (let attempt = 0; attempt <= retries; attempt++) {
    const url = list[attempt % list.length];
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
        // Rate limit or transient RPC error
        if (json.error.code === -32005 || /rate|limit|busy|timeout/i.test(msg)) {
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
  const activated = Boolean(
    mlRaw && mlRaw !== "0x" && slhRaw && slhRaw !== "0x"
  );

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

export async function runSuite({
  vectors,
  rpcs = CHAPEL_RPCS,
  network = "chapel",
  concurrency = 4,
  retries = 4,
  measureGas = true,
  probeMainnetStatus = true,
  onProgress = null,
}) {
  const startedAt = new Date().toISOString();
  const [chainRes, blockRes] = await Promise.all([
    rpcCall(rpcs, "eth_chainId", [], { retries }),
    rpcCall(rpcs, "eth_blockNumber", [], { retries }),
  ]);
  const chainId = parseInt(chainRes.result, 16);
  const blockNumber = parseInt(blockRes.result, 16);
  const primaryRpc = blockRes.url;

  const results = new Array(vectors.length);
  let nextIdx = 0;
  let completed = 0;

  async function worker() {
    while (true) {
      const idx = nextIdx++;
      if (idx >= vectors.length) break;
      const v = vectors[idx];
      try {
        const res = await rpcCall(
          rpcs,
          "eth_call",
          [{ to: v.address, data: "0x" + v.input }, "latest"],
          { retries }
        );
        if (res.error) {
          results[idx] = {
            id: v.id,
            alg: v.alg,
            category: v.category,
            name: v.name,
            expected: v.expected,
            actual: null,
            pass: false,
            rpcError: res.error.message || JSON.stringify(res.error),
            latencyMs: res.latencyMs,
            rpcUsed: res.url,
          };
        } else {
          const actual = (res.result || "").replace(/^0x/, "").toLowerCase();
          const pass = actual === v.expected;
          results[idx] = {
            id: v.id,
            alg: v.alg,
            category: v.category,
            name: v.name,
            expected: v.expected,
            actual,
            pass,
            latencyMs: res.latencyMs,
            rpcUsed: res.url,
          };
        }
      } catch (err) {
        results[idx] = {
          id: v.id,
          alg: v.alg,
          category: v.category,
          name: v.name,
          expected: v.expected,
          actual: null,
          pass: false,
          rpcError: err.message,
          latencyMs: null,
          rpcUsed: null,
        };
      }
      completed++;
      if (onProgress) onProgress(completed, vectors.length, results[idx]);
    }
  }

  const workers = [];
  for (let i = 0; i < Math.min(concurrency, vectors.length); i++) {
    workers.push(worker());
  }
  await Promise.all(workers);

  // Measure gas via eth_estimateGas on representative cases per algorithm
  const gasSamples = [];
  if (measureGas) {
    const sampleIds = [
      "mldsa65-kat-std",
      "mldsa65-len-empty",
      "mldsa65-len-minus-1",
      "mldsa65-flip-msg-start",
      "mldsa65-adv-hint-overflow-56",
      "slhdsa-kat-std-1",
      "slhdsa-len-empty",
      "slhdsa-len-minus-1",
      "slhdsa-flip-msg-start",
      "slhdsa-adv-all-zero",
    ];
    for (const id of sampleIds) {
      const v = vectors.find((x) => x.id === id);
      if (!v) continue;
      const intrinsic = calcIntrinsicGas(v.input);
      try {
        const gRes = await rpcCall(
          rpcs,
          "eth_estimateGas",
          [{ to: v.address, data: "0x" + v.input }],
          { retries }
        );
        if (gRes.result) {
          const estimatedGas = parseInt(gRes.result, 16);
          const specFixedGas = PRECOMPILES[v.alg].gas;
          const expectedTxGas = Math.max(intrinsic.intrinsicGas + specFixedGas, intrinsic.eip7623FloorGas);
          const floorDominated = intrinsic.eip7623FloorGas > intrinsic.intrinsicGas + specFixedGas;
          gasSamples.push({
            id: v.id,
            alg: v.alg,
            precompile: v.precompile,
            category: v.category,
            inputBytes: intrinsic.byteLen,
            zeroBytes: intrinsic.zeroBytes,
            nonZeroBytes: intrinsic.nonZeroBytes,
            intrinsicGas: intrinsic.intrinsicGas,
            eip7623FloorGas: intrinsic.eip7623FloorGas,
            specFixedGas,
            expectedTxGas,
            estimatedGas,
            floorDominated,
            withinEstimateMargin: estimatedGas >= expectedTxGas && estimatedGas <= Math.ceil(expectedTxGas * 1.03),
          });
        }
      } catch (err) {
        gasSamples.push({
          id: v.id,
          alg: v.alg,
          precompile: v.precompile,
          error: err.message,
        });
      }
    }
  }

  let mainnetStatus = null;
  if (probeMainnetStatus) {
    try {
      mainnetStatus = await probeMainnet(vectors, { retries: 2 });
    } catch (err) {
      mainnetStatus = { error: err.message, activated: null };
    }
  }

  // Build per-category and per-algorithm summary
  const byCategory = {};
  const byAlgorithm = { mldsa65: { total: 0, passed: 0, failed: 0 }, slhdsa: { total: 0, passed: 0, failed: 0 } };
  const latencies = [];

  for (const r of results) {
    const key = `${r.alg}:${r.category}`;
    if (!byCategory[key]) {
      byCategory[key] = { alg: r.alg, category: r.category, total: 0, passed: 0, failed: 0 };
    }
    byCategory[key].total++;
    byAlgorithm[r.alg].total++;
    if (r.pass) {
      byCategory[key].passed++;
      byAlgorithm[r.alg].passed++;
    } else {
      byCategory[key].failed++;
      byAlgorithm[r.alg].failed++;
    }
    if (typeof r.latencyMs === "number") latencies.push(r.latencyMs);
  }

  latencies.sort((a, b) => a - b);
  const latencyStats = latencies.length
    ? {
        minMs: latencies[0],
        medianMs: latencies[Math.floor(latencies.length / 2)],
        p95Ms: latencies[Math.min(latencies.length - 1, Math.floor(latencies.length * 0.95))],
        maxMs: latencies[latencies.length - 1],
      }
    : null;

  const passed = results.filter((r) => r.pass).length;
  const failed = results.length - passed;

  return {
    schemaVersion: 1,
    spec: "BEP-736",
    network,
    rpc: primaryRpc,
    rpcsConfigured: rpcs,
    chainId,
    blockNumber,
    startedAt,
    finishedAt: new Date().toISOString(),
    summary: {
      total: results.length,
      passed,
      failed,
      passRate: results.length ? Number(((passed / results.length) * 100).toFixed(2)) : 0,
    },
    byAlgorithm,
    byCategory: Object.values(byCategory),
    latencyStats,
    gasSamples,
    mainnetStatus,
    failures: results.filter((r) => !r.pass),
    results,
  };
}

export function formatMarkdownReport(report) {
  const lines = [];
  lines.push(`# BSC Post-Quantum Conformance Report (${report.spec})`);
  lines.push("");
  lines.push(`- **Run date (UTC):** ${report.finishedAt}`);
  lines.push(`- **Network:** ${report.network} (chainId ${report.chainId})`);
  lines.push(`- **Block number:** ${report.blockNumber.toLocaleString()}`);
  lines.push(`- **Primary RPC:** ${report.rpc}`);
  lines.push(`- **Overall:** **${report.summary.passed} / ${report.summary.total} passed** (${report.summary.failed} failed)`);
  if (report.latencyStats) {
    lines.push(
      `- **RPC latency:** median ${report.latencyStats.medianMs} ms, p95 ${report.latencyStats.p95Ms} ms (min ${report.latencyStats.minMs} ms, max ${report.latencyStats.maxMs} ms)`
    );
  }
  lines.push("");
  lines.push("## Results by Category");
  lines.push("");
  lines.push("| Precompile | Category | Passed | Total | Status |");
  lines.push("|---|---|---:|---:|---|");
  for (const row of report.byCategory) {
    const pre = row.alg === "mldsa65" ? "0x71 ML-DSA-65" : "0x72 SLH-DSA-SHA2-128s";
    lines.push(`| ${pre} | ${row.category} | ${row.passed} | ${row.total} | ${row.failed === 0 ? "PASS" : "FAIL"} |`);
  }
  lines.push("");

  if (report.gasSamples?.length) {
    lines.push("## Gas Verification (eth_estimateGas)");
    lines.push("");
    lines.push("Direct-tx gas follows `max(21,000 + 4*zero + 16*nonZero + specFixedGas, EIP-7623 floor)`. On full-size direct calls, EIP-7623 calldata floor dominates; inside contracts (STATICCALL), the precompile itself charges the exact BEP-736 fixed gas (9,000 / 30,000).");
    lines.push("");
    lines.push("| Vector | Precompile | Input (B) | Spec Precompile Gas | EIP-7623 Floor | Expected Tx Gas | eth_estimateGas |");
    lines.push("|---|---|---:|---:|---:|---:|---:|");
    for (const g of report.gasSamples) {
      if (g.error) {
        lines.push(`| ${g.id} | ${g.precompile} | — | — | — | — | ERROR: ${g.error} |`);
      } else {
        lines.push(
          `| ${g.id} | ${g.precompile} | ${g.inputBytes.toLocaleString()} | ${g.specFixedGas.toLocaleString()} | ${g.eip7623FloorGas.toLocaleString()} | ${g.expectedTxGas.toLocaleString()} | ${g.estimatedGas.toLocaleString()} |`
        );
      }
    }
    lines.push("");
  }

  if (report.mainnetStatus) {
    lines.push("## BSC Mainnet Status");
    lines.push("");
    if (report.mainnetStatus.error) {
      lines.push(`- Probe error: ${report.mainnetStatus.error}`);
    } else {
      lines.push(`- **Block:** ${report.mainnetStatus.blockNumber.toLocaleString()} (chainId ${report.mainnetStatus.chainId})`);
      lines.push("- **0x71 return:** `" + report.mainnetStatus.mldsa65Return + "`");
      lines.push("- **0x72 return:** `" + report.mainnetStatus.slhdsaReturn + "`");
      lines.push(`- **Status:** ${report.mainnetStatus.note}`);
    }
    lines.push("");
  }

  if (report.failures?.length) {
    lines.push("## Failures / Disagreements");
    lines.push("");
    for (const f of report.failures) {
      lines.push("- **" + f.id + "** (" + f.name + "): expected `" + f.expected + "`, got `" + (f.actual ?? f.rpcError) + "`");
    }
    lines.push("");
  }

  return lines.join("\n");
}
