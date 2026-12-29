import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import http from "node:http";
import {
  PRECOMPILES,
  TRUE_32,
  FALSE_32,
  calcIntrinsicGas,
  expandCorpus,
  findRegion,
  hexToBytes,
} from "../src/spec.mjs";
import { setMlDsaZCoeff, verifyNodeCrypto, verifyNoble } from "../src/generate-vectors.mjs";
import { runSuite, formatMarkdownReport } from "../src/runner.mjs";

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");

test("spec regions cover exact BEP-736 & FIPS 204/205 byte layouts with no gaps", () => {
  for (const [id, spec] of Object.entries(PRECOMPILES)) {
    let bytePos = 0;
    for (const r of spec.regions) {
      assert.equal(r.start, bytePos, `${id} region ${r.key} gap at ${bytePos}`);
      assert.ok(r.end > r.start, `${id} region ${r.key} empty`);
      bytePos = r.end;
    }
    assert.equal(bytePos, spec.totalBytes, `${id} regions sum mismatch`);
  }
  // Verify exact FIPS 205 SLH-DSA-SHA2-128s FORS (2,912 B) and HT (4,928 B) sizes
  const fors = PRECOMPILES.slhdsa.regions.find((r) => r.key === "sig_fors");
  const ht = PRECOMPILES.slhdsa.regions.find((r) => r.key === "sig_ht");
  assert.equal(fors.end - fors.start, 14 * 13 * 16);
  assert.equal(ht.end - ht.start, 7 * 44 * 16);
  assert.equal(findRegion("slhdsa", 2991).key, "sig_fors");
  assert.equal(findRegion("slhdsa", 2992).key, "sig_ht");
});

test("corpus.json expands cleanly with >= 2,300 vectors and 0 oracle disagreements", () => {
  const corpus = JSON.parse(fs.readFileSync(path.join(ROOT, "vectors", "corpus.json"), "utf8"));
  assert.equal(corpus.oracleDisagreements, 0);
  assert.ok(corpus.vectors.length >= 2300, `expected >=2300 vectors, got ${corpus.vectors.length}`);
  assert.ok(corpus.counts.byAlgorithm.mldsa65 >= 1200);
  assert.ok(corpus.counts.byAlgorithm.slhdsa >= 1000);

  const expanded = expandCorpus(corpus);
  assert.equal(expanded.length, corpus.vectors.length);

  const seenIds = new Set();
  for (const v of expanded) {
    assert.ok(!seenIds.has(v.id), `duplicate id ${v.id}`);
    seenIds.add(v.id);
    assert.equal(v.oracles.agree, true);
    assert.equal(v.input.length, v.inputBytes * 2);
    if (v.expectedBool) {
      assert.equal(v.expected, TRUE_32);
      assert.equal(v.inputBytes, PRECOMPILES[v.alg].totalBytes);
    } else {
      assert.equal(v.expected, FALSE_32);
    }
  }
});

test("SLH-DSA structural vectors cover all 14 FORS trees and all 7 Hypertree layers", () => {
  const corpus = JSON.parse(fs.readFileSync(path.join(ROOT, "vectors", "corpus.json"), "utf8"));
  const forsSkTrees = new Set();
  const forsAuthTrees = new Set();
  const htWotsLayers = new Set();
  const htXmssLayers = new Set();

  for (const v of corpus.vectors) {
    if (v.alg !== "slhdsa" || !v.mutation) continue;
    if (v.mutation.type === "fors-sk") forsSkTrees.add(v.mutation.tree);
    if (v.mutation.type === "fors-auth") forsAuthTrees.add(v.mutation.tree);
    if (v.mutation.type === "ht-wots") htWotsLayers.add(v.mutation.layer);
    if (v.mutation.type === "ht-xmss") htXmssLayers.add(v.mutation.layer);
  }
  assert.equal(forsSkTrees.size, 14);
  assert.equal(forsAuthTrees.size, 14);
  assert.equal(htWotsLayers.size, 7);
  assert.equal(htXmssLayers.size, 7);
});

test("setMlDsaZCoeff crafts exact ||z||_inf = gamma1 - beta violations rejected by both oracles", () => {
  const corpus = JSON.parse(fs.readFileSync(path.join(ROOT, "vectors", "corpus.json"), "utf8"));
  const baseBytes = hexToBytes(corpus.baseInputs["mldsa65-base"]);
  assert.equal(verifyNodeCrypto("mldsa65", baseBytes), true);
  assert.equal(verifyNoble("mldsa65", baseBytes), true);

  for (const val of [524092, -524092, 524288, -524287]) {
    const { bytes } = setMlDsaZCoeff(baseBytes, 2, 13, val);
    assert.equal(bytes.length, 5293);
    assert.equal(verifyNodeCrypto("mldsa65", bytes), false);
    assert.equal(verifyNoble("mldsa65", bytes), false);
  }
});

test("BSC-format JSON files conform to core/vm/testdata/precompiles schema", () => {
  for (const [file, alg] of [
    ["mldsa65Verify.json", "mldsa65"],
    ["slhdsaSha2128sVerify.json", "slhdsa"],
  ]) {
    const rows = JSON.parse(fs.readFileSync(path.join(ROOT, "vectors", file), "utf8"));
    assert.ok(Array.isArray(rows) && rows.length >= 300);
    for (const r of rows) {
      assert.equal(typeof r.Input, "string");
      assert.equal(typeof r.Expected, "string");
      assert.equal(r.Gas, PRECOMPILES[alg].gas);
      assert.equal(typeof r.Name, "string");
      assert.equal(typeof r.NoBenchmark, "boolean");
    }
  }
});

test("calcIntrinsicGas computes exact standard intrinsic and EIP-7623 floor", () => {
  const empty = calcIntrinsicGas("");
  assert.equal(empty.intrinsicGas, 21000);
  assert.equal(empty.eip7623FloorGas, 21000);

  const hundredNz = calcIntrinsicGas("ab".repeat(100));
  assert.equal(hundredNz.intrinsicGas, 21000 + 1600);
  assert.equal(hundredNz.eip7623FloorGas, 21000 + 4000);
});

test("runSuite executes against mock RPCs and detects both failures and multi-client divergences", async () => {
  function createMockServer(clientVer, divergeOnBb) {
    return http.createServer((req, res) => {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        const p = JSON.parse(body);
        res.setHeader("Content-Type", "application/json");
        if (p.method === "eth_chainId") return res.end(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x61" }));
        if (p.method === "eth_blockNumber") return res.end(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x100" }));
        if (p.method === "web3_clientVersion") return res.end(JSON.stringify({ jsonrpc: "2.0", id: 1, result: clientVer }));
        if (p.method === "eth_call") {
          const d = p.params[0].data;
          if (d === "0xaa") return res.end(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x" + TRUE_32 }));
          const ret = divergeOnBb ? "0x" + TRUE_32 : "0x" + FALSE_32;
          return res.end(JSON.stringify({ jsonrpc: "2.0", id: 1, result: ret }));
        }
        res.end(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x0" }));
      });
    });
  }

  const s1 = createMockServer("Geth/mock", false);
  const s2 = createMockServer("reth-bsc/mock", true);
  await Promise.all([
    new Promise((r) => s1.listen(0, "127.0.0.1", r)),
    new Promise((r) => s2.listen(0, "127.0.0.1", r)),
  ]);
  const url1 = `http://127.0.0.1:${s1.address().port}`;
  const url2 = `http://127.0.0.1:${s2.address().port}`;

  try {
    const mockVectors = [
      { id: "m1", alg: "mldsa65", precompile: "MLDSA65VERIFY", address: PRECOMPILES.mldsa65.address, category: "kat", input: "aa", expected: TRUE_32 },
      { id: "m2", alg: "mldsa65", precompile: "MLDSA65VERIFY", address: PRECOMPILES.mldsa65.address, category: "kat", input: "bb", expected: FALSE_32 },
    ];
    const report = await runSuite({
      vectors: mockVectors,
      rpcs: [url1],
      network: "mock",
      concurrency: 2,
      retries: 1,
      measureGas: false,
      probeMainnetStatus: false,
      probeClients: false,
      diffSecondaryRpc: url2,
      diffVectors: mockVectors,
    });
    assert.equal(report.summary.passed, 2);
    assert.equal(report.clientDifferential.agreements, 1);
    assert.equal(report.clientDifferential.divergencesCount, 1);
    assert.equal(report.clientDifferential.divergences[0].id, "m2");

    const md = formatMarkdownReport(report);
    assert.ok(md.includes("Live Multi-Client Differential"));
    assert.ok(md.includes("UTC+3"));
  } finally {
    s1.close();
    s2.close();
  }
});
