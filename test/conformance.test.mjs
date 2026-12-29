import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import http from "node:http";
import { PRECOMPILES, TRUE_32, FALSE_32, calcIntrinsicGas, findRegion } from "../src/spec.mjs";
import { runSuite, formatMarkdownReport } from "../src/runner.mjs";

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");

test("BSC-native vector JSON files match core/vm/testdata/precompiles schema", () => {
  const mlPath = path.join(ROOT, "vectors", "mldsa65Verify.json");
  const slhPath = path.join(ROOT, "vectors", "slhdsaSha2128sVerify.json");
  const ml = JSON.parse(fs.readFileSync(mlPath, "utf8"));
  const slh = JSON.parse(fs.readFileSync(slhPath, "utf8"));

  assert.equal(ml.length, 89, "Expected 89 ML-DSA-65 vectors");
  assert.equal(slh.length, 37, "Expected 37 SLH-DSA-SHA2-128s vectors");

  for (const [list, expectedGas] of [[ml, 9000], [slh, 30000]]) {
    for (const v of list) {
      assert.equal(typeof v.Input, "string");
      assert.equal(v.Input.length % 2, 0);
      assert.ok(v.Expected === TRUE_32 || v.Expected === FALSE_32, "Expected must be 32-byte 0 or 1");
      assert.equal(v.Gas, expectedGas);
      assert.equal(typeof v.Name, "string");
      assert.ok(v.Name.length > 0);
      assert.equal(typeof v.NoBenchmark, "boolean");
    }
  }
});

test("Annotated corpus has 126 vectors, 0 verifier disagreements, and complete metadata", () => {
  const corpus = JSON.parse(fs.readFileSync(path.join(ROOT, "vectors", "corpus.json"), "utf8"));
  assert.equal(corpus.disagreements, 0);
  assert.equal(corpus.summary.total, 126);
  assert.equal(corpus.vectors.length, 126);

  const ids = new Set();
  for (const v of corpus.vectors) {
    assert.ok(!ids.has(v.id), "Duplicate vector id: " + v.id);
    ids.add(v.id);
    assert.equal(v.verifiers.agreed, true, "Verifiers must agree for " + v.id);
    assert.equal(v.verifiers.nodeCrypto, v.expectedBool);
    assert.equal(v.verifiers.noblePostQuantum, v.expectedBool);
    assert.equal(v.input.length / 2, v.inputBytesLen);
    assert.ok(v.why && v.why.length > 10);
  }
});

test("calcIntrinsicGas computes standard EVM intrinsic gas and EIP-7623 floor accurately", () => {
  const empty = calcIntrinsicGas("");
  assert.equal(empty.byteLen, 0);
  assert.equal(empty.intrinsicGas, 21000);
  assert.equal(empty.eip7623FloorGas, 21000);

  // 7,920 zero bytes: intrinsic = 21000 + 4*7920 = 52680; EIP-7623 floor = 21000 + 10*7920 = 100200
  const allZero = calcIntrinsicGas("00".repeat(7920));
  assert.equal(allZero.zeroBytes, 7920);
  assert.equal(allZero.nonZeroBytes, 0);
  assert.equal(allZero.intrinsicGas, 52680);
  assert.equal(allZero.eip7623FloorGas, 100200);

  // 2 non-zero bytes + 1 zero byte: tokens = 1 + 8 = 9 -> floor = 21090; intrinsic = 21000 + 4 + 32 = 21036
  const mixed = calcIntrinsicGas("aa00ff");
  assert.equal(mixed.zeroBytes, 1);
  assert.equal(mixed.nonZeroBytes, 2);
  assert.equal(mixed.intrinsicGas, 21036);
  assert.equal(mixed.eip7623FloorGas, 21090);
});

test("findRegion maps byte offsets to BEP-736 structural sections", () => {
  assert.equal(findRegion("mldsa65", 0).key, "pk_rho");
  assert.equal(findRegion("mldsa65", 1952).key, "msg");
  assert.equal(findRegion("mldsa65", 5292).key, "sig_h");
  assert.equal(findRegion("slhdsa", 16).key, "pk_root");
  assert.equal(findRegion("slhdsa", 32).key, "msg");
  assert.equal(findRegion("slhdsa", 7919).key, "sig_ht");
});

test("runner handles HTTP 429 retries, fallback RPCs, and detects mismatches", async () => {
  let hits = 0;
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      hits++;
      const payload = JSON.parse(body);
      if (hits === 1 && payload.method === "eth_call") {
        res.writeHead(429, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: { code: -32005, message: "rate limited" } }));
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      if (payload.method === "eth_chainId") {
        res.end(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x61" }));
      } else if (payload.method === "eth_blockNumber") {
        res.end(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x100" }));
      } else if (payload.method === "eth_call") {
        const data = payload.params[0].data;
        // Return 1 for "0xaa", 0 for "0xbb" (intentional mismatch on second mock vector)
        const ret = data === "0xaa" ? "0x" + TRUE_32 : "0x" + FALSE_32;
        res.end(JSON.stringify({ jsonrpc: "2.0", id: 1, result: ret }));
      } else {
        res.end(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x7530" }));
      }
    });
  });

  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  const url = `http://127.0.0.1:${port}`;

  try {
    const mockVectors = [
      {
        id: "mock-pass",
        alg: "mldsa65",
        precompile: PRECOMPILES.mldsa65.name,
        address: PRECOMPILES.mldsa65.address,
        category: "local-kat-valid",
        name: "mock passing vector",
        input: "aa",
        expected: TRUE_32,
      },
      {
        id: "mock-fail",
        alg: "mldsa65",
        precompile: PRECOMPILES.mldsa65.name,
        address: PRECOMPILES.mldsa65.address,
        category: "local-kat-valid",
        name: "mock mismatch vector",
        input: "bb",
        expected: TRUE_32,
      },
    ];

    const report = await runSuite({
      vectors: mockVectors,
      rpcs: [url],
      network: "mock",
      concurrency: 1,
      retries: 2,
      measureGas: false,
      probeMainnetStatus: false,
    });

    assert.equal(report.chainId, 97);
    assert.equal(report.blockNumber, 256);
    assert.equal(report.summary.total, 2);
    assert.equal(report.summary.passed, 1);
    assert.equal(report.summary.failed, 1);
    assert.equal(report.failures[0].id, "mock-fail");

    const md = formatMarkdownReport(report);
    assert.ok(md.includes("1 / 2 passed"));
    assert.ok(md.includes("mock-fail"));
  } finally {
    server.close();
  }
});

test("committed latest Chapel report exists and matches 126/126", () => {
  const report = JSON.parse(fs.readFileSync(path.join(ROOT, "reports", "latest.json"), "utf8"));
  assert.equal(report.summary.total, 126);
  assert.equal(report.summary.passed, 126);
  assert.equal(report.summary.failed, 0);
  assert.equal(report.chainId, 97);
  assert.equal(report.mainnetStatus.activated, false);
});
