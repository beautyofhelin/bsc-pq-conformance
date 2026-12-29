#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { CHAPEL_RPCS, MAINNET_RPCS } from "./spec.mjs";
import { runSuite, formatMarkdownReport } from "./runner.mjs";

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");

function parseArgs(argv) {
  const args = {
    network: "chapel",
    rpc: null,
    alg: "all",
    concurrency: 4,
    retries: 4,
    out: null,
    measureGas: true,
    probeMainnet: true,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--network" && argv[i + 1]) args.network = argv[++i];
    else if (a === "--rpc" && argv[i + 1]) args.rpc = argv[++i];
    else if (a === "--alg" && argv[i + 1]) args.alg = argv[++i];
    else if (a === "--concurrency" && argv[i + 1]) args.concurrency = Math.max(1, parseInt(argv[++i], 10) || 4);
    else if (a === "--retries" && argv[i + 1]) args.retries = Math.max(0, parseInt(argv[++i], 10) || 4);
    else if (a === "--out" && argv[i + 1]) args.out = argv[++i];
    else if (a === "--no-gas") args.measureGas = false;
    else if (a === "--no-mainnet-probe") args.probeMainnet = false;
    else if (a === "--help" || a === "-h") {
      console.log(`Usage: bsc-pq-conformance [options]
  --network <chapel|mainnet>   Target network (default: chapel)
  --rpc <url>                  Custom JSON-RPC endpoint URL
  --alg <all|mldsa65|slhdsa>   Filter by precompile (default: all)
  --concurrency <n>            Max parallel eth_call requests (default: 4)
  --retries <n>                Retry attempts per call (default: 4)
  --out <dir>                  Write dated JSON & Markdown reports to <dir>
  --no-gas                     Skip eth_estimateGas sampling
  --no-mainnet-probe           Skip BSC Mainnet activation status check`);
      process.exit(0);
    }
  }
  return args;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const corpusPath = path.join(ROOT, "vectors", "corpus.json");
  if (!fs.existsSync(corpusPath)) {
    console.error("Missing vectors/corpus.json. Run: npm run generate:vectors");
    process.exit(1);
  }
  const corpus = JSON.parse(fs.readFileSync(corpusPath, "utf8"));
  let vectors = corpus.vectors;
  if (args.alg !== "all") {
    vectors = vectors.filter((v) => v.alg === args.alg);
  }

  const rpcs = args.rpc
    ? [args.rpc]
    : args.network === "mainnet"
      ? MAINNET_RPCS
      : CHAPEL_RPCS;

  console.log(`Running ${vectors.length} BEP-736 conformance vectors against ${args.network} (${rpcs[0]})...`);

  const report = await runSuite({
    vectors,
    rpcs,
    network: args.network,
    concurrency: args.concurrency,
    retries: args.retries,
    measureGas: args.measureGas,
    probeMainnetStatus: args.probeMainnet,
    onProgress(done, total, last) {
      if (done % 25 === 0 || done === total || !last.pass) {
        const mark = last.pass ? "PASS" : "FAIL";
        console.log(`  [${done}/${total}] ${mark} ${last.id} (${last.latencyMs ?? "-"} ms)`);
      }
    },
  });

  console.log(`\nSummary: ${report.summary.passed}/${report.summary.total} passed (block #${report.blockNumber}, chainId ${report.chainId})`);
  if (report.mainnetStatus && !report.mainnetStatus.error) {
    console.log(`Mainnet status (block #${report.mainnetStatus.blockNumber}): ${report.mainnetStatus.note}`);
  }

  if (args.out) {
    const outDir = path.resolve(ROOT, args.out);
    fs.mkdirSync(outDir, { recursive: true });
    const dateStr = report.finishedAt.slice(0, 10);
    const md = formatMarkdownReport(report);

    fs.writeFileSync(path.join(outDir, `${args.network}-${dateStr}.json`), JSON.stringify(report, null, 2) + "\n");
    fs.writeFileSync(path.join(outDir, `${args.network}-${dateStr}.md`), md);
    fs.writeFileSync(path.join(outDir, "latest.json"), JSON.stringify(report, null, 2) + "\n");
    fs.writeFileSync(path.join(outDir, "latest.md"), md);

    // Also mirror latest report to web/data/latest-report.json for the static browser lab
    const webDataDir = path.join(ROOT, "web", "data");
    fs.mkdirSync(webDataDir, { recursive: true });
    fs.writeFileSync(path.join(webDataDir, "latest-report.json"), JSON.stringify(report));

    console.log(`Reports written to ${outDir}/`);
  }

  if (report.summary.failed > 0) {
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
