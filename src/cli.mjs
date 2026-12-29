#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { CHAPEL_RPCS, MAINNET_RPCS, expandCorpus } from "./spec.mjs";
import { runSuite, formatMarkdownReport } from "./runner.mjs";

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");

function printHelp() {
  console.log(`Usage: node src/cli.mjs [options]

Runs the BEP-736 vectors against a BSC RPC endpoint with eth_call.

  --network <chapel|mainnet>  Network preset (default: chapel)
  --rpc <url>                 Use this RPC instead of the preset
  --diff-rpc <url>            Also run against a second RPC and compare results
  --diff-all                  Compare the full corpus, not only the curated subset
  --curated                   Run only the curated subset (239 vectors)
  --no-probe-clients          Skip the web3_clientVersion probe
  --concurrency <n>           Parallel calls (default: 6)
  --out <dir>                 Write JSON and Markdown reports to this folder
  -h, --help                  Show this help`);
}

function parseArgs(argv) {
  const args = {
    network: "chapel",
    rpc: null,
    diffRpc: null,
    diffAll: false,
    curatedOnly: false,
    probeClients: true,
    concurrency: 6,
    out: null,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--network") args.network = argv[++i];
    else if (a === "--rpc") args.rpc = argv[++i];
    else if (a === "--diff-rpc") args.diffRpc = argv[++i];
    else if (a === "--diff-all") args.diffAll = true;
    else if (a === "--curated") args.curatedOnly = true;
    else if (a === "--no-probe-clients") args.probeClients = false;
    else if (a === "--concurrency") args.concurrency = parseInt(argv[++i], 10);
    else if (a === "--out") args.out = argv[++i];
    else if (a === "--help" || a === "-h") { printHelp(); process.exit(0); }
    else { console.error(`Unknown option: ${a}\n`); printHelp(); process.exit(2); }
  }
  return args;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const corpusPath = path.join(ROOT, "vectors", "corpus.json");
  const corpus = JSON.parse(fs.readFileSync(corpusPath, "utf8"));
  let vectors = expandCorpus(corpus);
  if (args.curatedOnly) {
    vectors = vectors.filter((v) => v.curated);
  }

  const rpcs = args.rpc
    ? [args.rpc]
    : args.network === "mainnet"
      ? MAINNET_RPCS
      : CHAPEL_RPCS.slice(0, 3); // BNB Chain official Geth seeds as primary

  const diffSecondaryRpc =
    args.diffRpc !== null
      ? args.diffRpc
      : args.network === "chapel" && !args.rpc
        ? "https://bsc-testnet-rpc.publicnode.com"
        : null;

  const diffVectors = diffSecondaryRpc
    ? args.diffAll
      ? vectors
      : vectors.filter((v) => v.curated)
    : null;

  console.log(`Running ${vectors.length} BEP-736 vectors against ${args.network} (${rpcs[0]})...`);
  if (diffSecondaryRpc) {
    console.log(`Multi-client differential enabled: ${diffVectors.length} vectors against ${diffSecondaryRpc}`);
  }

  const report = await runSuite({
    vectors,
    rpcs,
    network: args.network,
    concurrency: args.concurrency,
    retries: 5,
    measureGas: true,
    probeMainnetStatus: args.network === "chapel",
    probeClients: args.probeClients && args.network === "chapel",
    diffSecondaryRpc,
    diffVectors,
    onProgress(done, total, last) {
      if (done % 250 === 0 || done === total || !last.pass) {
        const mark = last.pass ? "PASS" : "FAIL";
        console.log(`  [primary ${done}/${total}] ${mark} ${last.id} (${last.latencyMs ?? "-"} ms)`);
      }
    },
    onDiffProgress(done, total, last) {
      if (done % 100 === 0 || done === total || !last.pass) {
        const mark = last.pass ? "PASS" : "FAIL";
        console.log(`  [reth-bsc ${done}/${total}] ${mark} ${last.id} (${last.latencyMs ?? "-"} ms)`);
      }
    },
  });

  console.log(`\nPrimary Summary: ${report.summary.passed}/${report.summary.total} PASS (block #${report.blockNumber}, chainId ${report.chainId}, client ${report.primaryClientVersion})`);
  if (report.clientDifferential) {
    const cd = report.clientDifferential;
    console.log(`Differential (${cd.secondaryClient.clientVersion}): ${cd.agreements}/${cd.tested} agree, ${cd.divergencesCount} divergences`);
  }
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

    const webDataDir = path.join(ROOT, "web", "data");
    fs.mkdirSync(webDataDir, { recursive: true });
    fs.writeFileSync(path.join(webDataDir, "latest-report.json"), JSON.stringify(report));

    console.log(`Reports written to ${outDir}/ and web/data/latest-report.json`);
  }

  if (report.summary.failed > 0 || (report.clientDifferential && report.clientDifferential.divergencesCount > 0)) {
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
