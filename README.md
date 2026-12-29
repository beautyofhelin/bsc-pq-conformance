# BSC Post-Quantum Conformance Lab (BEP-736)

A public, repeatable conformance suite, CLI runner, and interactive browser lab for BNB Smart Chain's post-quantum signature-verification precompiles introduced in **[BEP-736](https://github.com/bnb-chain/BEPs/blob/master/BEPs/BEP-736.md)** (Hooke upgrade):

- **`0x71` (`MLDSA65VERIFY`)** — FIPS 204 ML-DSA-65 · `1,952 B pk || 32 B msg || 3,309 B sig = 5,293 B` · **9,000 gas**
- **`0x72` (`SLHDSASHA2128SVERIFY`)** — FIPS 205 SLH-DSA-SHA2-128s · `32 B pk || 32 B msg || 7,856 B sig = 7,920 B` · **30,000 gas**

> *"Clients must agree on verification results, including malformed inputs. Architecture-specific optimizations must preserve the FIPS verification rules."* — BEP-736 §7

Right now `bnb-chain/bsc`'s `core/vm/contracts_pq_test.go` checks freshly generated random keys plus 4 malformed inputs. This repository adds **126 deterministic, cross-verified test vectors** in BSC's native `core/vm/testdata/precompiles/` JSON format, runs them live against Chapel testnet (and any custom RPC), and lets anyone inspect exact byte-level mutations or sign and verify their own post-quantum signatures in the browser.

## Latest Measured Results (29 December 2026)

| Target | Result | Details |
|---|---|---|
| **Live BSC Chapel Testnet** (`chainId 97`) | **126 / 126 PASS** | Block `#151,331,976`, RPC `data-seed-prebsc-1-s1.bnbchain.org:8545`, median latency 10 ms |
| **`bnb-chain/bsc` Go Reference (`core/vm`)** | **126 / 126 PASS** | Commit `51bc0a1` (Cloudflare CIRCL `v1.6.5`), verified exact 32-byte returns and exact `RequiredGas` (9,000 / 30,000) |
| **Dual Independent Spec Oracle** | **126 / 126 AGREE** | 0 disagreements between Node.js 24 `node:crypto` (OpenSSL FIPS 204/205) and `@noble/post-quantum` |
| **BSC Mainnet (`chainId 56`)** | **Not Activated** | Block `#142,206,208`: `eth_call` to `0x71` and `0x72` returns empty `0x` |

### Coverage Breakdown (126 Vectors)

| Precompile | Category | Vectors | Passed on Chapel |
|---|---|---:|---:|
| `0x71` ML-DSA-65 | Wycheproof valid (`ManySteps`, `BoundaryCondition`) | 48 | 48 / 48 |
| `0x71` ML-DSA-65 | Wycheproof invalid (`InvalidHintsEncoding`) | 5 | 5 / 5 |
| `0x71` ML-DSA-65 | Local deterministic KATs (test-only seeds) | 5 | 5 / 5 |
| `0x71` ML-DSA-65 | Length malformed (0 B, 1 B, boundaries, ±1 B, 7,920 B, 10 KB) | 9 | 9 / 9 |
| `0x71` ML-DSA-65 | Single bit-flips across `PK.rho`, `PK.t1`, `msg`, `c~`, `z`, `h` | 12 | 12 / 12 |
| `0x71` ML-DSA-65 | Adversarial encodings (hint overflow, non-monotonic hints, padding, `z` norm, non-empty context, wrong layout, all-0/0xFF, swapped key) | 10 | 10 / 10 |
| `0x72` SLH-DSA-SHA2-128s | Local deterministic KATs (3 test-only keypairs, diverse 32 B digests) | 8 | 8 / 8 |
| `0x72` SLH-DSA-SHA2-128s | Length malformed (0 B, 1 B, boundaries, ±1 B, 5,293 B, 12 KB) | 9 | 9 / 9 |
| `0x72` SLH-DSA-SHA2-128s | Single bit-flips across `PK.seed`, `PK.root`, `msg`, `R`, `FORS`, `HT` | 12 | 12 / 12 |
| `0x72` SLH-DSA-SHA2-128s | Adversarial (non-empty context, all-0/0xFF, wrong layout, swapped key, cross-alg pubkey, zeroed FORS/HT) | 8 | 8 / 8 |

### Note on Measured Gas (`eth_estimateGas`)

BEP-736 fixes precompile execution gas at **9,000** (`0x71`) and **30,000** (`0x72`), confirmed directly via `RequiredGas()` in `bnb-chain/bsc` and via empty-input `eth_estimateGas` on Chapel (`30,350` and `51,392`, matching `21,000 + precompileGas` within geth's estimation tolerance). On full-size direct transactions (`5,293 B` or `7,920 B`), **EIP-7623's calldata floor** (`21,000 + 10 × (zeroBytes + 4 × nonZeroBytes)`) dominates total transaction gas (~234k gas for ML-DSA-65, ~340k gas for SLH-DSA-SHA2-128s). Inside a smart contract `STATICCALL` where data is already in memory or amortized across a batch, only the fixed precompile gas applies.

## Quick Start

Requires **Node.js 24+** (for native `ml-dsa-65` and `slh-dsa-sha2-128s` in `node:crypto`).

```bash
npm install

# Run the full 126-vector suite live against BSC Chapel testnet
npm run run:chapel

# Point the CLI at any custom BSC / reth-bsc RPC endpoint
node src/cli.mjs --rpc http://127.0.0.1:8545 --alg all --out reports

# Regenerate the entire corpus from Wycheproof + deterministic test-only seeds
npm run generate:vectors

# Run unit tests
npm test
```

## Project Layout

- `vectors/mldsa65Verify.json` & `vectors/slhdsaSha2128sVerify.json` — Drop-in BSC `core/vm/testdata/precompiles/` JSON files (`Input`, `Expected`, `Gas`, `Name`, `NoBenchmark`).
- `vectors/corpus.json` — Full annotated corpus with categories, explanations, verifier agreement, and byte-level mutation metadata.
- `src/cli.mjs` & `src/runner.mjs` — Rate-limit-aware JSON-RPC conformance runner with retries, fallback RPC rotation, `eth_estimateGas` breakdown, and Mainnet activation probe.
- `web/` — Static browser lab (ready for GitHub Pages) featuring the Live Conformance Matrix, Byte-Level Inspector, and in-browser **Bring Your Own Signature** generator/verifier.
- `reports/` — Committed dated JSON and Markdown conformance reports from real Chapel runs.
- `docs/bsc-upstream-contribution-draft.md` — Draft contribution note (not submitted) proposing these JSON vector files for `bnb-chain/bsc`.

## Honest Limits

- **Public RPCs don't isolate client implementations:** Running against a public Chapel RPC tests whichever client sits behind that endpoint. To differential-test `bnb-chain/bsc` (geth) vs. `reth-bsc` separately, point `--rpc` (or the browser Custom RPC field) at each client directly.
- **Test-only keys:** All local KATs use deterministic, clearly labeled test-only seeds. Never reuse test keys for real funds.
- **Experimental:** Not audited and not affiliated with BNB Chain.

## Credits

- **BEP-736 authors** and the BNB Chain Hooke team for the specification and PQC tracker.
- **C2SP Wycheproof** for `mldsa_65_verify_test.json`.
- **`@noble/post-quantum`** (Paul Miller) for the independent pure-JS FIPS 204 / FIPS 205 verifier used for cross-checking and in-browser signing.
- **Cloudflare CIRCL** (used inside `bnb-chain/bsc`'s reference precompiles).
