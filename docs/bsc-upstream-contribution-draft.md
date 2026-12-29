# DRAFT — Upstream Contribution to `bnb-chain/bsc` (Not Submitted)

> **Status:** Local draft only. Review before opening an issue or PR on `bnb-chain/bsc`.

## Proposed PR / Issue Title

`core/vm: expand BEP-736 ML-DSA-65 & SLH-DSA-SHA2-128s precompile conformance vectors`

## Summary

BEP-736 §7 states:

> *"Clients must agree on verification results, including malformed inputs. Architecture-specific optimizations must preserve the FIPS verification rules."*

Right now `core/vm/contracts_pq_test.go` verifies freshly generated random keypairs plus a small set of malformed inputs. To make cross-client regression testing deterministic across `bnb-chain/bsc` (Geth/CIRCL) and `reth-bsc` (Rust), we built a **2,363-vector conformance suite** and exported ready-to-drop BSC-format JSON fixtures (`Input` / `Expected` / `Gas` / `Name` / `NoBenchmark`):

1. **`vectors/mldsa65Verify.json` (463 curated + strided vectors; 1,263 in full corpus):**
   - All 53 exact-fit cases from C2SP Wycheproof `mldsa_65_verify_test.json` (48 valid + 5 invalid `InvalidHintsEncoding`) plus 114 adapted Wycheproof invalid cases (`InfinityNormViolation`, `ZeroPublicKey`, `InvalidHintsEncoding`, `ModifiedSignature`).
   - 15 deterministic local KATs across 5 independent test-only keypairs.
   - 20 strict length-malformed inputs (0 B to 10,000 B, including `±1`/`±2` boundaries and 7,920 B cross-algorithm payload).
   - 61 structure-targeted mutations: `c~` mutations, crafted 20-bit `Sig.z` norm boundary violations (`±(γ1−β)` across all 5 polynomials), `Sig.h` hint encoding violations (overflow `> ω`, non-monotonic cumulative counts, unsorted/duplicate indices, non-zero unused padding), and `PK.rho`/`PK.t1`/context/layout adversarial cases.
   - 1,000-position systematic single-bit-flip sweep across the full 5,293 B layout (200 strided in default BSC JSON; full 1,000 available with `--bsc-full`).

2. **`vectors/slhdsaSha2128sVerify.json` (300 curated + strided vectors; 1,100 in full corpus):**
   - 15 deterministic local KATs across 5 independent test-only keypairs.
   - 19 strict length-malformed inputs (0 B to 12,000 B, exact `SIG_FORS` / `SIG_HT` boundaries, and 5,293 B ML-DSA payload).
   - 66 structure-targeted mutations covering `PK.seed`, `PK.root`, randomizer `R`, **all 14 FORS trees** (secret leaf + auth path per tree), **all 7 Hypertree layers** (`WOTS+` chain + `XMSS` auth path per layer), and adversarial swaps / non-empty context.
   - 1,000-position systematic single-bit-flip sweep across the full 7,920 B layout (200 strided in default BSC JSON; full 1,000 available with `--bsc-full`).

## Verification Done Beforehand (29 December 2026)

- **Dual Spec Oracles:** All 2,363 vectors cross-verified with Node.js 24 `node:crypto` (OpenSSL FIPS 204/205) and `@noble/post-quantum` (**0 disagreements**).
- **`bnb-chain/bsc` Go Reference (`core/vm`, commit `51bc0a1`):** **2,363 / 2,363 PASS** in 0.56s, verifying exact 32-byte returns and exact `RequiredGas` (9,000 / 30,000).
- **Live Chapel Multi-Client Differential (block `#151,335,085`, `chainId 97`):**
  - `Geth/v1.8.3-53be7110-20261217/linux-amd64/go1.26.12`: **2,363 / 2,363 PASS**.
  - `reth-bsc/v1.0.1-287abd0/linux` (PublicNode): **2,363 / 2,363 PASS & AGREE** (**0 divergences** vs Geth).
- **Exact Gas Binary Search (both Geth & reth-bsc):** Confirmed exact `9,000` (`0x71`) and `30,000` (`0x72`) fixed precompile gas on empty and short malformed inputs (returning 32-byte `0` without reverting), and exact EIP-7623 calldata floor on direct full-size calls.
