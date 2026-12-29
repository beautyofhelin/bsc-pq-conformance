# BSC Post-Quantum Conformance Lab (BEP-736)

**Live lab:** https://beautyofhelin.github.io/bsc-pq-conformance/ — run the vectors against Chapel right from your browser.

An independent, repeatable conformance suite, CLI runner, and interactive browser atlas for BNB Smart Chain's post-quantum signature-verification precompiles introduced in **[BEP-736](https://github.com/bnb-chain/BEPs/blob/master/BEPs/BEP-736.md)** (Hooke upgrade):

- **`0x71` (`MLDSA65VERIFY`)** — FIPS 204 ML-DSA-65 · `1,952 B pk || 32 B msg || 3,309 B sig = 5,293 B` · **9,000 gas**
- **`0x72` (`SLHDSASHA2128SVERIFY`)** — FIPS 205 SLH-DSA-SHA2-128s · `32 B pk || 32 B msg || 7,856 B sig = 7,920 B` · **30,000 gas**

> *"Clients must agree on verification results, including malformed inputs. Architecture-specific optimizations must preserve the FIPS verification rules."* — BEP-736 §7

Right now `bnb-chain/bsc`'s `core/vm/contracts_pq_test.go` checks freshly generated random keys plus a handful of malformed inputs. This repository builds **2,363 deterministic, structure-aware test vectors** (1,263 ML-DSA-65 + 1,100 SLH-DSA-SHA2-128s), exports BSC's native `core/vm/testdata/precompiles/` JSON format, runs live multi-client differential checks against Chapel testnet (**Geth** vs **reth-bsc**), binary-searches exact precompile gas down to the single gas unit, and visualizes every tested byte on a live **Signature Anatomy Coverage Map** in the browser.

## Latest Verified Results (29 December 2026, 19:40 UTC+3)

| Target | Result | Details |
|---|---|---|
| **Live Chapel — Geth (Go)** (`chainId 97`) | **2,363 / 2,363 PASS** | Block `#151,335,085`, `Geth/v1.8.3-53be7110-20261217/linux-amd64/go1.26.12`, median 12 ms |
| **Live Chapel — reth-bsc (Rust)** (`chainId 97`) | **2,363 / 2,363 AGREE** | PublicNode `reth-bsc/v1.0.1-287abd0/linux`, **0 divergences** vs Geth across all 2,363 vectors |
| **`bnb-chain/bsc` Go Reference (`core/vm`)** | **2,363 / 2,363 PASS** | Commit `51bc0a1`, verified exact 32-byte returns and exact `RequiredGas` (9,000 / 30,000) in 0.56s |
| **Dual Independent Spec Oracles** | **2,363 / 2,363 AGREE** | **0 disagreements** between Node.js 24 `node:crypto` (OpenSSL FIPS 204/205) and `@noble/post-quantum` |
| **BSC Mainnet (`chainId 56`)** | **Not Activated** | Block `#142,209,330`: `eth_call` to `0x71` and `0x72` returns empty `0x` |

## Corpus Breakdown (2,363 Vectors)

| Precompile | Category | Vectors | Chapel Geth | Chapel reth-bsc |
|---|---|---:|---:|---:|
| `0x71` ML-DSA-65 | Wycheproof exact-fit valid (`ManySteps`, `BoundaryCondition`) | 48 | 48 / 48 | 48 / 48 |
| `0x71` ML-DSA-65 | Wycheproof exact-fit invalid (`InvalidHintsEncoding`) | 5 | 5 / 5 | 5 / 5 |
| `0x71` ML-DSA-65 | Wycheproof adapted invalid (`InfinityNormViolation`, `ZeroPublicKey`, `InvalidHintsEncoding`, `ModifiedSignature`) | 114 | 114 / 114 | 114 / 114 |
| `0x71` ML-DSA-65 | Local deterministic KATs (5 independent keypairs × 3 digests) | 15 | 15 / 15 | 15 / 15 |
| `0x71` ML-DSA-65 | Length malformed (0 B through 10,000 B, ±1/±2 boundaries) | 20 | 20 / 20 | 20 / 20 |
| `0x71` ML-DSA-65 | Structure: challenge `c~` mutations | 6 | 6 / 6 | 6 / 6 |
| `0x71` ML-DSA-65 | Structure: crafted 20-bit `Sig.z` norm bounds (`±(γ1−β)`, extremes, all 5 polys) | 21 | 21 / 21 | 21 / 21 |
| `0x71` ML-DSA-65 | Structure: `Sig.h` hint malformations (overflow `> ω`, non-monotonic, unsorted, duplicate, non-zero padding) | 22 | 22 / 22 | 22 / 22 |
| `0x71` ML-DSA-65 | Adversarial (`PK.rho`/`PK.t1` zero/0xFF, swapped keys/components, non-empty context, wrong layout) | 12 | 12 / 12 | 12 / 12 |
| `0x71` ML-DSA-65 | Systematic single-bit-flip sweep across entire 5,293 B anatomy | 1,000 | 1,000 / 1,000 | 1,000 / 1,000 |
| `0x72` SLH-DSA-SHA2-128s | Local deterministic KATs (5 independent keypairs × 3 digests) | 15 | 15 / 15 | 15 / 15 |
| `0x72` SLH-DSA-SHA2-128s | Length malformed (0 B through 12,000 B, exact section & ±1/±2 boundaries) | 19 | 19 / 19 | 19 / 19 |
| `0x72` SLH-DSA-SHA2-128s | Structure: `PK.seed`, `PK.root`, and randomizer `Sig.R` mutations | 9 | 9 / 9 | 9 / 9 |
| `0x72` SLH-DSA-SHA2-128s | Structure: all 14 FORS trees (`sk` leaf + 12-level auth path per tree) | 28 | 28 / 28 | 28 / 28 |
| `0x72` SLH-DSA-SHA2-128s | Structure: all 7 Hypertree layers (`WOTS+` chain + 9-level `XMSS` auth per layer) | 14 | 14 / 14 | 14 / 14 |
| `0x72` SLH-DSA-SHA2-128s | Adversarial (zeroed/swapped FORS & HT, non-empty context, cross-alg key, wrong layout) | 15 | 15 / 15 | 15 / 15 |
| `0x72` SLH-DSA-SHA2-128s | Systematic single-bit-flip sweep across entire 7,920 B anatomy | 1,000 | 1,000 / 1,000 | 1,000 / 1,000 |

## Exact Gas & Malformed-Input Findings

Using binary search over `eth_call` with explicit `gas` limits on both live Chapel **Geth** and **reth-bsc**:

| Probe | Exact Min Gas | Tx Intrinsic | EIP-7623 Floor | Observed Precompile Gas | BEP-736 Spec | Return |
|---|---:|---:|---:|---:|---:|---|
| `0x71` empty (0 B) | **30,000** | 21,000 | 21,000 | **9,000** | 9,000 | 32B `0` |
| `0x71` malformed (100 B `0xab`) | **31,600** | 22,600 | 25,000 | **9,000** | 9,000 | 32B `0` |
| `0x71` valid (5,293 B) | **230,800** | 104,920 | 230,800 | floor-dominated | 9,000 | 32B `1` |
| `0x72` empty (0 B) | **51,000** | 21,000 | 21,000 | **30,000** | 30,000 | 32B `0` |
| `0x72` malformed (100 B `0xab`) | **52,600** | 22,600 | 25,000 | **30,000** | 30,000 | 32B `0` |
| `0x72` valid (7,920 B) | **336,900** | 147,360 | 336,900 | floor-dominated | 30,000 | 32B `1` |

- **Malformed lengths:** Both precompiles return 32-byte `0` without reverting and still charge the full fixed precompile gas (`9,000` / `30,000`), matching BEP-736 §4.3–4.4. Supplying 1 gas less (`29,999` / `50,999` on empty input) triggers standard EVM out-of-gas on both Geth and reth-bsc.
- **Direct transactions vs `STATICCALL`:** Direct full-size transactions hit EIP-7623's calldata floor (`21,000 + 10 × (zero + 4 × nonZero)`). Inside a smart contract `STATICCALL`, only the fixed `9,000` / `30,000` precompile gas applies.

## Quick Start

Requires **Node.js 24+** (for native `ml-dsa-65` and `slh-dsa-sha2-128s` in `node:crypto`).

```bash
npm install

# Run unit tests
npm test

# Run all 2,363 vectors live against Chapel (Geth primary + reth-bsc differential)
node src/cli.mjs --network chapel --concurrency 8 --diff-all --out reports

# Regenerate the 2,363-vector corpus & BSC-format JSONs (add --bsc-full to export all 2,363 into BSC JSON)
npm run generate:vectors

# Serve the static browser lab locally
npx serve web
```

## Honest Limits

- Experimental, independent conformance tooling; **not affiliated with BNB Chain**.
- Tests the live Chapel testnet RPCs (Geth + reth-bsc) and the `bnb-chain/bsc` Go `core/vm` reference. Mainnet is not yet activated for BEP-736 as of 29 December 2026.
- Not a formal cryptographic audit of the underlying CIRCL, OpenSSL, or Rust precompile libraries.
- All local KAT keypairs are derived from deterministic test-only seeds (`bsc-pq-conformance-test-only:*`) — never use them for real funds.

## Credits & References

- [BEP-736: Post-Quantum Signature Verification Precompiles](https://github.com/bnb-chain/BEPs/blob/master/BEPs/BEP-736.md)
- [NIST FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final) and [NIST FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final)
- [C2SP Project Wycheproof](https://github.com/C2SP/wycheproof) (`mldsa_65_verify_test.json`)
- [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum) and Node.js 24 OpenSSL `node:crypto`

## License

MIT
