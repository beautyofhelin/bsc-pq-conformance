# [DRAFT — NOT SUBMITTED] Upstream Contribution Note for `bnb-chain/bsc`

> **Status:** Draft only. Not submitted to `bnb-chain/bsc`.

## Proposed PR Title
`core/vm: add deterministic BEP-736 post-quantum precompile test vectors (0x71, 0x72)`

## Motivation

BEP-736 §7 (*Security Considerations*) notes:

> *"Clients must agree on verification results, including malformed inputs. Architecture-specific optimizations must preserve the FIPS verification rules."*

Currently `core/vm/contracts_pq_test.go` tests `MLDSA65VERIFY` (`0x71`) and `SLHDSASHA2128SVERIFY` (`0x72`) with randomly generated keypairs and 4 malformed inputs (nil, -1 byte, +1 byte, flipped message bit). Adding static JSON test vectors in `core/vm/testdata/precompiles/` — matching the exact format already used by `p256Verify.json` (`Input`, `Expected`, `Gas`, `Name`, `NoBenchmark`) — gives `bsc`, `reth-bsc`, and future client implementations a shared, deterministic regression suite covering:

1. **`core/vm/testdata/precompiles/mldsa65Verify.json` (89 vectors):**
   - All 53 exact-fit cases from C2SP Wycheproof `mldsa_65_verify_test.json` (48 valid `ManySteps` / `BoundaryCondition` + 5 invalid `InvalidHintsEncoding`).
   - 5 deterministic local KATs (standard digest, all-zero message, all-0xFF message, alternating bits, ERC-4337 style digest).
   - 9 strict length-malformed inputs (0 B, 1 B, 1,952 B, 1,984 B, 5,292 B, 5,294 B trailing 0x00/0xFF, 7,920 B, 10,000 B).
   - 12 surgical single-bit flips spanning `PK.rho`, `PK.t1`, `Message`, `Sig.c~`, `Sig.z`, and `Sig.h`.
   - 10 adversarial encodings (hint count 56 and 255, non-monotonic cumulative hint counts, non-zero unused hint padding, saturated `Sig.z`, valid signature with non-empty context, all-zero/all-0xFF 5,293 B payloads, `pk||sig||msg` wrong layout order, swapped public key).

2. **`core/vm/testdata/precompiles/slhdsaSha2128sVerify.json` (37 vectors):**
   - 8 deterministic local KATs across 3 test-only keypairs and diverse 32-byte digests.
   - 9 strict length-malformed inputs (0 B, 1 B, 32 B, 64 B, 7,919 B, 7,921 B trailing 0x00/0xFF, 5,293 B ML-DSA payload, 12,000 B).
   - 12 surgical single-bit flips spanning `PK.seed`, `PK.root`, `Message`, `Sig.R`, `Sig.FORS`, and `Sig.HT`.
   - 8 adversarial cases (valid signature with non-empty context, all-zero/all-0xFF 7,920 B payloads, wrong layout order, swapped public key, ML-DSA `rho` seed substituted as SLH-DSA pubkey, zeroed FORS, zeroed Hypertree).

## Verification Done Beforehand

- Every vector's expected result was independently cross-checked with **Node.js 24 `node:crypto` (OpenSSL)** and **`@noble/post-quantum`** (0 disagreements).
- All 126 vectors pass against **`bnb-chain/bsc` `core/vm`** (commit `51bc0a1`, `go test -v ./core/vm`, verifying both exact 32-byte output and exact `RequiredGas` = 9,000 / 30,000).
- All 126 vectors pass against live **Chapel testnet** (block `#151,331,976`, `chainId 97`).
