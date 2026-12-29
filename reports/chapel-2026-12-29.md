# BSC Post-Quantum Conformance Report (BEP-736)

- **Run date (UTC):** 2026-12-29T16:16:24.465Z
- **Network:** chapel (chainId 97)
- **Block number:** 151,331,976
- **Primary RPC:** https://data-seed-prebsc-1-s1.bnbchain.org:8545
- **Overall:** **126 / 126 passed** (0 failed)
- **RPC latency:** median 10 ms, p95 30 ms (min 7 ms, max 77 ms)

## Results by Category

| Precompile | Category | Passed | Total | Status |
|---|---|---:|---:|---|
| 0x71 ML-DSA-65 | wycheproof-invalid | 5 | 5 | PASS |
| 0x71 ML-DSA-65 | wycheproof-valid | 48 | 48 | PASS |
| 0x71 ML-DSA-65 | local-kat-valid | 5 | 5 | PASS |
| 0x71 ML-DSA-65 | length-malformed | 9 | 9 | PASS |
| 0x71 ML-DSA-65 | bitflip-mutation | 12 | 12 | PASS |
| 0x71 ML-DSA-65 | encoding-adversarial | 10 | 10 | PASS |
| 0x72 SLH-DSA-SHA2-128s | local-kat-valid | 8 | 8 | PASS |
| 0x72 SLH-DSA-SHA2-128s | length-malformed | 9 | 9 | PASS |
| 0x72 SLH-DSA-SHA2-128s | bitflip-mutation | 12 | 12 | PASS |
| 0x72 SLH-DSA-SHA2-128s | encoding-adversarial | 8 | 8 | PASS |

## Gas Verification (eth_estimateGas)

Direct-tx gas follows `max(21,000 + 4*zero + 16*nonZero + specFixedGas, EIP-7623 floor)`. On full-size direct calls, EIP-7623 calldata floor dominates; inside contracts (STATICCALL), the precompile itself charges the exact BEP-736 fixed gas (9,000 / 30,000).

| Vector | Precompile | Input (B) | Spec Precompile Gas | EIP-7623 Floor | Expected Tx Gas | eth_estimateGas |
|---|---|---:|---:|---:|---:|---:|
| mldsa65-kat-std | MLDSA65VERIFY | 5,293 | 9,000 | 231,640 | 231,640 | 234,646 |
| mldsa65-len-empty | MLDSA65VERIFY | 0 | 9,000 | 21,000 | 30,000 | 30,350 |
| mldsa65-len-minus-1 | MLDSA65VERIFY | 5,292 | 9,000 | 231,600 | 231,600 | 234,605 |
| mldsa65-flip-msg-start | MLDSA65VERIFY | 5,293 | 9,000 | 231,640 | 231,640 | 234,646 |
| mldsa65-adv-hint-overflow-56 | MLDSA65VERIFY | 5,293 | 9,000 | 231,640 | 231,640 | 234,646 |
| slhdsa-kat-std-1 | SLHDSASHA2128SVERIFY | 7,920 | 30,000 | 336,900 | 336,900 | 340,741 |
| slhdsa-len-empty | SLHDSASHA2128SVERIFY | 0 | 30,000 | 21,000 | 51,000 | 51,392 |
| slhdsa-len-minus-1 | SLHDSASHA2128SVERIFY | 7,919 | 30,000 | 336,860 | 336,860 | 340,701 |
| slhdsa-flip-msg-start | SLHDSASHA2128SVERIFY | 7,920 | 30,000 | 336,900 | 336,900 | 340,741 |
| slhdsa-adv-all-zero | SLHDSASHA2128SVERIFY | 7,920 | 30,000 | 100,200 | 100,200 | 101,180 |

## BSC Mainnet Status

- **Block:** 142,206,208 (chainId 56)
- **0x71 return:** `0x`
- **0x72 return:** `0x`
- **Status:** Not activated on BSC Mainnet as of this run: eth_call to 0x71 and 0x72 returns empty 0x.
