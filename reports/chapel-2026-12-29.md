# BSC BEP-736 Conformance Report — CHAPEL

- **Date (UTC+3):** 29/12/2026, 19:40:58 UTC+3 (2026-12-29T16:40:58.487Z)
- **Chain ID:** 97
- **Block Number:** #151,335,085
- **Primary RPC:** https://data-seed-prebsc-1-s1.bnbchain.org:8545
- **Primary Client:** `Geth/v1.8.3-53be7110-20261217/linux-amd64/go1.26.12`
- **Result:** **2363 / 2363 PASS** (0 failed)
- **Latency:** median 12 ms, p95 27 ms

## Results by Category

| Algorithm | Category | Passed | Total |
|---|---|---:|---:|
| mldsa65 | wycheproof-invalid-adapted | 114 | 114 |
| mldsa65 | wycheproof-invalid | 5 | 5 |
| mldsa65 | wycheproof-valid | 48 | 48 |
| mldsa65 | local-kat-valid | 15 | 15 |
| mldsa65 | length-malformed | 20 | 20 |
| mldsa65 | structure-ctilde | 6 | 6 |
| mldsa65 | structure-z-norm | 21 | 21 |
| mldsa65 | structure-hints | 22 | 22 |
| mldsa65 | adversarial | 12 | 12 |
| mldsa65 | bitflip-sweep | 1000 | 1000 |
| slhdsa | local-kat-valid | 15 | 15 |
| slhdsa | length-malformed | 19 | 19 |
| slhdsa | structure-pk-r | 9 | 9 |
| slhdsa | structure-fors | 28 | 28 |
| slhdsa | structure-ht | 14 | 14 |
| slhdsa | adversarial | 15 | 15 |
| slhdsa | bitflip-sweep | 1000 | 1000 |

## Exact Gas Verification (Binary Search via `eth_call`)

| Probe | Exact Min Gas | Intrinsic Gas | EIP-7623 Floor | Observed Precompile Gas | Spec Gas | Return |
|---|---:|---:|---:|---:|---:|---|
| 0x71 empty (0 B) | 30,000 | 21,000 | 21,000 | 9,000 | 9,000 | 32B `0` |
| 0x71 malformed (100 B) | 31,600 | 22,600 | 25,000 | 9,000 | 9,000 | 32B `0` |
| 0x71 valid (5,293 B) | 230,800 | 104,920 | 230,800 | floor-dominated | 9,000 | 32B `1` |
| 0x71 invalid (5,293 B) | 231,610 | 105,244 | 231,610 | floor-dominated | 9,000 | 32B `0` |
| 0x72 empty (0 B) | 51,000 | 21,000 | 21,000 | 30,000 | 30,000 | 32B `0` |
| 0x72 malformed (100 B) | 52,600 | 22,600 | 25,000 | 30,000 | 30,000 | 32B `0` |
| 0x72 valid (7,920 B) | 336,900 | 147,360 | 336,900 | floor-dominated | 30,000 | 32B `1` |
| 0x72 invalid (7,920 B) | 336,420 | 147,168 | 336,420 | floor-dominated | 30,000 | 32B `0` |

## Live Multi-Client Differential (Geth vs reth-bsc)

- **Primary:** `Geth/v1.8.3-53be7110-20261217/linux-amd64/go1.26.12` (https://data-seed-prebsc-1-s1.bnbchain.org:8545)
- **Secondary:** `reth-bsc/v1.0.1-287abd0/linux` (https://bsc-testnet-rpc.publicnode.com, block #151,335,100)
- **Tested:** 2363 vectors · **Agreements:** 2363/2363 · **Divergences:** 0

## Public Chapel RPC Client Versions

| Endpoint | Client Version | Block | Status |
|---|---|---:|---|
| BNB Chain Seed 1 (Geth) | `Geth/v1.8.3-53be7110-20261217/linux-amd64/go1.26.12` | 151,335,099 | Reachable |
| BNB Chain Seed 2 (Geth) | `Geth/v1.8.3-53be7110-20261217/linux-amd64/go1.26.12` | 151,335,099 | Reachable |
| PublicNode (reth-bsc) | `reth-bsc/v1.0.1-287abd0/linux` | 151,335,099 | Reachable |
| dRPC Public | `Geth/v10.0.0/drpc` | 151,335,099 | Reachable |
| Thirdweb Public | `thirdweb/1.0` | 151,335,100 | Reachable |

## BSC Mainnet Activation Probe

- Block #142,209,330 (chainId 56): Not activated on BSC Mainnet as of this run: eth_call to 0x71 and 0x72 returns empty 0x.
