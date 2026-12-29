// BEP-736 Post-Quantum Signature Verification Precompile specification constants & helpers

export const TRUE_32 = "0000000000000000000000000000000000000000000000000000000000000001";
export const FALSE_32 = "0000000000000000000000000000000000000000000000000000000000000000";

export const PRECOMPILES = {
  mldsa65: {
    id: "mldsa65",
    name: "MLDSA65VERIFY",
    algorithm: "ML-DSA-65",
    standard: "FIPS 204",
    address: "0x0000000000000000000000000000000000000071",
    shortAddress: "0x71",
    gas: 9000,
    pkBytes: 1952,
    msgBytes: 32,
    sigBytes: 3309,
    totalBytes: 5293,
    regions: [
      { key: "pk_rho", label: "PK.rho (seed)", start: 0, end: 32, group: "pubkey" },
      { key: "pk_t1", label: "PK.t1 (matrix)", start: 32, end: 1952, group: "pubkey" },
      { key: "msg", label: "Message (32B)", start: 1952, end: 1984, group: "message" },
      { key: "sig_ctilde", label: "Sig.c~ (48B)", start: 1984, end: 2032, group: "signature" },
      { key: "sig_z", label: "Sig.z (3200B)", start: 2032, end: 5232, group: "signature" },
      { key: "sig_h", label: "Sig.h (hints 61B)", start: 5232, end: 5293, group: "signature" },
    ],
  },
  slhdsa: {
    id: "slhdsa",
    name: "SLHDSASHA2128SVERIFY",
    algorithm: "SLH-DSA-SHA2-128s",
    standard: "FIPS 205",
    address: "0x0000000000000000000000000000000000000072",
    shortAddress: "0x72",
    gas: 30000,
    pkBytes: 32,
    msgBytes: 32,
    sigBytes: 7856,
    totalBytes: 7920,
    regions: [
      { key: "pk_seed", label: "PK.seed (16B)", start: 0, end: 16, group: "pubkey" },
      { key: "pk_root", label: "PK.root (16B)", start: 16, end: 32, group: "pubkey" },
      { key: "msg", label: "Message (32B)", start: 32, end: 64, group: "message" },
      { key: "sig_r", label: "Sig.R (16B)", start: 64, end: 80, group: "signature" },
      { key: "sig_fors", label: "Sig.FORS (2944B)", start: 80, end: 3024, group: "signature" },
      { key: "sig_ht", label: "Sig.HT (4896B)", start: 3024, end: 7920, group: "signature" },
    ],
  },
};

export const CHAPEL_RPCS = [
  "https://data-seed-prebsc-1-s1.bnbchain.org:8545",
  "https://data-seed-prebsc-2-s1.bnbchain.org:8545",
  "https://bsc-testnet-rpc.publicnode.com",
];

export const MAINNET_RPCS = [
  "https://bsc-dataseed.bnbchain.org",
  "https://bsc-rpc.publicnode.com",
];

export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex) {
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0) {
    throw new Error("Invalid hex length: " + clean.length);
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function concatBytes(...arrays) {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrays) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

export function calcIntrinsicGas(inputHex) {
  const clean = inputHex.startsWith("0x") ? inputHex.slice(2) : inputHex;
  const byteLen = clean.length / 2;
  let zeroBytes = 0;
  let nonZeroBytes = 0;
  for (let i = 0; i < clean.length; i += 2) {
    if (clean[i] === "0" && clean[i + 1] === "0") {
      zeroBytes++;
    } else {
      nonZeroBytes++;
    }
  }
  // Standard EVM intrinsic gas: 21000 base + 4/zero byte + 16/non-zero byte
  // EIP-7623 (Prague) calldata floor: 21000 + 10 * (zeroBytes + 4 * nonZeroBytes)
  const calldataTokens = zeroBytes + nonZeroBytes * 4;
  return {
    byteLen,
    zeroBytes,
    nonZeroBytes,
    calldataGas: zeroBytes * 4 + nonZeroBytes * 16,
    intrinsicGas: 21000 + zeroBytes * 4 + nonZeroBytes * 16,
    eip7623FloorGas: 21000 + calldataTokens * 10,
  };
}

export function findRegion(algId, byteOffset) {
  const spec = PRECOMPILES[algId];
  if (!spec) return null;
  for (const r of spec.regions) {
    if (byteOffset >= r.start && byteOffset < r.end) return r;
  }
  return { key: "oob", label: "Out of bounds", start: spec.totalBytes, end: byteOffset + 1, group: "oob" };
}
