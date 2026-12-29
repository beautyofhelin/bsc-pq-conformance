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
    params: {
      q: 8380417,
      k: 6,
      l: 5,
      gamma1: 524288,
      beta: 196,
      zBound: 524092, // gamma1 - beta
      omega: 55,
      zPolyBytes: 640, // 256 coeffs * 20 bits / 8
    },
    regions: [
      { key: "pk_rho", label: "PK.rho (32 B)", short: "PK.rho", start: 0, end: 32, group: "pubkey", desc: "Matrix A expansion seed (32 B)" },
      { key: "pk_t1", label: "PK.t1 (1,920 B)", short: "PK.t1", start: 32, end: 1952, group: "pubkey", desc: "6 polynomials x 320 B (10-bit packed high bits)" },
      { key: "msg", label: "Message (32 B)", short: "Msg", start: 1952, end: 1984, group: "message", desc: "Fixed 32-byte digest (Pure ML-DSA, empty context)" },
      { key: "sig_ctilde", label: "Sig.c~ (48 B)", short: "Sig.c~", start: 1984, end: 2032, group: "signature", desc: "Challenge hash commitment c~ (384 bits)" },
      { key: "sig_z", label: "Sig.z (3,200 B)", short: "Sig.z", start: 2032, end: 5232, group: "signature", desc: "5 response polynomials x 640 B (20-bit packed, ||z||inf < 524,092)" },
      { key: "sig_h", label: "Sig.h (61 B)", short: "Sig.h", start: 5232, end: 5293, group: "signature", desc: "Hint vector: 55 index bytes + 6 cumulative poly counts (omega=55)" },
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
    params: {
      n: 16,
      h: 63,
      d: 7,
      hp: 9,
      a: 12,
      k: 14,
      w: 16,
      len: 35,
      forsTreeBytes: 208, // (1 + 12) * 16
      htLayerBytes: 704,  // (35 + 9) * 16
      wotsSigBytes: 560,  // 35 * 16
      xmssAuthBytes: 144, // 9 * 16
    },
    regions: [
      { key: "pk_seed", label: "PK.seed (16 B)", short: "PK.seed", start: 0, end: 16, group: "pubkey", desc: "Public hash tweak seed (16 B)" },
      { key: "pk_root", label: "PK.root (16 B)", short: "PK.root", start: 16, end: 32, group: "pubkey", desc: "Top hypertree Merkle root (16 B)" },
      { key: "msg", label: "Message (32 B)", short: "Msg", start: 32, end: 64, group: "message", desc: "Fixed 32-byte digest (Pure SLH-DSA, empty context)" },
      { key: "sig_r", label: "Sig.R (16 B)", short: "Sig.R", start: 64, end: 80, group: "signature", desc: "Message digest randomizer R (16 B)" },
      { key: "sig_fors", label: "Sig.FORS (2,912 B)", short: "Sig.FORS", start: 80, end: 2992, group: "signature", desc: "14 FORS trees x 208 B (16 B secret + 192 B 12-level auth path)" },
      { key: "sig_ht", label: "Sig.HT (4,928 B)", short: "Sig.HT", start: 2992, end: 7920, group: "signature", desc: "7 hypertree layers x 704 B (560 B WOTS+ sig + 144 B 9-level XMSS auth)" },
    ],
  },
};

export const CHAPEL_RPCS = [
  "https://data-seed-prebsc-1-s1.bnbchain.org:8545",
  "https://data-seed-prebsc-2-s1.bnbchain.org:8545",
  "https://data-seed-prebsc-1-s2.bnbchain.org:8545",
  "https://bsc-testnet-rpc.publicnode.com",
];

export const CHAPEL_CLIENT_ENDPOINTS = [
  { id: "bnbchain-seed-1", label: "BNB Chain Seed 1 (Geth)", url: "https://data-seed-prebsc-1-s1.bnbchain.org:8545" },
  { id: "bnbchain-seed-2", label: "BNB Chain Seed 2 (Geth)", url: "https://data-seed-prebsc-2-s1.bnbchain.org:8545" },
  { id: "publicnode-reth", label: "PublicNode (reth-bsc)", url: "https://bsc-testnet-rpc.publicnode.com" },
  { id: "drpc", label: "dRPC Public", url: "https://bsc-testnet.drpc.org" },
  { id: "thirdweb", label: "Thirdweb Public", url: "https://97.rpc.thirdweb.com" },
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

export function findRegion(algId, offset) {
  const spec = PRECOMPILES[algId];
  if (!spec) return null;
  for (const r of spec.regions) {
    if (offset >= r.start && offset < r.end) return r;
  }
  return null;
}

/**
 * Expands a compact corpus vector (which may store raw hex `input` or a delta
 * `{ baseId, patches: [[offset, xorMask], ...] }`) into full hex input string.
 */
export function resolveVectorInput(vector, baseInputs = {}) {
  if (typeof vector.input === "string") return vector.input;
  if (!vector.baseId || !baseInputs[vector.baseId]) {
    throw new Error(`Missing baseInput '${vector.baseId}' for vector '${vector.id}'`);
  }
  const bytes = hexToBytes(baseInputs[vector.baseId]);
  if (Array.isArray(vector.patches)) {
    for (const patch of vector.patches) {
      const [offset, maskOrVal, mode] = patch;
      if (mode === "set") {
        bytes[offset] = maskOrVal & 0xff;
      } else {
        bytes[offset] ^= maskOrVal & 0xff;
      }
    }
  }
  return bytesToHex(bytes);
}

export function expandCorpus(corpusData) {
  const baseInputs = corpusData.baseInputs || {};
  return corpusData.vectors.map((v) => ({
    ...v,
    input: resolveVectorInput(v, baseInputs),
  }));
}
