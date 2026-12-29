import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";
import {
  PRECOMPILES,
  TRUE_32,
  FALSE_32,
  bytesToHex,
  hexToBytes,
  concatBytes,
  findRegion,
} from "./spec.mjs";

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const VECTORS_DIR = path.join(ROOT, "vectors");
const WEB_DATA_DIR = path.join(ROOT, "web", "data");
const WYCHEPROOF_LOCAL = "/tmp/wycheproof_mldsa65.json";
const WYCHEPROOF_URL =
  "https://raw.githubusercontent.com/C2SP/wycheproof/main/testvectors_v1/mldsa_65_verify_test.json";

const BSC_FULL = process.argv.includes("--bsc-full");

// Derive exact ASN.1 SPKI prefixes from Node 24's OpenSSL once
const ML_SPKI_PREFIX = crypto
  .generateKeyPairSync("ml-dsa-65")
  .publicKey.export({ type: "spki", format: "der" })
  .subarray(0, 22);

const SLH_SPKI_PREFIX = crypto
  .generateKeyPairSync("slh-dsa-sha2-128s")
  .publicKey.export({ type: "spki", format: "der" })
  .subarray(0, 18);

export function verifyNodeCrypto(algId, inputBytes) {
  const spec = PRECOMPILES[algId];
  if (inputBytes.length !== spec.totalBytes) return false;
  const pk = inputBytes.subarray(0, spec.pkBytes);
  const msg = inputBytes.subarray(spec.pkBytes, spec.pkBytes + spec.msgBytes);
  const sig = inputBytes.subarray(spec.pkBytes + spec.msgBytes);
  try {
    const prefix = algId === "mldsa65" ? ML_SPKI_PREFIX : SLH_SPKI_PREFIX;
    const pub = crypto.createPublicKey({
      key: Buffer.concat([prefix, pk]),
      format: "der",
      type: "spki",
    });
    return crypto.verify(null, msg, pub, sig);
  } catch {
    return false;
  }
}

export function verifyNoble(algId, inputBytes) {
  const spec = PRECOMPILES[algId];
  if (inputBytes.length !== spec.totalBytes) return false;
  const pk = inputBytes.subarray(0, spec.pkBytes);
  const msg = inputBytes.subarray(spec.pkBytes, spec.pkBytes + spec.msgBytes);
  const sig = inputBytes.subarray(spec.pkBytes + spec.msgBytes);
  try {
    if (algId === "mldsa65") {
      return ml_dsa65.verify(sig, msg, pk);
    }
    return slh_dsa_sha2_128s.verify(sig, msg, pk);
  } catch {
    return false;
  }
}

function sha256(data) {
  return new Uint8Array(crypto.createHash("sha256").update(data).digest());
}

function deterministicSeed(label, len) {
  const out = new Uint8Array(len);
  let off = 0;
  let counter = 0;
  while (off < len) {
    const block = sha256(`bsc-pq-conformance-test-only:${label}:${counter++}`);
    const take = Math.min(block.length, len - off);
    out.set(block.subarray(0, take), off);
    off += take;
  }
  return out;
}

function makeSnippet(bytes, centerOffset, radius = 12) {
  const start = Math.max(0, centerOffset - radius);
  const end = Math.min(bytes.length, centerOffset + radius + 1);
  return { start, end, hex: bytesToHex(bytes.subarray(start, end)) };
}

/**
 * Re-encodes one 20-bit coefficient in ML-DSA-65 Sig.z (FIPS 204 BitPack with gamma1 = 2^19).
 * Encoded unsigned value u = gamma1 - coeff, in [0, 2*gamma1 - 1] = [0, 1048575].
 */
export function setMlDsaZCoeff(inputBytes, polyIdx, coeffIdx, targetCoeff) {
  const GAMMA1 = 524288;
  const uNew = GAMMA1 - targetCoeff;
  if (uNew < 0 || uNew >= 1048576) {
    throw new Error(`Invalid z coeff ${targetCoeff} -> u=${uNew}`);
  }
  const copy = new Uint8Array(inputBytes);
  const group = Math.floor(coeffIdx / 4);
  const slot = coeffIdx % 4;
  const base = 2032 + polyIdx * 640 + group * 10;

  // Unpack 4 x 20-bit values from 10 bytes
  const u = [
    copy[base] | (copy[base + 1] << 8) | ((copy[base + 2] & 0x0f) << 16),
    (copy[base + 2] >> 4) | (copy[base + 3] << 4) | (copy[base + 4] << 12),
    copy[base + 5] | (copy[base + 6] << 8) | ((copy[base + 7] & 0x0f) << 16),
    (copy[base + 7] >> 4) | (copy[base + 8] << 4) | (copy[base + 9] << 12),
  ];
  u[slot] = uNew;

  // Repack 4 x 20-bit values into 10 bytes
  copy[base] = u[0] & 0xff;
  copy[base + 1] = (u[0] >> 8) & 0xff;
  copy[base + 2] = ((u[0] >> 16) & 0x0f) | ((u[1] & 0x0f) << 4);
  copy[base + 3] = (u[1] >> 4) & 0xff;
  copy[base + 4] = (u[1] >> 12) & 0xff;
  copy[base + 5] = u[2] & 0xff;
  copy[base + 6] = (u[2] >> 8) & 0xff;
  copy[base + 7] = ((u[2] >> 16) & 0x0f) | ((u[3] & 0x0f) << 4);
  copy[base + 8] = (u[3] >> 4) & 0xff;
  copy[base + 9] = (u[3] >> 12) & 0xff;

  const byteOffset = base + (slot < 2 ? slot * 2 : 5 + (slot - 2) * 2);
  return { bytes: copy, byteOffset };
}

function buildEvenSweepPositions(spec, totalCount) {
  const mustInclude = new Set();
  // Include every byte of the compact structural regions
  for (const r of spec.regions) {
    const len = r.end - r.start;
    if (len <= 64) {
      for (let i = r.start; i < r.end; i++) mustInclude.add(i);
    }
  }
  const largeRegions = spec.regions.filter((r) => r.end - r.start > 64);
  const largeTotalLen = largeRegions.reduce((acc, r) => acc + (r.end - r.start), 0);
  const remaining = Math.max(0, totalCount - mustInclude.size);

  let allocated = 0;
  for (let idx = 0; idx < largeRegions.length; idx++) {
    const r = largeRegions[idx];
    const len = r.end - r.start;
    const share =
      idx === largeRegions.length - 1
        ? remaining - allocated
        : Math.round((len / largeTotalLen) * remaining);
    allocated += share;
    if (share <= 0) continue;
    for (let k = 0; k < share; k++) {
      const pos = r.start + Math.floor((k * (len - 1)) / Math.max(1, share - 1));
      mustInclude.add(pos);
    }
  }

  // If rounding caused slight shortage, fill sequentially across large regions
  let bytePos = 0;
  while (mustInclude.size < totalCount && bytePos < spec.totalBytes) {
    mustInclude.add(bytePos);
    bytePos += 3;
  }

  return [...mustInclude].sort((a, b) => a - b).slice(0, totalCount);
}

async function loadWycheproof() {
  if (fs.existsSync(WYCHEPROOF_LOCAL)) {
    return JSON.parse(fs.readFileSync(WYCHEPROOF_LOCAL, "utf8"));
  }
  const res = await fetch(WYCHEPROOF_URL);
  if (!res.ok) throw new Error("Failed to fetch Wycheproof: " + res.status);
  const data = await res.json();
  fs.writeFileSync(WYCHEPROOF_LOCAL, JSON.stringify(data));
  return data;
}

async function main() {
  const t0 = Date.now();
  fs.mkdirSync(VECTORS_DIR, { recursive: true });
  fs.mkdirSync(WEB_DATA_DIR, { recursive: true });

  const wp = await loadWycheproof();
  const baseInputs = {};
  const vectors = [];
  const fullBsc = { mldsa65: [], slhdsa: [] };
  const curatedBsc = { mldsa65: [], slhdsa: [] };
  let disagreements = 0;

  function addVector({
    alg,
    id,
    name,
    category,
    source,
    why,
    inputBytes,
    expectedBool,
    mutation = null,
    curated = true,
    includeInBsc = true,
    delta = null, // { baseId, patches }
  }) {
    const spec = PRECOMPILES[alg];
    const nodeOk = verifyNodeCrypto(alg, inputBytes);
    const nobleOk = verifyNoble(alg, inputBytes);
    const disagree = nodeOk !== nobleOk;
    if (disagree) {
      disagreements++;
      console.error(`[DISAGREEMENT] ${id}: node=${nodeOk} noble=${nobleOk} expected=${expectedBool}`);
    }
    if (nodeOk !== expectedBool || nobleOk !== expectedBool) {
      throw new Error(`Oracle mismatch on ${id}: expected=${expectedBool}, node=${nodeOk}, noble=${nobleOk}`);
    }

    const expectedHex = expectedBool ? TRUE_32 : FALSE_32;
    const region = mutation?.offset !== undefined ? findRegion(alg, mutation.offset) : null;

    const vec = {
      id,
      alg,
      precompile: spec.name,
      address: spec.address,
      category,
      source,
      name,
      why,
      curated,
      inputBytes: inputBytes.length,
      expectedBool,
      expected: expectedHex,
      gas: spec.gas,
      oracles: { nodeCrypto: nodeOk, noble: nobleOk, agree: !disagree },
      mutation: mutation
        ? {
            ...mutation,
            regionKey: region?.key ?? mutation.regionKey ?? null,
            regionLabel: region?.label ?? mutation.regionLabel ?? null,
          }
        : null,
    };

    if (delta) {
      vec.baseId = delta.baseId;
      vec.patches = delta.patches;
    } else {
      vec.input = bytesToHex(inputBytes);
    }

    vectors.push(vec);

    const bscEntry = {
      Input: delta ? bytesToHex(inputBytes) : vec.input,
      Expected: expectedHex,
      Gas: spec.gas,
      Name: name,
      NoBenchmark: !expectedBool,
    };
    fullBsc[alg].push(bscEntry);
    if (includeInBsc) {
      curatedBsc[alg].push(bscEntry);
    }
  }

  // =========================================================================
  // 1. ML-DSA-65 (0x71)
  // =========================================================================
  console.log("Generating ML-DSA-65 vectors...");

  // 1a. Wycheproof: all 53 exact-fit + all adaptable invalid cases (pk=1952B, sig=3309B)
  let wpExactValid = 0;
  let wpExactInvalid = 0;
  let wpAdaptedInvalid = 0;
  for (const group of wp.testGroups) {
    const pkBytes = hexToBytes(group.publicKey || "");
    if (pkBytes.length !== 1952) continue;
    for (const tc of group.tests) {
      const msgBytes = hexToBytes(tc.msg || "");
      const sigBytes = hexToBytes(tc.sig || "");
      const ctxBytes = hexToBytes(tc.ctx || "");
      if (sigBytes.length !== 3309) continue;

      const flags = tc.flags || [];
      if (msgBytes.length === 32 && ctxBytes.length === 0) {
        const isValid = tc.result === "valid";
        const inputBytes = concatBytes(pkBytes, msgBytes, sigBytes);
        const cat = isValid ? "wycheproof-valid" : "wycheproof-invalid";
        if (isValid) wpExactValid++;
        else wpExactInvalid++;
        const isHint = flags.includes("InvalidHintsEncoding");
        addVector({
          alg: "mldsa65",
          id: `mldsa65-wp-${tc.tcId}`,
          name: `wycheproof tc${tc.tcId} (${flags.join(",") || tc.result})`,
          category: cat,
          source: "C2SP Wycheproof mldsa_65_verify_test.json",
          why: tc.comment || `Wycheproof ${flags.join(", ") || tc.result} exact 32-byte message test`,
          inputBytes,
          expectedBool: isValid,
          curated: !isValid || wpExactValid <= 12,
          mutation: isHint ? { type: "hint-encoding", offset: 5232, regionKey: "sig_h", regionLabel: "Sig.h (61 B)" } : null,
        });
      } else if (tc.result === "invalid" && ctxBytes.length === 0) {
        // Adapt invalid Wycheproof cases (InfinityNormViolation, InvalidHintsEncoding,
        // ModifiedSignature, ZeroPublicKey InvalidSignature) to fixed 32-byte BEP-736 message
        const adaptedMsg = sha256(msgBytes);
        const inputBytes = concatBytes(pkBytes, adaptedMsg, sigBytes);
        wpAdaptedInvalid++;
        const isNorm = flags.includes("InfinityNormViolation");
        const isHint = flags.includes("InvalidHintsEncoding");
        const isZeroPk = flags.includes("ZeroPublicKey");
        const mut = isNorm
          ? { type: "z-norm-violation", offset: 2032, regionKey: "sig_z", regionLabel: "Sig.z (3,200 B)" }
          : isHint
            ? { type: "hint-encoding", offset: 5232, regionKey: "sig_h", regionLabel: "Sig.h (61 B)" }
            : isZeroPk
              ? { type: "zero-pk", offset: 32, regionKey: "pk_t1", regionLabel: "PK.t1 (1,920 B)" }
              : { type: "modified-sig", offset: 1984, regionKey: "sig_ctilde", regionLabel: "Sig.c~ (48 B)" };
        addVector({
          alg: "mldsa65",
          id: `mldsa65-wp-adapted-${tc.tcId}`,
          name: `wycheproof adapted tc${tc.tcId} (${flags.join(",") || "invalid"})`,
          category: "wycheproof-invalid-adapted",
          source: "C2SP Wycheproof (adapted to 32B msg)",
          why: `${tc.comment || flags.join(", ")} — Wycheproof pk+sig with 32B SHA-256(msg) for BEP-736 fixed-length input`,
          inputBytes,
          expectedBool: false,
          curated: wpAdaptedInvalid <= 16,
          mutation: mut,
        });
      }
    }
  }
  console.log(`  Wycheproof: ${wpExactValid} exact valid, ${wpExactInvalid} exact invalid, ${wpAdaptedInvalid} adapted invalid`);

  // 1b. Local deterministic ML-DSA-65 KATs (5 independent keypairs x 3 messages = 15 valid)
  const mlKeys = Array.from({ length: 5 }, (_, i) =>
    ml_dsa65.keygen(deterministicSeed(`mldsa65-kp-${i}`, 32))
  );
  const mlMsgs = [
    { label: "standard-digest", bytes: sha256("BEP-736 ML-DSA-65 conformance digest #1") },
    { label: "all-zero-msg", bytes: new Uint8Array(32) },
    { label: "all-ff-msg", bytes: new Uint8Array(32).fill(0xff) },
    { label: "alt-aa55-msg", bytes: Uint8Array.from({ length: 32 }, (_, i) => (i % 2 === 0 ? 0xaa : 0x55)) },
    { label: "erc4337-userop", bytes: sha256("ERC-4337 UserOpHash chainId=97 nonce=42") },
  ];

  const mlValidInputs = [];
  for (let ki = 0; ki < mlKeys.length; ki++) {
    for (let mi = 0; mi < 3; mi++) {
      const m = mlMsgs[(ki + mi) % mlMsgs.length];
      const sig = ml_dsa65.sign(m.bytes, mlKeys[ki].secretKey);
      const input = concatBytes(mlKeys[ki].publicKey, m.bytes, sig);
      mlValidInputs.push({ ki, mi, m, sig, input });
      addVector({
        alg: "mldsa65",
        id: `mldsa65-kat-kp${ki}-m${mi}`,
        name: `local kat kp${ki} ${m.label}`,
        category: "local-kat-valid",
        source: "Local deterministic KAT (test-only seed)",
        why: `Valid Pure ML-DSA-65 signature (empty context) from deterministic test keypair #${ki} over ${m.label}`,
        inputBytes: input,
        expectedBool: true,
        curated: ki < 2 || mi === 0,
      });
    }
  }

  const mlBase = mlValidInputs[0].input;
  const mlBase2 = mlValidInputs[3].input; // different keypair
  baseInputs["mldsa65-base"] = bytesToHex(mlBase);

  // 1c. ML-DSA-65 Length malformed edge cases (20)
  const mlLengths = [
    { len: 0, label: "empty-0B", bytes: new Uint8Array(0) },
    { len: 1, label: "single-byte-1B", bytes: new Uint8Array([0x01]) },
    { len: 2, label: "two-bytes-2B", bytes: new Uint8Array([0x01, 0x02]) },
    { len: 31, label: "31B-short-of-rho", bytes: mlBase.subarray(0, 31) },
    { len: 32, label: "32B-rho-only", bytes: mlBase.subarray(0, 32) },
    { len: 33, label: "33B-rho-plus-1", bytes: mlBase.subarray(0, 33) },
    { len: 64, label: "64B-header-only", bytes: mlBase.subarray(0, 64) },
    { len: 1951, label: "1951B-pk-minus-1", bytes: mlBase.subarray(0, 1951) },
    { len: 1952, label: "1952B-pk-only", bytes: mlBase.subarray(0, 1952) },
    { len: 1953, label: "1953B-pk-plus-1", bytes: mlBase.subarray(0, 1953) },
    { len: 1983, label: "1983B-pk-msg-minus-1", bytes: mlBase.subarray(0, 1983) },
    { len: 1984, label: "1984B-pk-msg-no-sig", bytes: mlBase.subarray(0, 1984) },
    { len: 1985, label: "1985B-pk-msg-plus-1", bytes: mlBase.subarray(0, 1985) },
    { len: 5291, label: "5291B-minus-2", bytes: mlBase.subarray(0, 5291) },
    { len: 5292, label: "5292B-minus-1", bytes: mlBase.subarray(0, 5292) },
    { len: 5294, label: "5294B-plus-1-zero", bytes: concatBytes(mlBase, new Uint8Array([0x00])) },
    { len: 5294, label: "5294B-plus-1-ff", bytes: concatBytes(mlBase, new Uint8Array([0xff])) },
    { len: 5295, label: "5295B-plus-2", bytes: concatBytes(mlBase, new Uint8Array([0x00, 0x01])) },
    { len: 7920, label: "7920B-slhdsa-size", bytes: concatBytes(mlBase, new Uint8Array(7920 - 5293).fill(0x42)) },
    { len: 10000, label: "10000B-oversized", bytes: concatBytes(mlBase, new Uint8Array(10000 - 5293).fill(0x11)) },
  ];
  for (const item of mlLengths) {
    addVector({
      alg: "mldsa65",
      id: `mldsa65-len-${item.label}`,
      name: `length malformed ${item.label} (${item.bytes.length} B)`,
      category: "length-malformed",
      source: "BEP-736 §4.2 exact-length enforcement",
      why: `BEP-736 requires exact 5,293-byte input; ${item.bytes.length} B must return 32-byte 0 without reverting`,
      inputBytes: item.bytes,
      expectedBool: false,
      curated: true,
    });
  }

  // 1d. ML-DSA-65 Structure-targeted mutations
  // -- c~ challenge mutations (6)
  {
    const cCases = [
      { id: "ctilde-zero", name: "c~ all zero", fn: (b) => b.fill(0x00, 1984, 2032), off: 1984 },
      { id: "ctilde-ff", name: "c~ all 0xFF", fn: (b) => b.fill(0xff, 1984, 2032), off: 1984 },
      { id: "ctilde-first-inv", name: "c~ byte 0 inverted", fn: (b) => { b[1984] ^= 0xff; }, off: 1984 },
      { id: "ctilde-mid-inv", name: "c~ byte 24 inverted", fn: (b) => { b[2008] ^= 0xff; }, off: 2008 },
      { id: "ctilde-last-inv", name: "c~ byte 47 inverted", fn: (b) => { b[2031] ^= 0xff; }, off: 2031 },
      { id: "ctilde-swapped", name: "c~ swapped from another valid sig", fn: (b) => { b.set(mlBase2.subarray(1984, 2032), 1984); }, off: 1984 },
    ];
    for (const c of cCases) {
      const copy = new Uint8Array(mlBase);
      c.fn(copy);
      addVector({
        alg: "mldsa65",
        id: `mldsa65-struct-${c.id}`,
        name: `structure ${c.name}`,
        category: "structure-ctilde",
        source: "FIPS 204 challenge commitment c~",
        why: `Mutates challenge commitment c~ (${c.name}); must fail c~ recomputation`,
        inputBytes: copy,
        expectedBool: false,
        mutation: { type: "structure", offset: c.off, snippet: makeSnippet(copy, c.off) },
      });
    }
  }

  // -- z infinity-norm boundary violations via exact 20-bit re-encoding (20)
  {
    const zBound = 524092; // gamma1 - beta = 524288 - 196
    const zSpecs = [
      // Exact +bound across all 5 polynomials
      ...[0, 1, 2, 3, 4].map((p) => ({ id: `z-pos-bound-p${p}-c0`, p, c: 0, val: zBound, desc: `z[${p}][0] = +(gamma1-beta) = +${zBound} (exact bound violation)` })),
      // Exact -bound across all 5 polynomials
      ...[0, 1, 2, 3, 4].map((p) => ({ id: `z-neg-bound-p${p}-c0`, p, c: 0, val: -zBound, desc: `z[${p}][0] = -(gamma1-beta) = -${zBound} (exact negative bound violation)` })),
      // Mid and last coefficients
      { id: "z-pos-bound-p0-c127", p: 0, c: 127, val: zBound, desc: `z[0][127] = +${zBound} (mid coeff exact bound)` },
      { id: "z-pos-bound-p0-c255", p: 0, c: 255, val: zBound, desc: `z[0][255] = +${zBound} (last coeff exact bound)` },
      { id: "z-neg-bound-p4-c255", p: 4, c: 255, val: -zBound, desc: `z[4][255] = -${zBound} (final poly final coeff negative bound)` },
      // Over-bound by 1 and extremes
      { id: "z-over-pos-1", p: 1, c: 17, val: zBound + 1, desc: `z[1][17] = +(gamma1-beta+1) = +${zBound + 1}` },
      { id: "z-over-neg-1", p: 2, c: 42, val: -(zBound + 1), desc: `z[2][42] = -(gamma1-beta+1) = -${zBound + 1}` },
      { id: "z-extreme-max-gamma1", p: 0, c: 0, val: 524288, desc: "z[0][0] = +gamma1 (encoded u=0, max positive)" },
      { id: "z-extreme-min-neg", p: 3, c: 99, val: -524287, desc: "z[3][99] = -(gamma1-1) (encoded u=1048575, max negative)" },
      // Just inside norm bound (passes norm check, must fail c~ check)
      { id: "z-inside-bound-pos", p: 0, c: 0, val: zBound - 1, desc: `z[0][0] = +(gamma1-beta-1) = +${zBound - 1} (passes norm check, fails commitment)` },
      { id: "z-inside-bound-neg", p: 4, c: 128, val: -(zBound - 1), desc: `z[4][128] = -(gamma1-beta-1) = -${zBound - 1} (passes norm check, fails commitment)` },
    ];
    for (const zs of zSpecs) {
      const { bytes, byteOffset } = setMlDsaZCoeff(mlBase, zs.p, zs.c, zs.val);
      addVector({
        alg: "mldsa65",
        id: `mldsa65-struct-${zs.id}`,
        name: `structure ${zs.id}`,
        category: "structure-z-norm",
        source: "FIPS 204 ||z||_inf < gamma1 - beta crafted re-encoding",
        why: zs.desc,
        inputBytes: bytes,
        expectedBool: false,
        mutation: { type: "z-norm", offset: byteOffset, poly: zs.p, coeff: zs.c, value: zs.val, snippet: makeSnippet(bytes, byteOffset) },
      });
    }
    // Also all-zero and all-FF z
    for (const [tag, fill] of [["z-all-zero", 0x00], ["z-all-ff", 0xff]]) {
      const copy = new Uint8Array(mlBase);
      copy.fill(fill, 2032, 5232);
      addVector({
        alg: "mldsa65",
        id: `mldsa65-struct-${tag}`,
        name: `structure ${tag}`,
        category: "structure-z-norm",
        source: "FIPS 204 Sig.z degenerate fill",
        why: `Entire 3,200-byte Sig.z filled with 0x${fill.toString(16).padStart(2, "0")}`,
        inputBytes: copy,
        expectedBool: false,
        mutation: { type: "z-norm", offset: 2032, snippet: makeSnippet(copy, 2032) },
      });
    }
  }

  // -- Hint vector h malformations (22)
  {
    const H_START = 5232;
    const hCases = [
      {
        id: "h-count-56-overflow",
        why: "Cumulative hint count y[5] = 56 (> omega = 55)",
        fn: (b) => { b[H_START + 60] = 56; },
        off: H_START + 60,
      },
      {
        id: "h-count-57-overflow",
        why: "Cumulative hint count y[5] = 57 (> omega = 55)",
        fn: (b) => { b[H_START + 60] = 57; },
        off: H_START + 60,
      },
      {
        id: "h-count-128-overflow",
        why: "Cumulative hint count y[5] = 128 (> omega = 55)",
        fn: (b) => { b[H_START + 60] = 128; },
        off: H_START + 60,
      },
      {
        id: "h-count-255-overflow",
        why: "Cumulative hint count y[5] = 255 (> omega = 55)",
        fn: (b) => { b[H_START + 60] = 255; },
        off: H_START + 60,
      },
      {
        id: "h-poly0-count-56",
        why: "First polynomial hint count y[0] = 56 (> omega = 55)",
        fn: (b) => { b[H_START + 55] = 56; },
        off: H_START + 55,
      },
      // Non-monotonic cumulative counts at every poly boundary i=1..5
      ...[1, 2, 3, 4, 5].map((i) => ({
        id: `h-non-monotonic-poly${i}`,
        why: `Non-monotonic hint cumulative count y[${i}] < y[${i - 1}] at poly boundary ${i}`,
        fn: (b) => {
          b.fill(0, H_START, H_START + 61);
          for (let j = 0; j < 6; j++) b[H_START + 55 + j] = (j + 1) * 4;
          for (let j = 0; j < 24; j++) b[H_START + j] = (j % 4) * 10 + 1;
          b[H_START + 55 + i] = b[H_START + 55 + i - 1] - 1;
        },
        off: H_START + 55 + i,
      })),
      // Unsorted indices within poly 0, poly 2, poly 5
      ...[0, 2, 5].map((p) => ({
        id: `h-unsorted-indices-poly${p}`,
        why: `Hint indices in polynomial ${p} are descending instead of strictly increasing`,
        fn: (b) => {
          b.fill(0, H_START, H_START + 61);
          for (let j = 0; j < 6; j++) b[H_START + 55 + j] = (j + 1) * 3;
          for (let j = 0; j < 18; j++) b[H_START + j] = (j % 3) * 20 + 5;
          const base = p * 3;
          b[H_START + base] = 90;
          b[H_START + base + 1] = 40;
          b[H_START + base + 2] = 100;
        },
        off: H_START + p * 3,
      })),
      // Duplicate indices within poly 0, poly 3, poly 5
      ...[0, 3, 5].map((p) => ({
        id: `h-duplicate-indices-poly${p}`,
        why: `Duplicate hint index within polynomial ${p} (violates strict monotonicity h[j] > h[j-1])`,
        fn: (b) => {
          b.fill(0, H_START, H_START + 61);
          for (let j = 0; j < 6; j++) b[H_START + 55 + j] = (j + 1) * 3;
          for (let j = 0; j < 18; j++) b[H_START + j] = (j % 3) * 20 + 5;
          const base = p * 3;
          b[H_START + base] = 42;
          b[H_START + base + 1] = 42;
          b[H_START + base + 2] = 100;
        },
        off: H_START + p * 3,
      })),
      // Non-zero padding in unused hint slots (first unused, mid unused, last unused byte 54)
      {
        id: "h-nonzero-padding-first",
        why: "Non-zero byte immediately after y[5] in unused hint padding area",
        fn: (b) => {
          const used = b[H_START + 60];
          const slot = used < 55 ? used : 54;
          if (used >= 55) b[H_START + 60] = 54;
          b[H_START + slot] = 0x01;
        },
        off: H_START + 54,
      },
      {
        id: "h-nonzero-padding-mid",
        why: "Non-zero byte in middle of unused hint padding area",
        fn: (b) => {
          b.fill(0, H_START, H_START + 61);
          for (let j = 0; j < 6; j++) b[H_START + 55 + j] = j + 1;
          for (let j = 0; j < 6; j++) b[H_START + j] = 10;
          b[H_START + 30] = 0x07;
        },
        off: H_START + 30,
      },
      {
        id: "h-nonzero-padding-last",
        why: "Non-zero byte at final unused slot index 54 (y[5] < 55)",
        fn: (b) => {
          b.fill(0, H_START, H_START + 61);
          for (let j = 0; j < 6; j++) b[H_START + 55 + j] = j + 1;
          for (let j = 0; j < 6; j++) b[H_START + j] = 10;
          b[H_START + 54] = 0xff;
        },
        off: H_START + 54,
      },
      // Exact max valid hint count omega=55 (passes HintBitUnpack, fails verification)
      {
        id: "h-max-omega-55-valid-encoding",
        why: "Exact omega=55 strictly sorted hints across 6 polys (valid HintBitUnpack encoding, invalid sig)",
        fn: (b) => {
          b.fill(0, H_START, H_START + 61);
          const counts = [9, 18, 27, 36, 45, 55];
          for (let j = 0; j < 6; j++) b[H_START + 55 + j] = counts[j];
          let prev = 0;
          for (let p = 0; p < 6; p++) {
            const cnt = counts[p] - prev;
            for (let k = 0; k < cnt; k++) b[H_START + prev + k] = k * 10 + 1;
            prev = counts[p];
          }
        },
        off: H_START + 60,
      },
      {
        id: "h-all-zero",
        why: "All 61 hint bytes zeroed (0 hints)",
        fn: (b) => { b.fill(0x00, H_START, H_START + 61); },
        off: H_START,
      },
      {
        id: "h-all-ff",
        why: "All 61 hint bytes set to 0xFF",
        fn: (b) => { b.fill(0xff, H_START, H_START + 61); },
        off: H_START,
      },
    ];
    for (const hc of hCases) {
      const copy = new Uint8Array(mlBase);
      hc.fn(copy);
      addVector({
        alg: "mldsa65",
        id: `mldsa65-struct-${hc.id}`,
        name: `structure ${hc.id}`,
        category: "structure-hints",
        source: "FIPS 204 HintBitUnpack encoding rules",
        why: hc.why,
        inputBytes: copy,
        expectedBool: false,
        mutation: { type: "hint-encoding", offset: hc.off, snippet: makeSnippet(copy, hc.off) },
      });
    }
  }

  // -- PK.rho / PK.t1 & protocol adversarial mutations (12)
  {
    const nonEmptyCtxSig = ml_dsa65.sign(mlMsgs[0].bytes, mlKeys[0].secretKey, {
      context: new TextEncoder().encode("BEP-736"),
    });
    const advCases = [
      { id: "pk-rho-zero", bytes: (() => { const c = new Uint8Array(mlBase); c.fill(0, 0, 32); return c; })(), off: 0, why: "Zeroed 32-byte PK.rho matrix seed" },
      { id: "pk-rho-ff", bytes: (() => { const c = new Uint8Array(mlBase); c.fill(0xff, 0, 32); return c; })(), off: 0, why: "0xFF-filled 32-byte PK.rho matrix seed" },
      { id: "pk-t1-zero", bytes: (() => { const c = new Uint8Array(mlBase); c.fill(0, 32, 1952); return c; })(), off: 32, why: "Zeroed 1,920-byte PK.t1 polynomial vector" },
      { id: "pk-t1-ff", bytes: (() => { const c = new Uint8Array(mlBase); c.fill(0xff, 32, 1952); return c; })(), off: 32, why: "0xFF-filled 1,920-byte PK.t1 polynomial vector" },
      { id: "swapped-pk", bytes: concatBytes(mlKeys[1].publicKey, mlBase.subarray(1952)), off: 0, why: "Valid signature paired with a different ML-DSA-65 public key" },
      { id: "swapped-z-only", bytes: (() => { const c = new Uint8Array(mlBase); c.set(mlBase2.subarray(2032, 5232), 2032); return c; })(), off: 2032, why: "Sig.z grafted from a different valid signature" },
      { id: "swapped-h-only", bytes: (() => { const c = new Uint8Array(mlBase); c.set(mlBase2.subarray(5232, 5293), 5232); return c; })(), off: 5232, why: "Sig.h grafted from a different valid signature" },
      { id: "non-empty-context", bytes: concatBytes(mlKeys[0].publicKey, mlMsgs[0].bytes, nonEmptyCtxSig), off: 1952, why: "Valid ML-DSA-65 signature with context='BEP-736'; precompile enforces empty context" },
      { id: "wrong-layout-pk-sig-msg", bytes: concatBytes(mlBase.subarray(0, 1952), mlBase.subarray(1984), mlBase.subarray(1952, 1984)), off: 1952, why: "Wrong byte order pk||sig||msg instead of BEP-736 pk||msg||sig" },
      { id: "all-zero-5293B", bytes: new Uint8Array(5293), off: 0, why: "All-zero 5,293-byte payload" },
      { id: "all-ff-5293B", bytes: new Uint8Array(5293).fill(0xff), off: 0, why: "All-0xFF 5,293-byte payload" },
      { id: "msg-swapped-other-valid", bytes: (() => { const c = new Uint8Array(mlBase); c.set(mlMsgs[1].bytes, 1952); return c; })(), off: 1952, why: "Valid pk+sig paired with a different 32-byte digest" },
    ];
    for (const a of advCases) {
      addVector({
        alg: "mldsa65",
        id: `mldsa65-adv-${a.id}`,
        name: `adversarial ${a.id}`,
        category: "adversarial",
        source: "BEP-736 §4.2 / FIPS 204 adversarial",
        why: a.why,
        inputBytes: a.bytes,
        expectedBool: false,
        mutation: { type: "adversarial", offset: a.off, snippet: makeSnippet(a.bytes, a.off) },
      });
    }
  }

  // 1e. ML-DSA-65 Systematic single-bit-flip sweep (1,000 positions across entire 5,293 B layout)
  const mlSweepPositions = buildEvenSweepPositions(PRECOMPILES.mldsa65, 1000);
  for (let i = 0; i < mlSweepPositions.length; i++) {
    const offset = mlSweepPositions[i];
    const bit = i % 8;
    const mask = 1 << bit;
    const mutated = new Uint8Array(mlBase);
    mutated[offset] ^= mask;
    const reg = findRegion("mldsa65", offset);
    addVector({
      alg: "mldsa65",
      id: `mldsa65-flip-b${offset}-bit${bit}`,
      name: `bitflip ${reg?.short || "byte"}@${offset} bit ${bit}`,
      category: "bitflip-sweep",
      source: "Systematic single-bit-flip sweep (1,000 positions)",
      why: `Flips bit ${bit} (XOR 0x${mask.toString(16).padStart(2, "0")}) at byte ${offset} in ${reg?.label || "payload"}`,
      inputBytes: mutated,
      expectedBool: false,
      curated: i % 50 === 0, // 20 curated representative bit-flips
      includeInBsc: BSC_FULL || i % 5 === 0, // 200 bit-flips in default BSC JSON (1,000 with --bsc-full)
      delta: { baseId: "mldsa65-base", patches: [[offset, mask]] },
      mutation: {
        type: "bitflip",
        offset,
        bit,
        xorMask: mask,
        origByte: mlBase[offset],
        mutByte: mutated[offset],
      },
    });
  }

  // =========================================================================
  // 2. SLH-DSA-SHA2-128s (0x72)
  // =========================================================================
  console.log("Generating SLH-DSA-SHA2-128s vectors (15 deterministic KATs + 1,085 invalid)...");

  // 2a. Local deterministic KATs (5 independent keypairs x 3 messages = 15 valid)
  const slhKeys = Array.from({ length: 5 }, (_, i) =>
    slh_dsa_sha2_128s.keygen(deterministicSeed(`slhdsa-kp-${i}`, 48))
  );
  const slhMsgs = [
    { label: "standard-digest", bytes: sha256("BEP-736 SLH-DSA-SHA2-128s conformance digest #1") },
    { label: "all-zero-msg", bytes: new Uint8Array(32) },
    { label: "all-ff-msg", bytes: new Uint8Array(32).fill(0xff) },
    { label: "alt-55aa-msg", bytes: Uint8Array.from({ length: 32 }, (_, i) => (i % 2 === 0 ? 0x55 : 0xaa)) },
    { label: "erc4337-userop", bytes: sha256("ERC-4337 SLH-DSA UserOpHash chainId=97 nonce=7") },
  ];

  const slhValidInputs = [];
  for (let ki = 0; ki < slhKeys.length; ki++) {
    for (let mi = 0; mi < 3; mi++) {
      const m = slhMsgs[(ki + mi) % slhMsgs.length];
      const sig = slh_dsa_sha2_128s.sign(m.bytes, slhKeys[ki].secretKey);
      const input = concatBytes(slhKeys[ki].publicKey, m.bytes, sig);
      slhValidInputs.push({ ki, mi, m, sig, input });
      addVector({
        alg: "slhdsa",
        id: `slhdsa-kat-kp${ki}-m${mi}`,
        name: `local kat kp${ki} ${m.label}`,
        category: "local-kat-valid",
        source: "Local deterministic KAT (test-only seed)",
        why: `Valid Pure SLH-DSA-SHA2-128s signature (empty context) from deterministic test keypair #${ki} over ${m.label}`,
        inputBytes: input,
        expectedBool: true,
        curated: ki < 2 || mi === 0,
      });
    }
  }

  const slhBase = slhValidInputs[0].input;
  const slhBase2 = slhValidInputs[3].input;
  baseInputs["slhdsa-base"] = bytesToHex(slhBase);

  // 2b. SLH-DSA Length malformed edge cases (19)
  const slhLengths = [
    { label: "empty-0B", bytes: new Uint8Array(0) },
    { label: "single-byte-1B", bytes: new Uint8Array([0x01]) },
    { label: "two-bytes-2B", bytes: new Uint8Array([0x01, 0x02]) },
    { label: "16B-pk-seed-only", bytes: slhBase.subarray(0, 16) },
    { label: "31B-pk-minus-1", bytes: slhBase.subarray(0, 31) },
    { label: "32B-pk-only", bytes: slhBase.subarray(0, 32) },
    { label: "33B-pk-plus-1", bytes: slhBase.subarray(0, 33) },
    { label: "63B-pk-msg-minus-1", bytes: slhBase.subarray(0, 63) },
    { label: "64B-pk-msg-no-sig", bytes: slhBase.subarray(0, 64) },
    { label: "65B-pk-msg-plus-1", bytes: slhBase.subarray(0, 65) },
    { label: "80B-pk-msg-r-only", bytes: slhBase.subarray(0, 80) },
    { label: "2992B-no-ht", bytes: slhBase.subarray(0, 2992) },
    { label: "5293B-mldsa-size", bytes: mlBase },
    { label: "7918B-minus-2", bytes: slhBase.subarray(0, 7918) },
    { label: "7919B-minus-1", bytes: slhBase.subarray(0, 7919) },
    { label: "7921B-plus-1-zero", bytes: concatBytes(slhBase, new Uint8Array([0x00])) },
    { label: "7921B-plus-1-ff", bytes: concatBytes(slhBase, new Uint8Array([0xff])) },
    { label: "7922B-plus-2", bytes: concatBytes(slhBase, new Uint8Array([0x00, 0x01])) },
    { label: "12000B-oversized", bytes: concatBytes(slhBase, new Uint8Array(12000 - 7920).fill(0x22)) },
  ];
  for (const item of slhLengths) {
    addVector({
      alg: "slhdsa",
      id: `slhdsa-len-${item.label}`,
      name: `length malformed ${item.label} (${item.bytes.length} B)`,
      category: "length-malformed",
      source: "BEP-736 §4.2 exact-length enforcement",
      why: `BEP-736 requires exact 7,920-byte input; ${item.bytes.length} B must return 32-byte 0 without reverting`,
      inputBytes: item.bytes,
      expectedBool: false,
      curated: true,
    });
  }

  // 2c. SLH-DSA Structure-targeted mutations per component
  // -- PK.seed, PK.root, Sig.R (9)
  {
    const headerCases = [
      { id: "pk-seed-zero", fn: (b) => b.fill(0x00, 0, 16), off: 0, why: "Zeroed 16-byte PK.seed" },
      { id: "pk-seed-ff", fn: (b) => b.fill(0xff, 0, 16), off: 0, why: "0xFF-filled 16-byte PK.seed" },
      { id: "pk-seed-swapped", fn: (b) => b.set(slhBase2.subarray(0, 16), 0), off: 0, why: "PK.seed swapped from keypair #1" },
      { id: "pk-root-zero", fn: (b) => b.fill(0x00, 16, 32), off: 16, why: "Zeroed 16-byte PK.root" },
      { id: "pk-root-ff", fn: (b) => b.fill(0xff, 16, 32), off: 16, why: "0xFF-filled 16-byte PK.root" },
      { id: "pk-root-swapped", fn: (b) => b.set(slhBase2.subarray(16, 32), 16), off: 16, why: "PK.root swapped from keypair #1" },
      { id: "sig-r-zero", fn: (b) => b.fill(0x00, 64, 80), off: 64, why: "Zeroed 16-byte randomizer Sig.R" },
      { id: "sig-r-ff", fn: (b) => b.fill(0xff, 64, 80), off: 64, why: "0xFF-filled 16-byte randomizer Sig.R" },
      { id: "sig-r-inverted", fn: (b) => { for (let i = 64; i < 80; i++) b[i] ^= 0xff; }, off: 64, why: "Bitwise inverted 16-byte randomizer Sig.R" },
    ];
    for (const c of headerCases) {
      const copy = new Uint8Array(slhBase);
      c.fn(copy);
      addVector({
        alg: "slhdsa",
        id: `slhdsa-struct-${c.id}`,
        name: `structure ${c.id}`,
        category: "structure-pk-r",
        source: "FIPS 205 PK.seed / PK.root / R",
        why: c.why,
        inputBytes: copy,
        expectedBool: false,
        mutation: { type: "structure", offset: c.off, snippet: makeSnippet(copy, c.off) },
      });
    }
  }

  // -- All 14 FORS trees (k=14): separate secret leaf + auth path mutation per tree (28 vectors)
  for (let t = 0; t < 14; t++) {
    const treeStart = 80 + t * 208;
    // Secret leaf (16 B)
    const skCopy = new Uint8Array(slhBase);
    skCopy[treeStart + (t % 16)] ^= 0x81;
    addVector({
      alg: "slhdsa",
      id: `slhdsa-fors-tree${t}-sk`,
      name: `FORS tree ${t}/13 secret leaf corrupted`,
      category: "structure-fors",
      source: "FIPS 205 FORS tree secret leaf (k=14, n=16)",
      why: `Mutates secret leaf value sk[${t}] at offset ${treeStart + (t % 16)} inside FORS tree ${t}`,
      inputBytes: skCopy,
      expectedBool: false,
      curated: t % 3 === 0,
      mutation: { type: "fors-sk", tree: t, offset: treeStart + (t % 16), snippet: makeSnippet(skCopy, treeStart + (t % 16)) },
    });

    // Auth path (12 levels x 16 B = 192 B)
    const level = t % 12;
    const authOff = treeStart + 16 + level * 16 + (t % 8);
    const authCopy = new Uint8Array(slhBase);
    authCopy[authOff] ^= 0x42;
    addVector({
      alg: "slhdsa",
      id: `slhdsa-fors-tree${t}-auth-l${level}`,
      name: `FORS tree ${t}/13 auth path level ${level}`,
      category: "structure-fors",
      source: "FIPS 205 FORS tree auth path (a=12)",
      why: `Mutates authentication path node (level ${level}/11) at offset ${authOff} inside FORS tree ${t}`,
      inputBytes: authCopy,
      expectedBool: false,
      curated: t % 3 === 0,
      mutation: { type: "fors-auth", tree: t, level, offset: authOff, snippet: makeSnippet(authCopy, authOff) },
    });
  }

  // -- All 7 Hypertree layers (d=7): separate WOTS+ sig + XMSS auth path mutation per layer (14 vectors)
  for (let l = 0; l < 7; l++) {
    const layerStart = 2992 + l * 704;
    // WOTS+ signature (35 chains x 16 B = 560 B)
    const chain = (l * 5) % 35;
    const wotsOff = layerStart + chain * 16 + (l % 16);
    const wotsCopy = new Uint8Array(slhBase);
    wotsCopy[wotsOff] ^= 0x24;
    addVector({
      alg: "slhdsa",
      id: `slhdsa-ht-layer${l}-wots-c${chain}`,
      name: `HT layer ${l}/6 WOTS+ chain ${chain}`,
      category: "structure-ht",
      source: "FIPS 205 Hypertree WOTS+ (d=7, len=35)",
      why: `Mutates WOTS+ chain ${chain}/34 at offset ${wotsOff} in hypertree layer ${l}`,
      inputBytes: wotsCopy,
      expectedBool: false,
      curated: true,
      mutation: { type: "ht-wots", layer: l, chain, offset: wotsOff, snippet: makeSnippet(wotsCopy, wotsOff) },
    });

    // XMSS auth path (9 levels x 16 B = 144 B)
    const xmssLevel = l % 9;
    const xmssOff = layerStart + 560 + xmssLevel * 16 + (l % 8);
    const xmssCopy = new Uint8Array(slhBase);
    xmssCopy[xmssOff] ^= 0x18;
    addVector({
      alg: "slhdsa",
      id: `slhdsa-ht-layer${l}-xmss-l${xmssLevel}`,
      name: `HT layer ${l}/6 XMSS auth level ${xmssLevel}`,
      category: "structure-ht",
      source: "FIPS 205 Hypertree XMSS auth (h'=9)",
      why: `Mutates XMSS auth path level ${xmssLevel}/8 at offset ${xmssOff} in hypertree layer ${l}`,
      inputBytes: xmssCopy,
      expectedBool: false,
      curated: true,
      mutation: { type: "ht-xmss", layer: l, level: xmssLevel, offset: xmssOff, snippet: makeSnippet(xmssCopy, xmssOff) },
    });
  }

  // -- SLH-DSA Adversarial & structural swap cases (15)
  {
    const slhNonEmptyCtxSig = slh_dsa_sha2_128s.sign(slhMsgs[0].bytes, slhKeys[0].secretKey, {
      context: new TextEncoder().encode("BEP-736"),
    });
    const slhAdv = [
      { id: "zero-fors", bytes: (() => { const c = new Uint8Array(slhBase); c.fill(0, 80, 2992); return c; })(), off: 80, why: "Zeroed entire 2,912-byte SIG_FORS" },
      { id: "ff-fors", bytes: (() => { const c = new Uint8Array(slhBase); c.fill(0xff, 80, 2992); return c; })(), off: 80, why: "0xFF-filled entire 2,912-byte SIG_FORS" },
      { id: "zero-ht", bytes: (() => { const c = new Uint8Array(slhBase); c.fill(0, 2992, 7920); return c; })(), off: 2992, why: "Zeroed entire 4,928-byte SIG_HT" },
      { id: "ff-ht", bytes: (() => { const c = new Uint8Array(slhBase); c.fill(0xff, 2992, 7920); return c; })(), off: 2992, why: "0xFF-filled entire 4,928-byte SIG_HT" },
      { id: "swapped-fors", bytes: (() => { const c = new Uint8Array(slhBase); c.set(slhBase2.subarray(80, 2992), 80); return c; })(), off: 80, why: "SIG_FORS grafted from a different valid signature" },
      { id: "swapped-ht", bytes: (() => { const c = new Uint8Array(slhBase); c.set(slhBase2.subarray(2992, 7920), 2992); return c; })(), off: 2992, why: "SIG_HT grafted from a different valid signature" },
      { id: "swapped-fors-tree0-tree1", bytes: (() => { const c = new Uint8Array(slhBase); const t0 = slhBase.subarray(80, 288); const t1 = slhBase.subarray(288, 496); c.set(t1, 80); c.set(t0, 288); return c; })(), off: 80, why: "Swapped FORS tree 0 and FORS tree 1 (208 B each)" },
      { id: "swapped-ht-layer0-layer1", bytes: (() => { const c = new Uint8Array(slhBase); const l0 = slhBase.subarray(2992, 3696); const l1 = slhBase.subarray(3696, 4400); c.set(l1, 2992); c.set(l0, 3696); return c; })(), off: 2992, why: "Swapped Hypertree layer 0 and layer 1 (704 B each)" },
      { id: "non-empty-context", bytes: concatBytes(slhKeys[0].publicKey, slhMsgs[0].bytes, slhNonEmptyCtxSig), off: 32, why: "Valid SLH-DSA signature with context='BEP-736'; precompile enforces empty context" },
      { id: "wrong-layout-pk-sig-msg", bytes: concatBytes(slhBase.subarray(0, 32), slhBase.subarray(64), slhBase.subarray(32, 64)), off: 32, why: "Wrong byte order pk||sig||msg instead of BEP-736 pk||msg||sig" },
      { id: "swapped-pk", bytes: concatBytes(slhKeys[1].publicKey, slhBase.subarray(32)), off: 0, why: "Valid signature paired with a different SLH-DSA public key" },
      { id: "cross-alg-mldsa-rho-pk", bytes: concatBytes(mlBase.subarray(0, 32), slhBase.subarray(32)), off: 0, why: "ML-DSA-65 32-byte PK.rho substituted as SLH-DSA public key" },
      { id: "all-zero-7920B", bytes: new Uint8Array(7920), off: 0, why: "All-zero 7,920-byte payload" },
      { id: "all-ff-7920B", bytes: new Uint8Array(7920).fill(0xff), off: 0, why: "All-0xFF 7,920-byte payload" },
      { id: "dup-r-into-pk-seed", bytes: (() => { const c = new Uint8Array(slhBase); c.set(slhBase.subarray(64, 80), 0); return c; })(), off: 0, why: "Copied Sig.R over PK.seed" },
    ];
    for (const a of slhAdv) {
      addVector({
        alg: "slhdsa",
        id: `slhdsa-adv-${a.id}`,
        name: `adversarial ${a.id}`,
        category: "adversarial",
        source: "BEP-736 §4.2 / FIPS 205 adversarial",
        why: a.why,
        inputBytes: a.bytes,
        expectedBool: false,
        mutation: { type: "adversarial", offset: a.off, snippet: makeSnippet(a.bytes, a.off) },
      });
    }
  }

  // 2d. SLH-DSA-SHA2-128s Systematic single-bit-flip sweep (1,000 positions across 7,920 B layout)
  const slhSweepPositions = buildEvenSweepPositions(PRECOMPILES.slhdsa, 1000);
  for (let i = 0; i < slhSweepPositions.length; i++) {
    const offset = slhSweepPositions[i];
    const bit = i % 8;
    const mask = 1 << bit;
    const mutated = new Uint8Array(slhBase);
    mutated[offset] ^= mask;
    const reg = findRegion("slhdsa", offset);
    addVector({
      alg: "slhdsa",
      id: `slhdsa-flip-b${offset}-bit${bit}`,
      name: `bitflip ${reg?.short || "byte"}@${offset} bit ${bit}`,
      category: "bitflip-sweep",
      source: "Systematic single-bit-flip sweep (1,000 positions)",
      why: `Flips bit ${bit} (XOR 0x${mask.toString(16).padStart(2, "0")}) at byte ${offset} in ${reg?.label || "payload"}`,
      inputBytes: mutated,
      expectedBool: false,
      curated: i % 50 === 0, // 20 curated representative bit-flips
      includeInBsc: BSC_FULL || i % 5 === 0, // 200 bit-flips in default BSC JSON (1,000 with --bsc-full)
      delta: { baseId: "slhdsa-base", patches: [[offset, mask]] },
      mutation: {
        type: "bitflip",
        offset,
        bit,
        xorMask: mask,
        origByte: slhBase[offset],
        mutByte: mutated[offset],
      },
    });
  }

  // Summary stats
  const byAlg = { mldsa65: 0, slhdsa: 0 };
  const byCat = {};
  let validCount = 0;
  let invalidCount = 0;
  let curatedCount = 0;
  for (const v of vectors) {
    byAlg[v.alg]++;
    const ck = `${v.alg}:${v.category}`;
    byCat[ck] = (byCat[ck] || 0) + 1;
    if (v.expectedBool) validCount++;
    else invalidCount++;
    if (v.curated) curatedCount++;
  }

  const corpus = {
    schemaVersion: 2,
    generatedAt: new Date().toISOString(),
    spec: "BEP-736",
    oracles: [
      { id: "node:crypto", runtime: `Node.js ${process.version} (OpenSSL FIPS 204/205)` },
      { id: "@noble/post-quantum", runtime: "@noble/post-quantum (pure JS FIPS 204/205)" },
    ],
    oracleDisagreements: disagreements,
    counts: {
      total: vectors.length,
      curated: curatedCount,
      valid: validCount,
      invalid: invalidCount,
      byAlgorithm: byAlg,
      byCategory: byCat,
      bscJson: {
        mldsa65: (BSC_FULL ? fullBsc : curatedBsc).mldsa65.length,
        slhdsa: (BSC_FULL ? fullBsc : curatedBsc).slhdsa.length,
        mode: BSC_FULL ? "full" : "curated-plus-strided-sweep",
      },
    },
    baseInputs,
    vectors,
  };

  const corpusJson = JSON.stringify(corpus);
  fs.writeFileSync(path.join(VECTORS_DIR, "corpus.json"), corpusJson);
  fs.writeFileSync(path.join(WEB_DATA_DIR, "corpus.json"), corpusJson);

  const bscMl = BSC_FULL ? fullBsc.mldsa65 : curatedBsc.mldsa65;
  const bscSlh = BSC_FULL ? fullBsc.slhdsa : curatedBsc.slhdsa;
  fs.writeFileSync(path.join(VECTORS_DIR, "mldsa65Verify.json"), JSON.stringify(bscMl));
  fs.writeFileSync(path.join(VECTORS_DIR, "slhdsaSha2128sVerify.json"), JSON.stringify(bscSlh));

  const elapsed = ((Date.now() - t0) / 1000).toFixed(1);
  console.log(`\nGenerated ${vectors.length} vectors in ${elapsed}s (0 oracle disagreements: ${disagreements === 0})`);
  console.log("By algorithm:", byAlg);
  console.log("Valid / Invalid / Curated:", { validCount, invalidCount, curatedCount });
  console.log("By category:", byCat);
  console.log("BSC JSON counts:", { mldsa65: bscMl.length, slhdsa: bscSlh.length });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
