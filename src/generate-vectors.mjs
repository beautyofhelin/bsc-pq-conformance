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

// Derive exact ASN.1 SPKI prefixes from Node 24's OpenSSL once
const ML_SPKI_PREFIX = crypto
  .generateKeyPairSync("ml-dsa-65")
  .publicKey.export({ type: "spki", format: "der" })
  .subarray(0, 22);

const SLH_SPKI_PREFIX = crypto
  .generateKeyPairSync("slh-dsa-sha2-128s")
  .publicKey.export({ type: "spki", format: "der" })
  .subarray(0, 18);

function verifyNodeCrypto(algId, inputBytes) {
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

function verifyNoble(algId, inputBytes) {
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

function makeSnippet(bytes, centerOffset, radius = 16) {
  const start = Math.max(0, centerOffset - radius);
  const end = Math.min(bytes.length, centerOffset + radius + 1);
  return {
    start,
    end,
    hex: bytesToHex(bytes.subarray(start, end)),
  };
}

function sha256(str) {
  return new Uint8Array(crypto.createHash("sha256").update(str).digest());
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
  fs.mkdirSync(VECTORS_DIR, { recursive: true });
  fs.mkdirSync(WEB_DATA_DIR, { recursive: true });

  const wp = await loadWycheproof();
  const vectors = [];
  let disagreements = 0;

  function addVector({ alg, id, name, category, source, why, inputBytes, expectedBool, mutation = null }) {
    const spec = PRECOMPILES[alg];
    const nodeOk = verifyNodeCrypto(alg, inputBytes);
    const nobleOk = verifyNoble(alg, inputBytes);
    const disagree = nodeOk !== nobleOk;
    if (disagree) {
      disagreements++;
      console.error(`[DISAGREEMENT] ${id}: node=${nodeOk} noble=${nobleOk} expected=${expectedBool}`);
    }
    if (expectedBool !== undefined && (nodeOk !== expectedBool || nobleOk !== expectedBool)) {
      console.error(`[SPEC MISMATCH] ${id}: expected=${expectedBool} node=${nodeOk} noble=${nobleOk}`);
      process.exitCode = 1;
    }
    const agreedBool = nodeOk && nobleOk;
    vectors.push({
      id,
      alg,
      precompile: spec.name,
      address: spec.address,
      shortAddress: spec.shortAddress,
      gas: spec.gas,
      name,
      category,
      source,
      why,
      inputBytesLen: inputBytes.length,
      expected: agreedBool ? TRUE_32 : FALSE_32,
      expectedBool: agreedBool,
      verifiers: {
        nodeCrypto: nodeOk,
        noblePostQuantum: nobleOk,
        agreed: !disagree,
      },
      mutation,
      input: bytesToHex(inputBytes),
    });
  }

  // =========================================================================
  // 1. ML-DSA-65 (0x71) — Wycheproof exact-fit cases (53 total: 48 valid, 5 invalid)
  // =========================================================================
  for (const group of wp.testGroups) {
    const pkHex = group.publicKey || "";
    if (pkHex.length !== 1952 * 2) continue;
    const pkBytes = hexToBytes(pkHex);
    for (const tc of group.tests) {
      const msgHex = tc.msg || "";
      const sigHex = tc.sig || "";
      const ctxHex = tc.ctx || "";
      if (msgHex.length !== 32 * 2 || sigHex.length !== 3309 * 2 || ctxHex.length !== 0) {
        continue;
      }
      const msgBytes = hexToBytes(msgHex);
      const sigBytes = hexToBytes(sigHex);
      const inputBytes = concatBytes(pkBytes, msgBytes, sigBytes);
      const isValid = tc.result === "valid";
      const flagsStr = (tc.flags || []).join(", ");
      const comment = tc.comment || flagsStr || "Wycheproof vector";
      addVector({
        alg: "mldsa65",
        id: `mldsa65-wp-${String(tc.tcId).padStart(3, "0")}`,
        name: `wycheproof/mldsa_65_verify_test.json #${tc.tcId}: ${comment}`,
        category: isValid ? "wycheproof-valid" : "wycheproof-invalid",
        source: `C2SP Wycheproof ML-DSA-65 tcId #${tc.tcId}`,
        why: isValid
          ? `Official Wycheproof valid case (${flagsStr}): checks FIPS 204 acceptance on non-trivial signing/boundary edge cases.`
          : `Official Wycheproof invalid case (${flagsStr}): checks strict FIPS 204 rejection of malformed hint encodings.`,
        inputBytes,
        expectedBool: isValid,
        mutation: isValid
          ? null
          : {
              kind: "wycheproof-invalid-hints",
              region: "sig_h",
              offset: 5232,
              detail: `Wycheproof flags: ${flagsStr}`,
              snippet: makeSnippet(inputBytes, 5262, 30),
            },
      });
    }
  }

  // =========================================================================
  // 2. ML-DSA-65 (0x71) — Local deterministic KATs (test-only seeds)
  // =========================================================================
  const mlKeyA = ml_dsa65.keygen(deterministicSeed("mldsa65-key-A", 32));
  const mlKeyB = ml_dsa65.keygen(deterministicSeed("mldsa65-key-B", 32));

  const mlKatSpecs = [
    {
      suffix: "std",
      label: "standard SHA-256 digest",
      key: mlKeyA,
      msg: sha256("BEP-736 ML-DSA-65 conformance message #1"),
      why: "Baseline deterministic valid ML-DSA-65 signature over a 32-byte digest with empty context.",
    },
    {
      suffix: "all-zero-msg",
      label: "all-zero 32-byte message",
      key: mlKeyA,
      msg: new Uint8Array(32).fill(0x00),
      why: "Verifies that an all-zero 32-byte message (0x00..00) is accepted and not confused with empty input.",
    },
    {
      suffix: "all-ff-msg",
      label: "all-0xFF 32-byte message",
      key: mlKeyA,
      msg: new Uint8Array(32).fill(0xff),
      why: "Verifies that an all-0xFF 32-byte message passes cleanly with no signed-byte overflow issues.",
    },
    {
      suffix: "alternating-msg",
      label: "alternating 0xAA/0x55 message",
      key: mlKeyB,
      msg: Uint8Array.from({ length: 32 }, (_, i) => (i % 2 === 0 ? 0xaa : 0x55)),
      why: "Second independent test-only keypair signing an alternating bit-pattern digest.",
    },
    {
      suffix: "erc4337-userop",
      label: "ERC-4337 style UserOp hash",
      key: mlKeyB,
      msg: sha256("eip4337:bsc:chain97:userop:nonce0"),
      why: "Simulates BEP-736's motivating ERC-4337 smart account UserOperation digest verification.",
    },
  ];

  let mlBaseInput = null;
  let mlBaseSig = null;
  let mlBaseMsg = null;

  for (const k of mlKatSpecs) {
    const sig = ml_dsa65.sign(k.msg, k.key.secretKey);
    const inputBytes = concatBytes(k.key.publicKey, k.msg, sig);
    if (!mlBaseInput) {
      mlBaseInput = inputBytes;
      mlBaseSig = sig;
      mlBaseMsg = k.msg;
    }
    addVector({
      alg: "mldsa65",
      id: `mldsa65-kat-${k.suffix}`,
      name: `local-kat/mldsa65 ${k.label}`,
      category: "local-kat-valid",
      source: "Local deterministic KAT (test-only seed, cross-checked Node 24 + @noble/post-quantum)",
      why: k.why,
      inputBytes,
      expectedBool: true,
    });
  }

  // =========================================================================
  // 3. ML-DSA-65 (0x71) — Length malformed cases
  // =========================================================================
  const mlLengthCases = [
    {
      suffix: "empty",
      label: "empty input (0 bytes)",
      bytes: new Uint8Array(0),
      why: "BEP-736 §4.2/§4.3: empty calldata must return 32-byte 0 without reverting.",
    },
    {
      suffix: "1byte",
      label: "single byte input (1 byte)",
      bytes: new Uint8Array([0x01]),
      why: "Minimal non-empty malformed calldata; must return 0 without panic or revert.",
    },
    {
      suffix: "pk-only",
      label: "public key only (1,952 bytes)",
      bytes: mlBaseInput.subarray(0, 1952),
      why: "Truncated right at the public key boundary (missing message and signature).",
    },
    {
      suffix: "pk-msg-only",
      label: "public key + message only (1,984 bytes)",
      bytes: mlBaseInput.subarray(0, 1984),
      why: "Truncated right at the message boundary (missing 3,309-byte signature).",
    },
    {
      suffix: "minus-1",
      label: "truncated by 1 byte (5,292 bytes)",
      bytes: mlBaseInput.subarray(0, 5292),
      why: "Off-by-one short input: valid prefix missing only the final byte.",
    },
    {
      suffix: "plus-1-zero",
      label: "trailing 0x00 byte (5,294 bytes)",
      bytes: concatBytes(mlBaseInput, new Uint8Array([0x00])),
      why: "Off-by-one long input with trailing zero: BEP-736 forbids trailing bytes.",
    },
    {
      suffix: "plus-1-ff",
      label: "trailing 0xFF byte (5,294 bytes)",
      bytes: concatBytes(mlBaseInput, new Uint8Array([0xff])),
      why: "Off-by-one long input with trailing 0xFF byte: ensures no silent slice truncation.",
    },
    {
      suffix: "slhdsa-len",
      label: "SLH-DSA length sent to 0x71 (7,920 bytes)",
      bytes: concatBytes(mlBaseInput, new Uint8Array(7920 - 5293)),
      why: "Cross-precompile length confusion: 7,920-byte payload sent to ML-DSA-65 address 0x71.",
    },
    {
      suffix: "oversized-10k",
      label: "oversized input (10,000 bytes)",
      bytes: concatBytes(mlBaseInput, new Uint8Array(10000 - 5293)),
      why: "Large oversized payload verifying fixed gas rejection and clean 0 return.",
    },
  ];

  for (const lc of mlLengthCases) {
    addVector({
      alg: "mldsa65",
      id: `mldsa65-len-${lc.suffix}`,
      name: `length/mldsa65 ${lc.label}`,
      category: "length-malformed",
      source: "BEP-736 §4.2 strict length suite",
      why: lc.why,
      inputBytes: lc.bytes,
      expectedBool: false,
      mutation: {
        kind: "length",
        expectedLen: 5293,
        actualLen: lc.bytes.length,
        lengthDelta: lc.bytes.length - 5293,
        region: "length",
        offset: Math.min(lc.bytes.length, 5293),
        detail: `Expected 5,293 B, got ${lc.bytes.length.toLocaleString()} B (delta ${lc.bytes.length - 5293 >= 0 ? "+" : ""}${lc.bytes.length - 5293} B)`,
      },
    });
  }

  // =========================================================================
  // 4. ML-DSA-65 (0x71) — Single bit-flip mutations across all structural regions
  // =========================================================================
  const mlBitflips = [
    { suffix: "pk-rho-start", offset: 0, mask: 0x01, label: "PK.rho byte 0 bit 0" },
    { suffix: "pk-rho-end", offset: 31, mask: 0x80, label: "PK.rho byte 31 bit 7" },
    { suffix: "pk-t1-start", offset: 32, mask: 0x01, label: "PK.t1 byte 32 bit 0" },
    { suffix: "pk-t1-mid", offset: 976, mask: 0x10, label: "PK.t1 byte 976 bit 4" },
    { suffix: "pk-t1-end", offset: 1951, mask: 0x80, label: "PK.t1 byte 1951 bit 7" },
    { suffix: "msg-start", offset: 1952, mask: 0x01, label: "Message byte 0 bit 0" },
    { suffix: "msg-mid", offset: 1967, mask: 0x08, label: "Message byte 15 bit 3" },
    { suffix: "msg-end", offset: 1983, mask: 0x80, label: "Message byte 31 bit 7" },
    { suffix: "sig-ctilde-start", offset: 1984, mask: 0x01, label: "Sig.c~ byte 0 bit 0" },
    { suffix: "sig-z-start", offset: 2032, mask: 0x04, label: "Sig.z byte 0 bit 2" },
    { suffix: "sig-z-mid", offset: 3600, mask: 0x40, label: "Sig.z mid byte 3600 bit 6" },
    { suffix: "sig-h-end", offset: 5292, mask: 0x01, label: "Sig.h final hint count byte 5292 bit 0" },
  ];

  for (const bf of mlBitflips) {
    const mutated = new Uint8Array(mlBaseInput);
    const orig = mutated[bf.offset];
    mutated[bf.offset] = orig ^ bf.mask;
    const reg = findRegion("mldsa65", bf.offset);
    addVector({
      alg: "mldsa65",
      id: `mldsa65-flip-${bf.suffix}`,
      name: `bitflip/mldsa65 ${bf.label}`,
      category: "bitflip-mutation",
      source: "Surgical single-bit mutation suite",
      why: `Flips 1 bit (XOR 0x${bf.mask.toString(16).padStart(2, "0")}) at input offset ${bf.offset} inside ${reg.label}; must reject.`,
      inputBytes: mutated,
      expectedBool: false,
      mutation: {
        kind: "bitflip",
        region: reg.key,
        regionLabel: reg.label,
        offset: bf.offset,
        originalByte: orig,
        mutatedByte: mutated[bf.offset],
        xorMask: bf.mask,
        detail: `Offset ${bf.offset} (${reg.label}): 0x${orig.toString(16).padStart(2, "0")} -> 0x${mutated[bf.offset].toString(16).padStart(2, "0")} (XOR 0x${bf.mask.toString(16).padStart(2, "0")})`,
        snippet: makeSnippet(mutated, bf.offset, 16),
      },
    });
  }

  // =========================================================================
  // 5. ML-DSA-65 (0x71) — Adversarial encodings & domain-separation edge cases
  // =========================================================================
  // 5a. Hint count > omega (55): last byte sig[3308] (input offset 5292) = 56
  {
    const m = new Uint8Array(mlBaseInput);
    const orig = m[5292];
    m[5292] = 56;
    addVector({
      alg: "mldsa65",
      id: "mldsa65-adv-hint-overflow-56",
      name: "adversarial/mldsa65 hint count = 56 (> omega=55)",
      category: "encoding-adversarial",
      source: "FIPS 204 HintBitUnpack boundary suite",
      why: "Sets cumulative hint count to 56 (exceeds ML-DSA-65 max omega=55); tests strict HintBitUnpack rejection.",
      inputBytes: m,
      expectedBool: false,
      mutation: {
        kind: "encoding",
        region: "sig_h",
        regionLabel: "Sig.h (hints 61B)",
        offset: 5292,
        originalByte: orig,
        mutatedByte: 56,
        detail: "Set hint count byte [5292] to 56 (> omega=55)",
        snippet: makeSnippet(m, 5292, 16),
      },
    });
  }
  // 5b. Hint count = 255
  {
    const m = new Uint8Array(mlBaseInput);
    const orig = m[5292];
    m[5292] = 0xff;
    addVector({
      alg: "mldsa65",
      id: "mldsa65-adv-hint-overflow-ff",
      name: "adversarial/mldsa65 hint count = 0xFF",
      category: "encoding-adversarial",
      source: "FIPS 204 HintBitUnpack boundary suite",
      why: "Sets cumulative hint count to 255; catches unchecked uint8 slice indexing in hint unpackers.",
      inputBytes: m,
      expectedBool: false,
      mutation: {
        kind: "encoding",
        region: "sig_h",
        regionLabel: "Sig.h (hints 61B)",
        offset: 5292,
        originalByte: orig,
        mutatedByte: 0xff,
        detail: "Set hint count byte [5292] to 0xFF",
        snippet: makeSnippet(m, 5292, 16),
      },
    });
  }
  // 5c. Non-monotonic hint cumulative counts: h[omega+0] = 20, h[omega+1] = 10
  {
    const m = new Uint8Array(mlBaseInput);
    const base = 1984 + 3309 - 6; // 5287: start of 6 cumulative count bytes
    const orig = m[base];
    m[base] = 20;
    m[base + 1] = 10;
    addVector({
      alg: "mldsa65",
      id: "mldsa65-adv-hint-non-monotonic",
      name: "adversarial/mldsa65 non-monotonic hint counts",
      category: "encoding-adversarial",
      source: "FIPS 204 HintBitUnpack ordering suite",
      why: "Sets hint cumulative count k[0]=20 > k[1]=10; FIPS 204 requires non-decreasing cumulative counts.",
      inputBytes: m,
      expectedBool: false,
      mutation: {
        kind: "encoding",
        region: "sig_h",
        regionLabel: "Sig.h (hints 61B)",
        offset: base,
        originalByte: orig,
        mutatedByte: 20,
        detail: `Set h[omega+0]=20, h[omega+1]=10 at offsets ${base}..${base + 1}`,
        snippet: makeSnippet(m, base, 16),
      },
    });
  }
  // 5d. Non-zero trailing padding in unused hint slots
  {
    const m = new Uint8Array(mlBaseInput);
    const hintStart = 5232; // 1984 + 3248
    const totalHints = m[5292];
    const padOffset = hintStart + Math.min(totalHints, 54);
    const orig = m[padOffset];
    m[padOffset] = 0x01;
    addVector({
      alg: "mldsa65",
      id: "mldsa65-adv-hint-nonzero-pad",
      name: "adversarial/mldsa65 non-zero unused hint padding",
      category: "encoding-adversarial",
      source: "FIPS 204 HintBitUnpack malleability suite",
      why: `Writes 0x01 into unused hint padding slot (offset ${padOffset}); prevents signature malleability.`,
      inputBytes: m,
      expectedBool: false,
      mutation: {
        kind: "encoding",
        region: "sig_h",
        regionLabel: "Sig.h (hints 61B)",
        offset: padOffset,
        originalByte: orig,
        mutatedByte: 0x01,
        detail: `Non-zero byte 0x01 in unused hint padding slot at offset ${padOffset}`,
        snippet: makeSnippet(m, padOffset, 16),
      },
    });
  }
  // 5e. Signature z polynomial saturated to 0xFF (norm bound violation)
  {
    const m = new Uint8Array(mlBaseInput);
    for (let i = 2032; i < 2064; i++) m[i] = 0xff;
    addVector({
      alg: "mldsa65",
      id: "mldsa65-adv-z-norm-overflow",
      name: "adversarial/mldsa65 Sig.z high-bit / norm saturation",
      category: "encoding-adversarial",
      source: "FIPS 204 ||z||_inf < gamma1 - beta suite",
      why: "Saturates first 32 bytes of Sig.z to 0xFF to exercise z-coefficient infinity-norm rejection.",
      inputBytes: m,
      expectedBool: false,
      mutation: {
        kind: "encoding",
        region: "sig_z",
        regionLabel: "Sig.z (3200B)",
        offset: 2032,
        originalByte: mlBaseInput[2032],
        mutatedByte: 0xff,
        detail: "Filled Sig.z bytes [2032..2063] with 0xFF",
        snippet: makeSnippet(m, 2048, 20),
      },
    });
  }
  // 5f. Non-empty context signature (BEP-736 requires Pure mode with empty context)
  {
    const ctxSig = ml_dsa65.sign(mlBaseMsg, mlKeyA.secretKey, {
      context: new TextEncoder().encode("BEP-736-ctx"),
    });
    const m = concatBytes(mlKeyA.publicKey, mlBaseMsg, ctxSig);
    addVector({
      alg: "mldsa65",
      id: "mldsa65-adv-nonempty-ctx",
      name: "adversarial/mldsa65 valid signature with non-empty context",
      category: "encoding-adversarial",
      source: "BEP-736 §4.2 empty-context domain separation",
      why: "Valid FIPS 204 signature signed with context='BEP-736-ctx'; BEP-736 enforces empty context so 0x71 must return 0.",
      inputBytes: m,
      expectedBool: false,
      mutation: {
        kind: "domain-separation",
        region: "sig_ctilde",
        regionLabel: "Sig.c~ (48B)",
        offset: 1984,
        detail: "Signed with non-empty context 'BEP-736-ctx' instead of empty context",
        snippet: makeSnippet(m, 1984, 16),
      },
    });
  }
  // 5g. All-zero 5,293-byte input
  addVector({
    alg: "mldsa65",
    id: "mldsa65-adv-all-zero",
    name: "adversarial/mldsa65 all-zero 5,293-byte payload",
    category: "encoding-adversarial",
    source: "Degenerate input suite",
    why: "Exact-length 5,293 bytes of 0x00; must cleanly return 0 without dividing by zero or accepting trivial keys.",
    inputBytes: new Uint8Array(5293).fill(0x00),
    expectedBool: false,
    mutation: {
      kind: "degenerate",
      region: "pk_rho",
      regionLabel: "All regions",
      offset: 0,
      detail: "5,293 bytes of 0x00",
    },
  });
  // 5h. All-0xFF 5,293-byte input
  addVector({
    alg: "mldsa65",
    id: "mldsa65-adv-all-ff",
    name: "adversarial/mldsa65 all-0xFF 5,293-byte payload",
    category: "encoding-adversarial",
    source: "Degenerate input suite",
    why: "Exact-length 5,293 bytes of 0xFF; triggers max field/hint values across every unpacked structure.",
    inputBytes: new Uint8Array(5293).fill(0xff),
    expectedBool: false,
    mutation: {
      kind: "degenerate",
      region: "pk_rho",
      regionLabel: "All regions",
      offset: 0,
      detail: "5,293 bytes of 0xFF",
    },
  });
  // 5i. Wrong byte order (pk || sig || msg instead of BEP-736's pk || msg || sig)
  addVector({
    alg: "mldsa65",
    id: "mldsa65-adv-wrong-order",
    name: "adversarial/mldsa65 wrong layout (pk || sig || msg)",
    category: "encoding-adversarial",
    source: "BEP-736 §4.2 layout order check",
    why: "Valid key, message, and signature concatenated as pk||sig||msg instead of BEP-736's pk||msg||sig; must reject.",
    inputBytes: concatBytes(mlKeyA.publicKey, mlBaseSig, mlBaseMsg),
    expectedBool: false,
    mutation: {
      kind: "layout-order",
      region: "msg",
      regionLabel: "Message / Signature swap",
      offset: 1952,
      detail: "Concatenated as pk || sig || msg instead of pk || msg || sig",
    },
  });
  // 5j. Swapped keypair (Key A's valid signature verified under Key B's public key)
  addVector({
    alg: "mldsa65",
    id: "mldsa65-adv-swapped-pubkey",
    name: "adversarial/mldsa65 valid sig under wrong public key",
    category: "encoding-adversarial",
    source: "Key-binding check",
    why: "Valid ML-DSA-65 signature from Key A paired with Key B's public key; must return 0.",
    inputBytes: concatBytes(mlKeyB.publicKey, mlBaseMsg, mlBaseSig),
    expectedBool: false,
    mutation: {
      kind: "swapped-key",
      region: "pk_rho",
      regionLabel: "PK (Key B instead of Key A)",
      offset: 0,
      detail: "Replaced Key A pubkey with Key B pubkey",
    },
  });

  // =========================================================================
  // 6. SLH-DSA-SHA2-128s (0x72) — Local deterministic KATs (8 valid cases)
  // =========================================================================
  const slhKeyA = slh_dsa_sha2_128s.keygen(deterministicSeed("slhdsa-key-A", 48));
  const slhKeyB = slh_dsa_sha2_128s.keygen(deterministicSeed("slhdsa-key-B", 48));
  const slhKeyC = slh_dsa_sha2_128s.keygen(deterministicSeed("slhdsa-key-C", 48));

  const slhKatSpecs = [
    {
      suffix: "std-1",
      label: "Key A standard SHA-256 digest",
      key: slhKeyA,
      msg: sha256("BEP-736 SLH-DSA-SHA2-128s conformance message #1"),
      why: "Baseline deterministic FIPS 205 SLH-DSA-SHA2-128s valid signature over a 32-byte digest.",
    },
    {
      suffix: "all-zero-msg",
      label: "Key A all-zero 32-byte message",
      key: slhKeyA,
      msg: new Uint8Array(32).fill(0x00),
      why: "Checks all-zero 32-byte message digest verification under stateless hash-based SLH-DSA.",
    },
    {
      suffix: "all-ff-msg",
      label: "Key A all-0xFF 32-byte message",
      key: slhKeyA,
      msg: new Uint8Array(32).fill(0xff),
      why: "Checks all-0xFF 32-byte message digest verification.",
    },
    {
      suffix: "sequential-msg",
      label: "Key B sequential 0x00..0x1F message",
      key: slhKeyB,
      msg: Uint8Array.from({ length: 32 }, (_, i) => i),
      why: "Second independent test-only keypair signing ascending byte sequence 0x00..0x1F.",
    },
    {
      suffix: "alternating-msg",
      label: "Key B alternating 0xAA/0x55 message",
      key: slhKeyB,
      msg: Uint8Array.from({ length: 32 }, (_, i) => (i % 2 === 0 ? 0xaa : 0x55)),
      why: "Exercises different FORS leaf indices and hypertree paths via alternating bit pattern.",
    },
    {
      suffix: "erc4337-userop",
      label: "Key C ERC-4337 style UserOp hash",
      key: slhKeyC,
      msg: sha256("eip4337:bsc:chain97:slhdsa:userop:nonce0"),
      why: "Third independent keypair simulating an ERC-4337 smart account UserOp digest.",
    },
    {
      suffix: "high-bit-msg",
      label: "Key C high-bit-set 0x80..0x9F message",
      key: slhKeyC,
      msg: Uint8Array.from({ length: 32 }, (_, i) => 0x80 + i),
      why: "Verifies high-bit message bytes across SHA-256 compressed ADRS / FORS index extraction.",
    },
    {
      suffix: "single-bit-msg",
      label: "Key A single-bit message (LSB=1)",
      key: slhKeyA,
      msg: (() => {
        const b = new Uint8Array(32);
        b[31] = 1;
        return b;
      })(),
      why: "Checks 1-bit-different message from all-zero digest produces a distinct valid signature.",
    },
  ];

  let slhBaseInput = null;
  let slhBaseSig = null;
  let slhBaseMsg = null;

  for (const k of slhKatSpecs) {
    const sig = slh_dsa_sha2_128s.sign(k.msg, k.key.secretKey);
    const inputBytes = concatBytes(k.key.publicKey, k.msg, sig);
    if (!slhBaseInput) {
      slhBaseInput = inputBytes;
      slhBaseSig = sig;
      slhBaseMsg = k.msg;
    }
    addVector({
      alg: "slhdsa",
      id: `slhdsa-kat-${k.suffix}`,
      name: `local-kat/slhdsa-sha2-128s ${k.label}`,
      category: "local-kat-valid",
      source: "Local deterministic KAT (test-only seed, cross-checked Node 24 + @noble/post-quantum)",
      why: k.why,
      inputBytes,
      expectedBool: true,
    });
  }

  // =========================================================================
  // 7. SLH-DSA-SHA2-128s (0x72) — Length malformed cases
  // =========================================================================
  const slhLengthCases = [
    {
      suffix: "empty",
      label: "empty input (0 bytes)",
      bytes: new Uint8Array(0),
      why: "BEP-736 §4.2/§4.3: empty calldata to 0x72 must return 32-byte 0 without reverting.",
    },
    {
      suffix: "1byte",
      label: "single byte input (1 byte)",
      bytes: new Uint8Array([0x01]),
      why: "Minimal non-empty malformed calldata to 0x72; must return 0.",
    },
    {
      suffix: "pk-only",
      label: "public key only (32 bytes)",
      bytes: slhBaseInput.subarray(0, 32),
      why: "Truncated right at 32-byte public key boundary.",
    },
    {
      suffix: "pk-msg-only",
      label: "public key + message only (64 bytes)",
      bytes: slhBaseInput.subarray(0, 64),
      why: "Truncated right at message boundary (missing 7,856-byte signature).",
    },
    {
      suffix: "minus-1",
      label: "truncated by 1 byte (7,919 bytes)",
      bytes: slhBaseInput.subarray(0, 7919),
      why: "Off-by-one short input: missing only the final byte of the hypertree auth path.",
    },
    {
      suffix: "plus-1-zero",
      label: "trailing 0x00 byte (7,921 bytes)",
      bytes: concatBytes(slhBaseInput, new Uint8Array([0x00])),
      why: "Off-by-one long input with trailing zero byte: BEP-736 requires exact 7,920 bytes.",
    },
    {
      suffix: "plus-1-ff",
      label: "trailing 0xFF byte (7,921 bytes)",
      bytes: concatBytes(slhBaseInput, new Uint8Array([0xff])),
      why: "Off-by-one long input with trailing 0xFF byte.",
    },
    {
      suffix: "mldsa-len",
      label: "ML-DSA length sent to 0x72 (5,293 bytes)",
      bytes: mlBaseInput,
      why: "Cross-precompile confusion: valid 5,293-byte ML-DSA-65 calldata sent to SLH-DSA address 0x72.",
    },
    {
      suffix: "oversized-12k",
      label: "oversized input (12,000 bytes)",
      bytes: concatBytes(slhBaseInput, new Uint8Array(12000 - 7920)),
      why: "Large oversized payload verifying fixed 30,000-gas rejection and clean 0 return.",
    },
  ];

  for (const lc of slhLengthCases) {
    addVector({
      alg: "slhdsa",
      id: `slhdsa-len-${lc.suffix}`,
      name: `length/slhdsa-sha2-128s ${lc.label}`,
      category: "length-malformed",
      source: "BEP-736 §4.2 strict length suite",
      why: lc.why,
      inputBytes: lc.bytes,
      expectedBool: false,
      mutation: {
        kind: "length",
        expectedLen: 7920,
        actualLen: lc.bytes.length,
        lengthDelta: lc.bytes.length - 7920,
        region: "length",
        offset: Math.min(lc.bytes.length, 7920),
        detail: `Expected 7,920 B, got ${lc.bytes.length.toLocaleString()} B (delta ${lc.bytes.length - 7920 >= 0 ? "+" : ""}${lc.bytes.length - 7920} B)`,
      },
    });
  }

  // =========================================================================
  // 8. SLH-DSA-SHA2-128s (0x72) — Single bit-flip mutations across all FIPS 205 sections
  // =========================================================================
  const slhBitflips = [
    { suffix: "pk-seed-start", offset: 0, mask: 0x01, label: "PK.seed byte 0 bit 0" },
    { suffix: "pk-seed-end", offset: 15, mask: 0x80, label: "PK.seed byte 15 bit 7" },
    { suffix: "pk-root-start", offset: 16, mask: 0x01, label: "PK.root byte 16 bit 0" },
    { suffix: "pk-root-end", offset: 31, mask: 0x80, label: "PK.root byte 31 bit 7" },
    { suffix: "msg-start", offset: 32, mask: 0x01, label: "Message byte 0 bit 0" },
    { suffix: "msg-mid", offset: 47, mask: 0x10, label: "Message byte 15 bit 4" },
    { suffix: "msg-end", offset: 63, mask: 0x80, label: "Message byte 31 bit 7" },
    { suffix: "sig-r-start", offset: 64, mask: 0x01, label: "Sig.R randomizer byte 0 bit 0" },
    { suffix: "sig-fors-start", offset: 80, mask: 0x02, label: "Sig.FORS start byte 80 bit 1" },
    { suffix: "sig-fors-mid", offset: 1500, mask: 0x20, label: "Sig.FORS auth path byte 1500 bit 5" },
    { suffix: "sig-ht-start", offset: 3024, mask: 0x04, label: "Sig.HT WOTS+ start byte 3024 bit 2" },
    { suffix: "sig-ht-end", offset: 7919, mask: 0x80, label: "Sig.HT final byte 7919 bit 7" },
  ];

  for (const bf of slhBitflips) {
    const mutated = new Uint8Array(slhBaseInput);
    const orig = mutated[bf.offset];
    mutated[bf.offset] = orig ^ bf.mask;
    const reg = findRegion("slhdsa", bf.offset);
    addVector({
      alg: "slhdsa",
      id: `slhdsa-flip-${bf.suffix}`,
      name: `bitflip/slhdsa-sha2-128s ${bf.label}`,
      category: "bitflip-mutation",
      source: "Surgical single-bit mutation suite",
      why: `Flips 1 bit (XOR 0x${bf.mask.toString(16).padStart(2, "0")}) at input offset ${bf.offset} inside ${reg.label}; must reject.`,
      inputBytes: mutated,
      expectedBool: false,
      mutation: {
        kind: "bitflip",
        region: reg.key,
        regionLabel: reg.label,
        offset: bf.offset,
        originalByte: orig,
        mutatedByte: mutated[bf.offset],
        xorMask: bf.mask,
        detail: `Offset ${bf.offset} (${reg.label}): 0x${orig.toString(16).padStart(2, "0")} -> 0x${mutated[bf.offset].toString(16).padStart(2, "0")} (XOR 0x${bf.mask.toString(16).padStart(2, "0")})`,
        snippet: makeSnippet(mutated, bf.offset, 16),
      },
    });
  }

  // =========================================================================
  // 9. SLH-DSA-SHA2-128s (0x72) — Adversarial & cross-algorithm cases
  // =========================================================================
  // 9a. Non-empty context signature
  {
    const ctxSig = slh_dsa_sha2_128s.sign(slhBaseMsg, slhKeyA.secretKey, {
      context: new TextEncoder().encode("BEP-736-ctx"),
    });
    const m = concatBytes(slhKeyA.publicKey, slhBaseMsg, ctxSig);
    addVector({
      alg: "slhdsa",
      id: "slhdsa-adv-nonempty-ctx",
      name: "adversarial/slhdsa-sha2-128s valid signature with non-empty context",
      category: "encoding-adversarial",
      source: "BEP-736 §4.2 empty-context domain separation",
      why: "Valid FIPS 205 signature signed with context='BEP-736-ctx'; BEP-736 requires empty context so 0x72 must return 0.",
      inputBytes: m,
      expectedBool: false,
      mutation: {
        kind: "domain-separation",
        region: "sig_r",
        regionLabel: "Sig.R (16B)",
        offset: 64,
        detail: "Signed with non-empty context 'BEP-736-ctx' instead of empty context",
        snippet: makeSnippet(m, 64, 16),
      },
    });
  }
  // 9b. All-zero 7,920-byte payload
  addVector({
    alg: "slhdsa",
    id: "slhdsa-adv-all-zero",
    name: "adversarial/slhdsa-sha2-128s all-zero 7,920-byte payload",
    category: "encoding-adversarial",
    source: "Degenerate input suite",
    why: "Exact-length 7,920 bytes of 0x00; must compute root and cleanly reject with 0.",
    inputBytes: new Uint8Array(7920).fill(0x00),
    expectedBool: false,
    mutation: {
      kind: "degenerate",
      region: "pk_seed",
      regionLabel: "All regions",
      offset: 0,
      detail: "7,920 bytes of 0x00",
    },
  });
  // 9c. All-0xFF 7,920-byte payload
  addVector({
    alg: "slhdsa",
    id: "slhdsa-adv-all-ff",
    name: "adversarial/slhdsa-sha2-128s all-0xFF 7,920-byte payload",
    category: "encoding-adversarial",
    source: "Degenerate input suite",
    why: "Exact-length 7,920 bytes of 0xFF; must cleanly reject with 0.",
    inputBytes: new Uint8Array(7920).fill(0xff),
    expectedBool: false,
    mutation: {
      kind: "degenerate",
      region: "pk_seed",
      regionLabel: "All regions",
      offset: 0,
      detail: "7,920 bytes of 0xFF",
    },
  });
  // 9d. Wrong layout order (pk || sig || msg)
  addVector({
    alg: "slhdsa",
    id: "slhdsa-adv-wrong-order",
    name: "adversarial/slhdsa-sha2-128s wrong layout (pk || sig || msg)",
    category: "encoding-adversarial",
    source: "BEP-736 §4.2 layout order check",
    why: "Valid key, message, and signature concatenated as pk||sig||msg instead of BEP-736's pk||msg||sig.",
    inputBytes: concatBytes(slhKeyA.publicKey, slhBaseSig, slhBaseMsg),
    expectedBool: false,
    mutation: {
      kind: "layout-order",
      region: "msg",
      regionLabel: "Message / Signature swap",
      offset: 32,
      detail: "Concatenated as pk || sig || msg instead of pk || msg || sig",
    },
  });
  // 9e. Swapped keypair
  addVector({
    alg: "slhdsa",
    id: "slhdsa-adv-swapped-pubkey",
    name: "adversarial/slhdsa-sha2-128s valid sig under wrong public key",
    category: "encoding-adversarial",
    source: "Key-binding check",
    why: "Valid SLH-DSA signature from Key A paired with Key B's 32-byte public key; must return 0.",
    inputBytes: concatBytes(slhKeyB.publicKey, slhBaseMsg, slhBaseSig),
    expectedBool: false,
    mutation: {
      kind: "swapped-key",
      region: "pk_seed",
      regionLabel: "PK (Key B instead of Key A)",
      offset: 0,
      detail: "Replaced Key A pubkey with Key B pubkey",
    },
  });
  // 9f. Cross-algorithm pubkey confusion (first 32 bytes of ML-DSA-65 pubkey)
  addVector({
    alg: "slhdsa",
    id: "slhdsa-adv-cross-alg-pk",
    name: "adversarial/slhdsa-sha2-128s ML-DSA-65 rho seed used as SLH-DSA pubkey",
    category: "encoding-adversarial",
    source: "Cross-algorithm confusion check",
    why: "Passes first 32 bytes of an ML-DSA-65 public key as the 32-byte SLH-DSA public key; must return 0.",
    inputBytes: concatBytes(mlKeyA.publicKey.subarray(0, 32), slhBaseMsg, slhBaseSig),
    expectedBool: false,
    mutation: {
      kind: "cross-algorithm",
      region: "pk_seed",
      regionLabel: "PK (ML-DSA-65 rho seed)",
      offset: 0,
      detail: "Substituted ML-DSA-65 32-byte rho seed as SLH-DSA public key",
    },
  });
  // 9g. Zeroed FORS section
  {
    const m = new Uint8Array(slhBaseInput);
    m.fill(0, 80, 3024);
    addVector({
      alg: "slhdsa",
      id: "slhdsa-adv-zero-fors",
      name: "adversarial/slhdsa-sha2-128s zeroed FORS section",
      category: "encoding-adversarial",
      source: "FIPS 205 FORS integrity suite",
      why: "Zeros all 2,944 bytes of SIG_FORS while keeping valid R, PK, message, and Hypertree.",
      inputBytes: m,
      expectedBool: false,
      mutation: {
        kind: "encoding",
        region: "sig_fors",
        regionLabel: "Sig.FORS (2944B)",
        offset: 80,
        originalByte: slhBaseInput[80],
        mutatedByte: 0,
        detail: "Zeroed bytes [80..3023] (entire SIG_FORS)",
        snippet: makeSnippet(m, 80, 16),
      },
    });
  }
  // 9h. Zeroed Hypertree section
  {
    const m = new Uint8Array(slhBaseInput);
    m.fill(0, 3024, 7920);
    addVector({
      alg: "slhdsa",
      id: "slhdsa-adv-zero-ht",
      name: "adversarial/slhdsa-sha2-128s zeroed Hypertree section",
      category: "encoding-adversarial",
      source: "FIPS 205 Hypertree integrity suite",
      why: "Zeros all 4,896 bytes of SIG_HT while keeping valid R, PK, message, and FORS.",
      inputBytes: m,
      expectedBool: false,
      mutation: {
        kind: "encoding",
        region: "sig_ht",
        regionLabel: "Sig.HT (4896B)",
        offset: 3024,
        originalByte: slhBaseInput[3024],
        mutatedByte: 0,
        detail: "Zeroed bytes [3024..7919] (entire SIG_HT)",
        snippet: makeSnippet(m, 3024, 16),
      },
    });
  }

  // Write BSC-native precompile JSON files (exact schema of core/vm/testdata/precompiles/p256Verify.json)
  const mlBsc = vectors
    .filter((v) => v.alg === "mldsa65")
    .map((v) => ({
      Input: v.input,
      Expected: v.expected,
      Gas: v.gas,
      Name: v.name,
      NoBenchmark: !v.expectedBool,
    }));

  const slhBsc = vectors
    .filter((v) => v.alg === "slhdsa")
    .map((v) => ({
      Input: v.input,
      Expected: v.expected,
      Gas: v.gas,
      Name: v.name,
      NoBenchmark: !v.expectedBool,
    }));

  fs.writeFileSync(path.join(VECTORS_DIR, "mldsa65Verify.json"), JSON.stringify(mlBsc, null, 2) + "\n");
  fs.writeFileSync(path.join(VECTORS_DIR, "slhdsaSha2128sVerify.json"), JSON.stringify(slhBsc, null, 2) + "\n");

  const corpus = {
    schemaVersion: 1,
    spec: "BEP-736",
    generatedAt: new Date().toISOString(),
    verifiers: [
      { id: "nodeCrypto", name: `Node.js ${process.version} node:crypto (OpenSSL)` },
      { id: "noblePostQuantum", name: "@noble/post-quantum (pure JS)" },
    ],
    disagreements,
    summary: {
      total: vectors.length,
      mldsa65: mlBsc.length,
      slhdsa: slhBsc.length,
      valid: vectors.filter((v) => v.expectedBool).length,
      invalid: vectors.filter((v) => !v.expectedBool).length,
    },
    vectors,
  };

  const corpusStr = JSON.stringify(corpus);
  fs.writeFileSync(path.join(VECTORS_DIR, "corpus.json"), JSON.stringify(corpus, null, 2) + "\n");
  fs.writeFileSync(path.join(WEB_DATA_DIR, "corpus.json"), corpusStr);

  console.log("Generated vector corpus:", corpus.summary, "disagreements:", disagreements);
  const byCat = {};
  for (const v of vectors) {
    const k = `${v.alg}:${v.category}`;
    byCat[k] = (byCat[k] || 0) + 1;
  }
  console.log("By category:", byCat);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
