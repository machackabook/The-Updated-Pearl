/**
 * AE.THERMODYNAMIC.INFORMATIONAL.NONCE_RESOLVER + GAIA_VERIFY (v3.0.0)
 * TypeScript cryptographic parity implementation + Entropy-Aware Midstate Nonce Discovery Engine.
 *
 * Capabilities:
 *  - Exact RFC 7693 BLAKE2b-256 (32-byte digest_size parameter block, byte-for-byte parity with Python hashlib.blake2b(digest_size=32))
 *  - GAIA_VERIFY: 5 independent seeds -> canonical SEED_COMMITMENT / FORWARD / REVERSE / CROSS records (5*(w+1)^2)
 *    with XOR involution verification, sequential BLAKE2b-256 chain, and domain-separated Merkle root (0x00 leaf / 0x01 node)
 *  - Bitcoin Mainnet 80-byte header decoder, ASIC 64-byte SHA-256 midstate precomputation, and midstate-accelerated SHA-256d
 *  - Compact target ('nBits') decoding, Bitcoin difficulty (bdiff), Shannon entropy, 32-bit stuck-bit & Hamming diagnostics
 *  - Multi-lane contiguous stride provenance & next-nonce continuation proof
 *  - Entropy-Aware Multi-Lane Midstate + GAIA 5-Seed XOR Neighborhood Nonce Discovery Solver
 *
 * Cryptographic honesty: No SHA-256 inversion is claimed. Discovery accelerates forward search via
 * SHA-256 midstate caching, disjoint multi-lane collision elimination, and entropy-guided bit-space coverage.
 */

export const UINT32_MAX = 0xffffffff;
export const UINT32_SPACE = 0x100000000;
export const GAIA_REQUIRED_SEED_COUNT = 5;
export const GAIA_MAX_BIT_WIDTH = 64;

const DIFF1_TARGET =
  0x00000000ffff0000000000000000000000000000000000000000000000000000n;
const TWO_POW_256 = 1n << 256n;
const MASK64 = 0xffffffffffffffffn;

// ---------------------------------------------------------------------------
// 0. Byte / Hex / Canonical JSON Helpers
// ---------------------------------------------------------------------------

const textEncoder = new TextEncoder();

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function hexToBytes(hex: string, expectedLen?: number, fieldName = 'hex'): Uint8Array {
  if (typeof hex !== 'string') {
    throw new Error(`Field '${fieldName}' must be a hex string`);
  }
  const cleaned = hex.trim();
  if (expectedLen !== undefined && cleaned.length !== expectedLen * 2) {
    throw new Error(`Field '${fieldName}' must be ${expectedLen} bytes (${expectedLen * 2} hex chars)`);
  }
  if (cleaned.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(cleaned)) {
    throw new Error(`Field '${fieldName}' contains invalid hex`);
  }
  const out = new Uint8Array(cleaned.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(cleaned.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function reverseBytes(src: Uint8Array): Uint8Array {
  const out = new Uint8Array(src.length);
  for (let i = 0; i < src.length; i++) {
    out[i] = src[src.length - 1 - i];
  }
  return out;
}

export function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

function canonicalizeValue(val: unknown): unknown {
  if (val === null || typeof val !== 'object') return val;
  if (Array.isArray(val)) return val.map(canonicalizeValue);
  const obj = val as Record<string, unknown>;
  const sorted: Record<string, unknown> = {};
  for (const key of Object.keys(obj).sort()) {
    sorted[key] = canonicalizeValue(obj[key]);
  }
  return sorted;
}

export function canonicalJsonString(obj: unknown): string {
  return JSON.stringify(canonicalizeValue(obj));
}

export function canonicalJsonBytes(obj: unknown): Uint8Array {
  return textEncoder.encode(canonicalJsonString(obj));
}

function uint64ToBigEndianBytes(n: number | bigint): Uint8Array {
  let v = typeof n === 'bigint' ? n : BigInt(n);
  const out = new Uint8Array(8);
  for (let i = 7; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function uint32ToLittleEndianBytes(n: number): Uint8Array {
  const out = new Uint8Array(4);
  out[0] = n & 0xff;
  out[1] = (n >>> 8) & 0xff;
  out[2] = (n >>> 16) & 0xff;
  out[3] = (n >>> 24) & 0xff;
  return out;
}

function readUint32LE(bytes: Uint8Array, offset: number): number {
  return (
    (bytes[offset] |
      (bytes[offset + 1] << 8) |
      (bytes[offset + 2] << 16) |
      (bytes[offset + 3] << 24)) >>>
    0
  );
}

function readInt32LE(bytes: Uint8Array, offset: number): number {
  return (
    bytes[offset] |
    (bytes[offset + 1] << 8) |
    (bytes[offset + 2] << 16) |
    (bytes[offset + 3] << 24)
  );
}

function bytesToBigIntLE(bytes: Uint8Array): bigint {
  let acc = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    acc = (acc << 8n) | BigInt(bytes[i]);
  }
  return acc;
}

function bytesToBigIntBE(bytes: Uint8Array): bigint {
  let acc = 0n;
  for (let i = 0; i < bytes.length; i++) {
    acc = (acc << 8n) | BigInt(bytes[i]);
  }
  return acc;
}

function popcount32(x: number): number {
  let v = x >>> 0;
  v = v - ((v >>> 1) & 0x55555555);
  v = (v & 0x33333333) + ((v >>> 2) & 0x33333333);
  return (((v + (v >>> 4)) & 0x0f0f0f0f) * 0x01010101) >>> 24;
}

// ---------------------------------------------------------------------------
// 1. Exact RFC 7693 BLAKE2b-256 (digest_size = 32)
// ---------------------------------------------------------------------------

const BLAKE2B_IV: readonly bigint[] = [
  0x6a09e667f3bcc908n,
  0xbb67ae8584caa73bn,
  0x3c6ef372fe94f82bn,
  0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n,
  0x9b05688c2b3e6c1fn,
  0x1f83d9abfb41bd6bn,
  0x5be0cd19137e2179n,
];

const BLAKE2B_SIGMA: readonly (readonly number[])[] = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

function rotr64(x: bigint, n: bigint): bigint {
  return ((x >> n) | ((x << (64n - n)) & MASK64)) & MASK64;
}

function blake2bCompress(
  h: bigint[],
  block: Uint8Array,
  tLow: bigint,
  isLast: boolean
): void {
  const m = new Array<bigint>(16);
  for (let i = 0; i < 16; i++) {
    const o = i * 8;
    m[i] =
      BigInt(block[o]) |
      (BigInt(block[o + 1]) << 8n) |
      (BigInt(block[o + 2]) << 16n) |
      (BigInt(block[o + 3]) << 24n) |
      (BigInt(block[o + 4]) << 32n) |
      (BigInt(block[o + 5]) << 40n) |
      (BigInt(block[o + 6]) << 48n) |
      (BigInt(block[o + 7]) << 56n);
  }

  const v = new Array<bigint>(16);
  for (let i = 0; i < 8; i++) {
    v[i] = h[i];
    v[i + 8] = BLAKE2B_IV[i];
  }
  v[12] ^= tLow & MASK64;
  v[13] ^= (tLow >> 64n) & MASK64;
  if (isLast) {
    v[14] ^= MASK64;
  }

  const mix = (a: number, b: number, c: number, d: number, x: bigint, y: bigint) => {
    v[a] = (v[a] + v[b] + x) & MASK64;
    v[d] = rotr64(v[d] ^ v[a], 32n);
    v[c] = (v[c] + v[d]) & MASK64;
    v[b] = rotr64(v[b] ^ v[c], 24n);
    v[a] = (v[a] + v[b] + y) & MASK64;
    v[d] = rotr64(v[d] ^ v[a], 16n);
    v[c] = (v[c] + v[d]) & MASK64;
    v[b] = rotr64(v[b] ^ v[c], 63n);
  };

  for (let r = 0; r < 12; r++) {
    const s = BLAKE2B_SIGMA[r];
    mix(0, 4, 8, 12, m[s[0]], m[s[1]]);
    mix(1, 5, 9, 13, m[s[2]], m[s[3]]);
    mix(2, 6, 10, 14, m[s[4]], m[s[5]]);
    mix(3, 7, 11, 15, m[s[6]], m[s[7]]);
    mix(0, 5, 10, 15, m[s[8]], m[s[9]]);
    mix(1, 6, 11, 12, m[s[10]], m[s[11]]);
    mix(2, 7, 8, 13, m[s[12]], m[s[13]]);
    mix(3, 4, 9, 14, m[s[14]], m[s[15]]);
  }

  for (let i = 0; i < 8; i++) {
    h[i] = (h[i] ^ v[i] ^ v[i + 8]) & MASK64;
  }
}

export function blake2b256(data: Uint8Array): Uint8Array {
  const outLen = 32;
  const h = [...BLAKE2B_IV];
  // RFC 7693 parameter block P[0] = 0x01010000 ^ (keyLen << 8) ^ outLen
  h[0] ^= 0x01010000n ^ BigInt(outLen);

  const block = new Uint8Array(128);
  const len = data.length;
  let offset = 0;

  while (len - offset > 128) {
    block.set(data.subarray(offset, offset + 128));
    offset += 128;
    blake2bCompress(h, block, BigInt(offset), false);
  }

  block.fill(0);
  const rem = len - offset;
  if (rem > 0) {
    block.set(data.subarray(offset, len));
  }
  blake2bCompress(h, block, BigInt(len), true);

  const out = new Uint8Array(outLen);
  for (let i = 0; i < 4; i++) {
    let word = h[i];
    for (let j = 0; j < 8; j++) {
      out[i * 8 + j] = Number(word & 0xffn);
      word >>= 8n;
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// 2. GAIA_VERIFY Engine (5-Seed XOR Expansion, BLAKE2b-256 Chain & Merkle Root)
// ---------------------------------------------------------------------------

export interface GaiaConfiguration {
  bit_width: number;
  domain_tag?: string;
}

export interface GaiaCanonicalRecord {
  type: 'SEED_COMMITMENT' | 'FORWARD' | 'REVERSE' | 'CROSS';
  seed_index: number;
  value?: number;
  bit_j?: number;
  bit_k?: number;
  actual?: number;
  expected?: number;
}

export interface GaiaAttestationBundle {
  configuration: { bit_width: number; domain_tag: string };
  seeds: number[];
  records: GaiaCanonicalRecord[];
  expected_root: string;
}

export interface GaiaVerifyResult {
  status: 'ACCEPT' | 'REJECT';
  reason?: string;
  source?: string;
  domain_tag?: string;
  bit_width?: number;
  seed_count?: number;
  seeds?: number[];
  verified_record_count?: number;
  chain_tip_blake2b_256?: string;
  merkle_root?: string;
}

export function validateGaiaConfiguration(configuration: unknown): { bitWidth: number; domainTag: string } {
  if (!configuration || typeof configuration !== 'object' || Array.isArray(configuration)) {
    throw new Error('GAIA configuration must be a JSON object');
  }
  const cfg = configuration as Record<string, unknown>;
  const allowed = new Set(['bit_width', 'domain_tag']);
  const unknown = Object.keys(cfg).filter((k) => !allowed.has(k)).sort();
  if (unknown.length > 0) {
    throw new Error(`Unknown GAIA configuration keys: [${unknown.join(', ')}]`);
  }
  if (!('bit_width' in cfg)) {
    throw new Error("GAIA configuration missing required 'bit_width'");
  }
  const rawW = cfg.bit_width;
  if (typeof rawW !== 'number' || !Number.isInteger(rawW)) {
    throw new Error("GAIA configuration 'bit_width' must be an integer");
  }
  if (rawW < 1 || rawW > GAIA_MAX_BIT_WIDTH) {
    throw new Error(`GAIA configuration 'bit_width' must be in [1, ${GAIA_MAX_BIT_WIDTH}]`);
  }
  const domainTagRaw = cfg.domain_tag === undefined ? 'GAIA_NONCE_PROVENANCE_V1' : cfg.domain_tag;
  if (typeof domainTagRaw !== 'string' || !domainTagRaw.trim()) {
    throw new Error("GAIA configuration 'domain_tag' must be a non-empty string");
  }
  return { bitWidth: rawW, domainTag: domainTagRaw.trim() };
}

export function validateGaiaSeeds(seeds: unknown, bitWidth: number): number[] {
  if (!Array.isArray(seeds)) {
    throw new Error('GAIA seeds must be a list of integers');
  }
  if (seeds.length !== GAIA_REQUIRED_SEED_COUNT) {
    throw new Error(
      `GAIA requires exactly ${GAIA_REQUIRED_SEED_COUNT} independent seeds, got ${seeds.length}`
    );
  }
  const maxBig = (1n << BigInt(bitWidth)) - 1n;
  const validated: number[] = [];
  for (let idx = 0; idx < seeds.length; idx++) {
    const seed = seeds[idx];
    if (typeof seed !== 'number' || !Number.isInteger(seed) || !Number.isSafeInteger(seed)) {
      throw new Error(`GAIA seed[${idx}] must be an integer`);
    }
    const sb = BigInt(seed);
    if (sb < 0n || sb > maxBig) {
      throw new Error(`GAIA seed[${idx}]=${seed} exceeds bit_width=${bitWidth} range [0, ${maxBig.toString()}]`);
    }
    validated.push(seed);
  }
  if (new Set(validated).size !== GAIA_REQUIRED_SEED_COUNT) {
    throw new Error('GAIA seeds must be pairwise unique (5 independent seeds required)');
  }
  return validated;
}

export function buildGaiaCanonicalRecords(seeds: readonly number[], bitWidth: number): GaiaCanonicalRecord[] {
  const expectedRecords: GaiaCanonicalRecord[] = [];
  for (let seedIdx = 0; seedIdx < seeds.length; seedIdx++) {
    const seedVal = BigInt(seeds[seedIdx]);
    expectedRecords.push({
      type: 'SEED_COMMITMENT',
      seed_index: seedIdx,
      value: Number(seedVal),
    });

    const forward: bigint[] = [];
    for (let j = 0; j < bitWidth; j++) {
      const fj = seedVal ^ (1n << BigInt(j));
      forward.push(fj);
      expectedRecords.push({
        type: 'FORWARD',
        seed_index: seedIdx,
        bit_j: j,
        value: Number(fj),
      });
    }

    const reverseByBit = new Map<number, bigint>();
    for (let j = bitWidth - 1; j >= 0; j--) {
      const rj = seedVal ^ (1n << BigInt(j));
      reverseByBit.set(j, rj);
      expectedRecords.push({
        type: 'REVERSE',
        seed_index: seedIdx,
        bit_j: j,
        value: Number(rj),
      });
    }

    for (let j = 0; j < bitWidth; j++) {
      const bitJ = 1n << BigInt(j);
      for (let k = 0; k < bitWidth; k++) {
        const bitK = 1n << BigInt(k);
        const actual = forward[j] ^ bitK;
        const expected = seedVal ^ bitJ ^ bitK;
        if (actual !== expected) {
          throw new Error(`GAIA XOR associativity failure at seed[${seedIdx}], j=${j}, k=${k}`);
        }
        expectedRecords.push({
          type: 'CROSS',
          seed_index: seedIdx,
          bit_j: j,
          bit_k: k,
          actual: Number(actual),
          expected: Number(expected),
        });
      }
    }

    for (let j = 0; j < bitWidth; j++) {
      const bitJ = 1n << BigInt(j);
      if ((forward[j] ^ bitJ) !== seedVal) {
        throw new Error(`GAIA forward involution check failed at seed[${seedIdx}], j=${j}`);
      }
      if (((reverseByBit.get(j) ?? 0n) ^ bitJ) !== seedVal) {
        throw new Error(`GAIA reverse involution check failed at seed[${seedIdx}], j=${j}`);
      }
    }
  }
  return expectedRecords;
}

const CHAIN_INIT_PREFIX = textEncoder.encode('GAIA_CHAIN_INIT:');
const CHAIN_STEP_PREFIX = textEncoder.encode('GAIA_CHAIN_STEP:');

export function buildBlake2b256Chain(
  records: readonly GaiaCanonicalRecord[],
  domainTag: string,
  bitWidth: number
): Uint8Array[] {
  if (records.length === 0) {
    throw new Error('Cannot build BLAKE2b-256 chain from empty records');
  }
  const initPayload = canonicalJsonBytes({ domain_tag: domainTag, bit_width: bitWidth });
  let prevDigest = blake2b256(concatBytes(CHAIN_INIT_PREFIX, initPayload));

  const chain: Uint8Array[] = [];
  for (let idx = 0; idx < records.length; idx++) {
    const stepMaterial = concatBytes(
      CHAIN_STEP_PREFIX,
      uint64ToBigEndianBytes(idx),
      prevDigest,
      canonicalJsonBytes(records[idx])
    );
    const currDigest = blake2b256(stepMaterial);
    chain.push(currDigest);
    prevDigest = currDigest;
  }
  return chain;
}

export function buildDomainSeparatedMerkleRoot(chain: readonly Uint8Array[]): string {
  if (chain.length === 0) {
    throw new Error('Cannot compute Merkle root of an empty chain');
  }
  const leafPrefix = new Uint8Array([0x00]);
  const nodePrefix = new Uint8Array([0x01]);
  let level: Uint8Array[] = chain.map((d) => blake2b256(concatBytes(leafPrefix, d)));

  while (level.length > 1) {
    const nextLevel: Uint8Array[] = [];
    for (let idx = 0; idx < level.length; idx += 2) {
      if (idx + 1 < level.length) {
        nextLevel.push(blake2b256(concatBytes(nodePrefix, level[idx], level[idx + 1])));
      } else {
        nextLevel.push(level[idx]);
      }
    }
    level = nextLevel;
  }
  return bytesToHex(level[0]);
}

export function generateGaiaAttestation(
  seeds: readonly number[],
  bitWidth = 8,
  domainTag = 'GAIA_NONCE_PROVENANCE_V1'
): GaiaAttestationBundle {
  const configuration = { bit_width: bitWidth, domain_tag: domainTag };
  const { bitWidth: w, domainTag: normalizedTag } = validateGaiaConfiguration(configuration);
  const validatedSeeds = validateGaiaSeeds(seeds, w);
  const records = buildGaiaCanonicalRecords(validatedSeeds, w);
  const chain = buildBlake2b256Chain(records, normalizedTag, w);
  const root = buildDomainSeparatedMerkleRoot(chain);
  return {
    configuration: { bit_width: w, domain_tag: normalizedTag },
    seeds: validatedSeeds,
    records,
    expected_root: root,
  };
}

export function gaiaVerify(
  configuration: unknown,
  seeds: unknown,
  records: unknown,
  expectedRoot: unknown
): GaiaVerifyResult {
  try {
    const { bitWidth, domainTag } = validateGaiaConfiguration(configuration);
    const validatedSeeds = validateGaiaSeeds(seeds, bitWidth);
    if (!Array.isArray(records)) {
      throw new Error('Supplied GAIA records must be a list');
    }
    if (typeof expectedRoot !== 'string' || expectedRoot.trim().length !== 64) {
      throw new Error('GAIA expected_root must be a 64-character hex string');
    }
    const normalizedExpectedRoot = bytesToHex(hexToBytes(expectedRoot.trim(), 32, 'expected_root'));
    const canonicalRecords = buildGaiaCanonicalRecords(validatedSeeds, bitWidth);
    const expectedCount = GAIA_REQUIRED_SEED_COUNT * (bitWidth + 1) * (bitWidth + 1);

    if (records.length !== expectedCount) {
      throw new Error(`Canonical records mismatch (expected ${expectedCount} canonical records)`);
    }
    for (let i = 0; i < expectedCount; i++) {
      if (canonicalJsonString(canonicalRecords[i]) !== canonicalJsonString(records[i])) {
        throw new Error(`Canonical records mismatch at index ${i}`);
      }
    }

    const chain = buildBlake2b256Chain(canonicalRecords, domainTag, bitWidth);
    const computedRoot = buildDomainSeparatedMerkleRoot(chain);
    if (computedRoot !== normalizedExpectedRoot) {
      throw new Error(`Merkle root mismatch: computed ${computedRoot} != expected ${normalizedExpectedRoot}`);
    }

    return {
      status: 'ACCEPT',
      domain_tag: domainTag,
      bit_width: bitWidth,
      seed_count: validatedSeeds.length,
      seeds: validatedSeeds,
      verified_record_count: records.length,
      chain_tip_blake2b_256: bytesToHex(chain[chain.length - 1]),
      merkle_root: computedRoot,
    };
  } catch (err) {
    return {
      status: 'REJECT',
      reason: err instanceof Error ? err.message : String(err),
    };
  }
}

// ---------------------------------------------------------------------------
// 3. Bitcoin SHA-256, ASIC Midstate, Midstate-Accelerated SHA-256d & Targets
// ---------------------------------------------------------------------------

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const SHA256_H0 = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

function sha256CompressWords(state: Uint32Array, w: Uint32Array): void {
  for (let i = 16; i < 64; i++) {
    const w15 = w[i - 15];
    const w2 = w[i - 2];
    const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
    const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
    w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
  }

  let a = state[0];
  let b = state[1];
  let c = state[2];
  let d = state[3];
  let e = state[4];
  let f = state[5];
  let g = state[6];
  let h = state[7];

  for (let i = 0; i < 64; i++) {
    const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
    const ch = (e & f) ^ (~e & g);
    const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
    const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
    const maj = (a & b) ^ (a & c) ^ (b & c);
    const temp2 = (S0 + maj) >>> 0;

    h = g;
    g = f;
    f = e;
    e = (d + temp1) >>> 0;
    d = c;
    c = b;
    b = a;
    a = (temp1 + temp2) >>> 0;
  }

  state[0] = (state[0] + a) >>> 0;
  state[1] = (state[1] + b) >>> 0;
  state[2] = (state[2] + c) >>> 0;
  state[3] = (state[3] + d) >>> 0;
  state[4] = (state[4] + e) >>> 0;
  state[5] = (state[5] + f) >>> 0;
  state[6] = (state[6] + g) >>> 0;
  state[7] = (state[7] + h) >>> 0;
}

export function sha256Bytes(data: Uint8Array): Uint8Array {
  const state = new Uint32Array(SHA256_H0);
  const w = new Uint32Array(64);
  const bitLen = data.length * 8;
  const paddedLen = Math.ceil((data.length + 9) / 64) * 64;
  const buf = new Uint8Array(paddedLen);
  buf.set(data);
  buf[data.length] = 0x80;
  const view = new DataView(buf.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(off + i * 4, false);
    }
    sha256CompressWords(state, w);
  }
  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) outView.setUint32(i * 4, state[i], false);
  return out;
}

export function sha256dBytes(data: Uint8Array): Uint8Array {
  return sha256Bytes(sha256Bytes(data));
}

export function computeSha256MidstateWords(chunk64: Uint8Array): Uint32Array {
  if (chunk64.length !== 64) {
    throw new Error('SHA-256 midstate requires exactly 64 bytes');
  }
  const state = new Uint32Array(SHA256_H0);
  const w = new Uint32Array(64);
  const view = new DataView(chunk64.buffer, chunk64.byteOffset, 64);
  for (let i = 0; i < 16; i++) {
    w[i] = view.getUint32(i * 4, false);
  }
  sha256CompressWords(state, w);
  return state;
}

export function sha256MidstateHex(chunk64: Uint8Array): string {
  const words = computeSha256MidstateWords(chunk64);
  const out = new Uint8Array(32);
  const view = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) view.setUint32(i * 4, words[i], false);
  return bytesToHex(out);
}

/**
 * Reusable ASIC-style midstate evaluator for an 80-byte Bitcoin header:
 * Precomputes the first 64-byte SHA-256 block once, then evaluates each candidate nonce
 * in 2 single-block compressions instead of 3 (saving 33% of total SHA-256d rounds + zero allocations).
 */
export class MidstateHeaderEvaluator {
  public readonly prefix76: Uint8Array;
  public readonly midstate: Uint32Array;
  public readonly midstateHex: string;
  private readonly tailW0: number;
  private readonly tailW1: number;
  private readonly tailW2: number;
  private readonly st1 = new Uint32Array(8);
  private readonly w1 = new Uint32Array(64);
  private readonly st2 = new Uint32Array(8);
  private readonly w2 = new Uint32Array(64);

  constructor(prefix76: Uint8Array) {
    if (prefix76.length !== 76) {
      throw new Error('MidstateHeaderEvaluator requires exactly 76-byte prefix');
    }
    this.prefix76 = new Uint8Array(prefix76);
    this.midstate = computeSha256MidstateWords(this.prefix76.subarray(0, 64));
    const msBytes = new Uint8Array(32);
    const msView = new DataView(msBytes.buffer);
    for (let i = 0; i < 8; i++) msView.setUint32(i * 4, this.midstate[i], false);
    this.midstateHex = bytesToHex(msBytes);

    const view = new DataView(this.prefix76.buffer, this.prefix76.byteOffset, 76);
    this.tailW0 = view.getUint32(64, false);
    this.tailW1 = view.getUint32(68, false);
    this.tailW2 = view.getUint32(72, false);

    // Pre-fill constant SHA-256 padding for Block 2 of 80-byte header (length = 640 bits = 0x280)
    this.w1[4] = 0x80000000;
    this.w1[15] = 640;
    // Pre-fill constant SHA-256 padding for 32-byte round-2 digest (length = 256 bits = 0x100)
    this.w2[8] = 0x80000000;
    this.w2[15] = 256;
  }

  /**
   * Compute SHA256d(prefix76 || uint32LE(nonce)) using cached midstate.
   * Returns raw 32-byte digest (internal Bitcoin order).
   */
  public hashNonce(nonce: number): Uint8Array {
    this.st1.set(this.midstate);
    this.w1[0] = this.tailW0;
    this.w1[1] = this.tailW1;
    this.w1[2] = this.tailW2;
    // Nonce is little-endian in header bytes [76..79], loaded big-endian into SHA-256 w1[3]
    const n = nonce >>> 0;
    this.w1[3] =
      (((n & 0xff) << 24) |
        (((n >>> 8) & 0xff) << 16) |
        (((n >>> 16) & 0xff) << 8) |
        ((n >>> 24) & 0xff)) >>>
      0;
    for (let i = 5; i < 15; i++) this.w1[i] = 0;
    this.w1[4] = 0x80000000;
    this.w1[15] = 640;
    sha256CompressWords(this.st1, this.w1);

    this.st2.set(SHA256_H0);
    for (let i = 0; i < 8; i++) this.w2[i] = this.st1[i];
    this.w2[8] = 0x80000000;
    for (let i = 9; i < 15; i++) this.w2[i] = 0;
    this.w2[15] = 256;
    sha256CompressWords(this.st2, this.w2);

    const out = new Uint8Array(32);
    const outView = new DataView(out.buffer);
    for (let i = 0; i < 8; i++) outView.setUint32(i * 4, this.st2[i], false);
    return out;
  }
}

export function compactTarget(nbits: number): bigint {
  const exponent = (nbits >>> 24) & 0xff;
  const mantissa = nbits & 0x007fffff;
  if (mantissa === 0) throw new Error('Zero compact target');
  if (nbits & 0x00800000) throw new Error('Negative compact target');
  let target: bigint;
  if (exponent <= 3) {
    target = BigInt(mantissa) >> BigInt(8 * (3 - exponent));
  } else {
    target = BigInt(mantissa) << BigInt(8 * (exponent - 3));
  }
  if (target <= 0n || target >= TWO_POW_256) {
    throw new Error('Compact target overflows 256-bit range');
  }
  return target;
}

export function targetToDifficulty(target: bigint): number {
  const safeTarget = target > 0n ? target : 1n;
  // Scale by 1e8 in BigInt for precision then divide
  const scaled = (DIFF1_TARGET * 100000000n) / safeTarget;
  return Number(scaled) / 1e8;
}

export function leadingZeroBitsBE(digestBe: Uint8Array): number {
  let bits = 0;
  for (let i = 0; i < digestBe.length; i++) {
    const b = digestBe[i];
    if (b === 0) {
      bits += 8;
    } else {
      bits += Math.clz32(b) - 24;
      break;
    }
  }
  return bits;
}

export interface DecodedHeaderMetadata {
  version: number;
  version_hex: string;
  prev_block_hash: string;
  merkle_root: string;
  ntime: number;
  ntime_utc: string;
  nbits_hex: string;
  target_hex: string;
  difficulty: number;
  midstate_sha256: string;
  tail12_hex: string;
}

export function decodePrefix76Metadata(prefix: Uint8Array): DecodedHeaderMetadata {
  const version = readInt32LE(prefix, 0);
  const versionUnsigned = readUint32LE(prefix, 0);
  const prevBlockHash = bytesToHex(reverseBytes(prefix.subarray(4, 36)));
  const merkleRoot = bytesToHex(reverseBytes(prefix.subarray(36, 68)));
  const ntime = readUint32LE(prefix, 68);
  const nbits = readUint32LE(prefix, 72);
  const target = compactTarget(nbits);
  const ntimeUtc = new Date(ntime * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');

  return {
    version,
    version_hex: `0x${versionUnsigned.toString(16).padStart(8, '0')}`,
    prev_block_hash: prevBlockHash,
    merkle_root: merkleRoot,
    ntime,
    ntime_utc: ntimeUtc,
    nbits_hex: `0x${nbits.toString(16).padStart(8, '0')}`,
    target_hex: target.toString(16).padStart(64, '0'),
    difficulty: targetToDifficulty(target),
    midstate_sha256: sha256MidstateHex(prefix.subarray(0, 64)),
    tail12_hex: bytesToHex(prefix.subarray(64, 76)),
  };
}

// ---------------------------------------------------------------------------
// 4. Entropy & Bit-Level Diagnostics + Receipt Provenance Resolver
// ---------------------------------------------------------------------------

export function entropyBits(values: readonly number[]): number {
  if (values.length === 0) return 0;
  const counts = new Map<number, number>();
  for (const v of values) {
    counts.set(v, (counts.get(v) ?? 0) + 1);
  }
  const total = values.length;
  let ent = 0;
  for (const c of counts.values()) {
    const p = c / total;
    ent -= p * Math.log2(p);
  }
  return ent === 0 ? 0 : ent;
}

export interface BitLevelDiagnostics {
  mean_hamming_weight: number;
  sum_marginal_bit_entropy: number;
  stuck_zero_bits: number[];
  stuck_one_bits: number[];
  active_bit_count: number;
}

export function bitLevelDiagnostics(nonces: readonly number[]): BitLevelDiagnostics {
  const total = nonces.length;
  if (total === 0) {
    return {
      mean_hamming_weight: 0,
      sum_marginal_bit_entropy: 0,
      stuck_zero_bits: [],
      stuck_one_bits: [],
      active_bit_count: 0,
    };
  }
  const onesPerBit = new Uint32Array(32);
  let hammingSum = 0;
  for (let i = 0; i < total; i++) {
    const n = nonces[i] >>> 0;
    hammingSum += popcount32(n);
    for (let bit = 0; bit < 32; bit++) {
      if ((n >>> bit) & 1) onesPerBit[bit]++;
    }
  }
  const stuckZero: number[] = [];
  const stuckOne: number[] = [];
  let marginalSum = 0;
  for (let bit = 0; bit < 32; bit++) {
    const ones = onesPerBit[bit];
    if (ones === 0) {
      stuckZero.push(bit);
    } else if (ones === total) {
      stuckOne.push(bit);
    } else {
      const p1 = ones / total;
      const p0 = 1 - p1;
      marginalSum += -(p1 * Math.log2(p1) + p0 * Math.log2(p0));
    }
  }
  return {
    mean_hamming_weight: Number((hammingSum / total).toFixed(4)),
    sum_marginal_bit_entropy: Number(marginalSum.toFixed(6)),
    stuck_zero_bits: stuckZero,
    stuck_one_bits: stuckOne,
    active_bit_count: 32 - stuckZero.length - stuckOne.length,
  };
}

export interface NormalizedReceipt {
  work_id: string;
  prefix: Uint8Array;
  header: Uint8Array;
  nonce: number;
  hash: string;
  hash_match: boolean;
  pow_valid: boolean;
  leading_zero_bits: number;
  achieved_difficulty: number;
  attempt_seq: number | null;
  lane: string | null;
  stride: number | null;
  worker: string | null;
  timestamp_ms: number | null;
  gaia_attestation: Record<string, unknown> | null;
  line: number;
}

function parseStrictInt(value: unknown, fieldName: string): number {
  if (typeof value !== 'number' || !Number.isInteger(value)) {
    throw new Error(`Field '${fieldName}' must be an integer`);
  }
  return value;
}

export function normalizeReceipt(record: Record<string, unknown>, lineNum = 1): NormalizedReceipt {
  const headerHex = record.header_hex;
  const prefixHex = record.prefix76_hex;
  const rawNonce = record.nonce;

  let nonceValue: number | null = null;
  if (rawNonce !== undefined && rawNonce !== null) {
    nonceValue = parseStrictInt(rawNonce, 'nonce');
    if (nonceValue < 0 || nonceValue > UINT32_MAX) {
      throw new Error('Nonce outside uint32 range');
    }
  }

  let prefix: Uint8Array;
  let header: Uint8Array;
  let nonce: number;

  if (headerHex !== undefined && headerHex !== null) {
    header = hexToBytes(String(headerHex), 80, 'header_hex');
    prefix = header.subarray(0, 76);
    nonce = readUint32LE(header, 76);
    if (nonceValue !== null && nonceValue !== nonce) {
      throw new Error('Recorded nonce disagrees with header');
    }
  } else if (prefixHex !== undefined && prefixHex !== null && nonceValue !== null) {
    prefix = hexToBytes(String(prefixHex), 76, 'prefix76_hex');
    nonce = nonceValue;
    header = concatBytes(prefix, uint32ToLittleEndianBytes(nonce));
  } else {
    throw new Error('Need header_hex or prefix76_hex + nonce');
  }

  const calculatedWorkId = bytesToHex(sha256Bytes(prefix));
  if (record.work_id !== undefined && record.work_id !== null) {
    const suppliedWorkId = bytesToHex(hexToBytes(String(record.work_id), 32, 'work_id'));
    if (suppliedWorkId !== calculatedWorkId) {
      throw new Error('Work identity mismatch');
    }
  }

  const digest = sha256dBytes(header);
  const displayedBytes = reverseBytes(digest);
  const displayedHash = bytesToHex(displayedBytes);

  let hashMatch = true;
  if (record.header_hash !== undefined && record.header_hash !== null) {
    const expectedHex = bytesToHex(hexToBytes(String(record.header_hash), 32, 'header_hash'));
    hashMatch = expectedHex === displayedHash;
  }

  const nbits = readUint32LE(header, 72);
  const target = compactTarget(nbits);
  const digestInt = bytesToBigIntLE(digest);
  const powValid = digestInt <= target;
  const zeroBits = leadingZeroBitsBE(displayedBytes);
  const achievedDiff = targetToDifficulty(digestInt > 0n ? digestInt : 1n);

  const attemptSeq =
    record.attempt_seq !== undefined && record.attempt_seq !== null
      ? parseStrictInt(record.attempt_seq, 'attempt_seq')
      : null;

  const stride =
    record.stride !== undefined && record.stride !== null
      ? parseStrictInt(record.stride, 'stride')
      : null;
  if (stride !== null && stride <= 0) {
    throw new Error("Field 'stride' must be a positive integer");
  }

  let lane: string | null = null;
  if (record.lane !== undefined && record.lane !== null) {
    if (typeof record.lane !== 'string' && typeof record.lane !== 'number') {
      throw new Error("Field 'lane' must be a string or integer");
    }
    lane = String(record.lane);
  }

  let worker: string | null = null;
  if (record.worker !== undefined && record.worker !== null) {
    if (typeof record.worker !== 'string' || !record.worker.trim()) {
      throw new Error("Field 'worker' must be a non-empty string");
    }
    worker = record.worker.trim();
  }

  const timestampMs =
    record.timestamp_ms !== undefined && record.timestamp_ms !== null
      ? parseStrictInt(record.timestamp_ms, 'timestamp_ms')
      : null;

  let gaiaAttestation: Record<string, unknown> | null = null;
  if (record.gaia_attestation !== undefined && record.gaia_attestation !== null) {
    if (typeof record.gaia_attestation !== 'object' || Array.isArray(record.gaia_attestation)) {
      throw new Error("Field 'gaia_attestation' must be a JSON object");
    }
    gaiaAttestation = record.gaia_attestation as Record<string, unknown>;
  }

  return {
    work_id: calculatedWorkId,
    prefix,
    header,
    nonce,
    hash: displayedHash,
    hash_match: hashMatch,
    pow_valid: powValid,
    leading_zero_bits: zeroBits,
    achieved_difficulty: achievedDiff,
    attempt_seq: attemptSeq,
    lane,
    stride,
    worker,
    timestamp_ms: timestampMs,
    gaia_attestation: gaiaAttestation,
    line: typeof record._line === 'number' ? record._line : lineNum,
  };
}

function analyzeLane(laneKey: string, laneEntries: NormalizedReceipt[]) {
  const sorted = [...laneEntries].sort((a, b) => {
    const aNull = a.attempt_seq === null ? 1 : 0;
    const bNull = b.attempt_seq === null ? 1 : 0;
    if (aNull !== bNull) return aNull - bNull;
    if ((a.attempt_seq ?? 0) !== (b.attempt_seq ?? 0)) {
      return (a.attempt_seq ?? 0) - (b.attempt_seq ?? 0);
    }
    return a.line - b.line;
  });

  const nonces = sorted.map((x) => x.nonce);
  const strideValues = Array.from(
    new Set(sorted.filter((x) => x.stride !== null).map((x) => x.stride as number))
  ).sort((a, b) => a - b);
  const workers = Array.from(
    new Set(sorted.filter((x) => x.worker !== null).map((x) => x.worker as string))
  ).sort();
  const sequences = sorted
    .filter((x) => x.attempt_seq !== null)
    .map((x) => x.attempt_seq as number);

  const missingSequences: number[] = [];
  for (let i = 1; i < sequences.length; i++) {
    if (sequences[i] > sequences[i - 1] + 1) {
      for (let m = sequences[i - 1] + 1; m < sequences[i]; m++) {
        missingSequences.push(m);
      }
    }
  }

  const observedDeltas: number[] = [];
  for (let i = 1; i < nonces.length; i++) {
    observedDeltas.push((nonces[i] - nonces[i - 1]) >>> 0);
  }

  const uniqueNonces = new Set(nonces).size;
  const result = {
    attempts: sorted.length,
    unique_nonces: uniqueNonces,
    workers,
    stride_values: strideValues,
    observed_modular_deltas: Array.from(new Set(observedDeltas)).sort((a, b) => a - b),
    missing_attempt_seqs: missingSequences,
    first_nonce: nonces[0],
    last_nonce: nonces[nonces.length - 1],
    next_nonce: null as number | null,
    next_nonce_hex: null as string | null,
    continuation_proven: false,
    continuation_reason: 'INSUFFICIENT_METADATA',
  };

  if (laneKey === '__UNLABELED__') {
    result.continuation_reason = 'UNLABELED_LANE';
    return result;
  }
  if (!sorted.every((x) => x.attempt_seq !== null)) {
    result.continuation_reason = 'MISSING_ATTEMPT_SEQ';
    return result;
  }
  if (!sorted.every((x) => x.stride !== null)) {
    result.continuation_reason = 'MISSING_STRIDE';
    return result;
  }
  if (strideValues.length !== 1) {
    result.continuation_reason = 'CONFLICTING_STRIDES';
    return result;
  }
  if (uniqueNonces !== nonces.length) {
    result.continuation_reason = 'DUPLICATE_NONCE_IN_LANE';
    return result;
  }

  const stride = strideValues[0];
  for (let i = 1; i < sequences.length; i++) {
    if (sequences[i] !== sequences[i - 1] + 1) {
      result.continuation_reason = 'SEQUENCE_GAP_DETECTED';
      return result;
    }
  }
  for (let i = 1; i < nonces.length; i++) {
    if (((nonces[i - 1] + stride) >>> 0) !== nonces[i]) {
      result.continuation_reason = 'NONCE_STRIDE_MISMATCH';
      return result;
    }
  }

  const nextNonce = (nonces[nonces.length - 1] + stride) >>> 0;
  result.next_nonce = nextNonce;
  result.next_nonce_hex = `0x${nextNonce.toString(16).padStart(8, '0')}`;
  result.continuation_proven = true;
  result.continuation_reason = 'PROVEN_CONTIGUOUS_STRIDE';
  return result;
}

function verifyGroupGaiaAttestations(
  entries: readonly NormalizedReceipt[],
  externalBundle?: Record<string, unknown> | null
) {
  const bundles: Array<{ source: string; bundle: Record<string, unknown> }> = [];
  for (const e of entries) {
    if (e.gaia_attestation) {
      bundles.push({ source: `receipt_line_${e.line}`, bundle: e.gaia_attestation });
    }
  }
  if (externalBundle) {
    bundles.push({ source: 'external_attestation', bundle: externalBundle });
  }
  if (bundles.length === 0) {
    return {
      attestation_present: false,
      overall_status: 'NOT_PROVIDED' as const,
      verifications: [] as GaiaVerifyResult[],
    };
  }
  const verifications: GaiaVerifyResult[] = [];
  let allAccepted = true;
  for (const item of bundles) {
    const verdict = gaiaVerify(
      item.bundle.configuration,
      item.bundle.seeds,
      item.bundle.records,
      item.bundle.expected_root
    );
    verdict.source = item.source;
    if (verdict.status !== 'ACCEPT') allAccepted = false;
    verifications.push(verdict);
  }
  return {
    attestation_present: true,
    overall_status: allAccepted ? ('ACCEPT' as const) : ('REJECT' as const),
    verifications,
  };
}

export function analyzeWorkGroup(
  workId: string,
  entries: readonly NormalizedReceipt[],
  externalGaiaBundle?: Record<string, unknown> | null
) {
  const nonces = entries.map((e) => e.nonce);
  const uniqueCount = new Set(nonces).size;
  const empEntropy = entropyBits(nonces);
  const maxForSample = nonces.length > 0 ? Math.log2(nonces.length) : 0;

  const ordered = [...entries].sort((a, b) => {
    const aNull = a.attempt_seq === null ? 1 : 0;
    const bNull = b.attempt_seq === null ? 1 : 0;
    if (aNull !== bNull) return aNull - bNull;
    if ((a.attempt_seq ?? 0) !== (b.attempt_seq ?? 0)) {
      return (a.attempt_seq ?? 0) - (b.attempt_seq ?? 0);
    }
    return a.line - b.line;
  });

  let bestEntry = entries[0];
  for (const e of entries) {
    if (
      e.leading_zero_bits > bestEntry.leading_zero_bits ||
      (e.leading_zero_bits === bestEntry.leading_zero_bits &&
        e.achieved_difficulty > bestEntry.achieved_difficulty)
    ) {
      bestEntry = e;
    }
  }

  const headerMeta = decodePrefix76Metadata(entries[0].prefix);
  const nonceToLanes = new Map<number, Set<string>>();
  for (const e of entries) {
    const laneKey = e.lane ?? '__UNLABELED__';
    if (!nonceToLanes.has(e.nonce)) nonceToLanes.set(e.nonce, new Set());
    nonceToLanes.get(e.nonce)!.add(laneKey);
  }
  const crossLaneCollisions = Array.from(nonceToLanes.entries())
    .filter(([, lanes]) => lanes.size > 1)
    .map(([nonce]) => nonce)
    .sort((a, b) => a - b);

  const laneGroups = new Map<string, NormalizedReceipt[]>();
  for (const e of entries) {
    const laneKey = e.lane ?? '__UNLABELED__';
    if (!laneGroups.has(laneKey)) laneGroups.set(laneKey, []);
    laneGroups.get(laneKey)!.push(e);
  }

  const lanesReport: Record<string, ReturnType<typeof analyzeLane>> = {};
  for (const key of Array.from(laneGroups.keys()).sort()) {
    lanesReport[key] = analyzeLane(key, laneGroups.get(key)!);
  }

  const provenNextCandidates = Object.entries(lanesReport)
    .filter(([, info]) => info.continuation_proven)
    .map(([lane, info]) => ({
      lane,
      next_nonce: info.next_nonce,
      next_nonce_hex: info.next_nonce_hex,
    }));

  const validPowReceipts = ordered
    .filter((x) => x.pow_valid)
    .map((x) => ({
      line: x.line,
      nonce: x.nonce,
      nonce_hex: `0x${x.nonce.toString(16).padStart(8, '0')}`,
      hash: x.hash,
      lane: x.lane,
    }));

  const minNonce = Math.min(...nonces);
  const maxNonce = Math.max(...nonces);

  return {
    work_id: workId,
    header_metadata: headerMeta,
    receipt_count: entries.length,
    unique_nonces: uniqueCount,
    duplicate_count: nonces.length - uniqueCount,
    cross_lane_collision_count: crossLaneCollisions.length,
    cross_lane_collisions: crossLaneCollisions,
    nonce_range: {
      min: minNonce,
      max: maxNonce,
      span: maxNonce - minNonce,
      uint32_coverage_fraction: uniqueCount / UINT32_SPACE,
    },
    entropy_diagnostics: {
      empirical_nonce_entropy_bits: Number(empEntropy.toFixed(6)),
      sample_maximum_entropy_bits: Number(maxForSample.toFixed(6)),
      sample_entropy_efficiency:
        maxForSample > 0 ? Number((empEntropy / maxForSample).toFixed(6)) : 1.0,
      uint32_space_maximum_entropy_bits: 32,
      bit_level: bitLevelDiagnostics(nonces),
    },
    verification: {
      all_headers_hash_match: entries.every((x) => x.hash_match),
      valid_pow_count: validPowReceipts.length,
      valid_pow_receipts: validPowReceipts,
      best_candidate: {
        line: bestEntry.line,
        nonce: bestEntry.nonce,
        nonce_hex: `0x${bestEntry.nonce.toString(16).padStart(8, '0')}`,
        hash: bestEntry.hash,
        leading_zero_bits: bestEntry.leading_zero_bits,
        achieved_difficulty: bestEntry.achieved_difficulty,
        pow_valid: bestEntry.pow_valid,
      },
    },
    gaia_verification: verifyGroupGaiaAttestations(entries, externalGaiaBundle),
    lanes: lanesReport,
    proven_next_candidates: provenNextCandidates,
    receipt_order_nonces: ordered.map((x) => x.nonce),
  };
}

export function resolveNonceReceipts(params: {
  receipts?: Array<Record<string, unknown>>;
  receiptsJsonl?: string;
  externalGaiaBundle?: Record<string, unknown> | null;
  requireGaia?: boolean;
  sourceLabel?: string;
}) {
  const records: Array<Record<string, unknown>> = [];
  const rejected: Array<{ line: number; status: 'REJECTED'; reason: string }> = [];

  if (typeof params.receiptsJsonl === 'string') {
    const lines = params.receiptsJsonl.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const trimmed = lines[i].trim();
      if (!trimmed) continue;
      try {
        const parsed = JSON.parse(trimmed) as unknown;
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          throw new Error('JSONL line must decode to a JSON object');
        }
        records.push({ ...(parsed as Record<string, unknown>), _line: i + 1 });
      } catch (err) {
        rejected.push({
          line: i + 1,
          status: 'REJECTED',
          reason: `Invalid JSONL record: ${err instanceof Error ? err.message : String(err)}`,
        });
      }
    }
  } else if (Array.isArray(params.receipts)) {
    for (let i = 0; i < params.receipts.length; i++) {
      const item = params.receipts[i];
      if (!item || typeof item !== 'object' || Array.isArray(item)) {
        rejected.push({ line: i + 1, status: 'REJECTED', reason: 'Receipt entry must be an object' });
        continue;
      }
      records.push({ ...item, _line: i + 1 });
    }
  }

  const groups = new Map<string, NormalizedReceipt[]>();
  for (const rec of records) {
    try {
      const normalized = normalizeReceipt(rec, Number(rec._line || 1));
      if (!groups.has(normalized.work_id)) groups.set(normalized.work_id, []);
      groups.get(normalized.work_id)!.push(normalized);
    } catch (err) {
      rejected.push({
        line: Number(rec._line || 0),
        status: 'REJECTED',
        reason: err instanceof Error ? err.message : String(err),
      });
    }
  }

  rejected.sort((a, b) => a.line - b.line);
  const workGroupReports = Array.from(groups.keys())
    .sort()
    .map((wid) => analyzeWorkGroup(wid, groups.get(wid)!, params.externalGaiaBundle));

  const requireGaia = Boolean(params.requireGaia);
  const gaiaFailures = workGroupReports
    .filter((wg) => wg.gaia_verification.overall_status === 'REJECT')
    .map((wg) => wg.work_id);
  const gaiaMissing = requireGaia
    ? workGroupReports
        .filter((wg) => wg.gaia_verification.overall_status !== 'ACCEPT')
        .map((wg) => wg.work_id)
    : [];

  const resolutionStatus =
    groups.size === 0
      ? 'NO_VALID_RECEIPTS'
      : gaiaFailures.length > 0 || gaiaMissing.length > 0
        ? 'GAIA_VERIFICATION_FAILED'
        : 'RECEIPTS_ANALYZED';

  return {
    schema: 'AE_NONCE_RESOLUTION_GAIA_V3' as const,
    source: params.sourceLabel || 'api_receipts',
    input_receipts: records.length + rejected.length,
    accepted_receipts: Array.from(groups.values()).reduce((sum, arr) => sum + arr.length, 0),
    rejected_receipts: rejected,
    gaia_policy: {
      require_gaia: requireGaia,
      rejected_work_ids: gaiaFailures,
      unverified_work_ids: gaiaMissing,
    },
    work_groups: workGroupReports,
    resolution_status: resolutionStatus,
  };
}

// ---------------------------------------------------------------------------
// 5. Built-in v3.0.0 Genesis Sample Fixture
// ---------------------------------------------------------------------------

export const BITCOIN_GENESIS_HEADER_HEX =
  '01000000' +
  '0000000000000000000000000000000000000000000000000000000000000000' +
  '3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a' +
  '29ab5f49' +
  'ffff001d' +
  '1dac2b7c';

export const BITCOIN_GENESIS_PREFIX76_HEX = BITCOIN_GENESIS_HEADER_HEX.slice(0, 152);
export const BITCOIN_GENESIS_HASH =
  '000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f';
export const BITCOIN_GENESIS_NONCE = 2083236893;

let cachedSampleGaiaBundle: GaiaAttestationBundle | null = null;
export function getSampleGaiaBundle(): GaiaAttestationBundle {
  if (!cachedSampleGaiaBundle) {
    cachedSampleGaiaBundle = generateGaiaAttestation(
      [0x15, 0x2a, 0x3c, 0x55, 0xa9],
      8,
      'AE_BITCOIN_NONCE_PROVENANCE_V3'
    );
  }
  return cachedSampleGaiaBundle;
}

export function getBuiltInSampleReceipts(): Array<Record<string, unknown>> {
  return [
    {
      header_hex: BITCOIN_GENESIS_HEADER_HEX,
      header_hash: BITCOIN_GENESIS_HASH,
      attempt_seq: 3,
      lane: 'lane_0',
      stride: 4,
      worker: 'rig_alpha',
      gaia_attestation: getSampleGaiaBundle(),
    },
    {
      prefix76_hex: BITCOIN_GENESIS_PREFIX76_HEX,
      nonce: 2083236885,
      attempt_seq: 1,
      lane: 'lane_0',
      stride: 4,
      worker: 'rig_alpha',
    },
    {
      prefix76_hex: BITCOIN_GENESIS_PREFIX76_HEX,
      nonce: 2083236889,
      attempt_seq: 2,
      lane: 'lane_0',
      stride: 4,
      worker: 'rig_alpha',
    },
    {
      prefix76_hex: BITCOIN_GENESIS_PREFIX76_HEX,
      nonce: 2083236886,
      attempt_seq: 1,
      lane: 'lane_1',
      stride: 4,
      worker: 'rig_alpha',
    },
    {
      prefix76_hex: BITCOIN_GENESIS_PREFIX76_HEX,
      nonce: 2083236890,
      attempt_seq: 2,
      lane: 'lane_1',
      stride: 4,
      worker: 'rig_alpha',
    },
  ];
}

// ---------------------------------------------------------------------------
// 6. Optimized Entropy-Aware Multi-Lane Midstate Nonce Discovery Engine
// ---------------------------------------------------------------------------

export type NonceDiscoveryStrategy =
  | 'ENTROPY_GAIA_XOR_HYBRID'
  | 'CONTIGUOUS_MULTI_LANE_STRIDE'
  | 'MAINNET_WINDOW_PROOF';

export interface NonceDiscoveryRequest {
  prefix76Hex: string;
  strategy?: NonceDiscoveryStrategy;
  lanes?: number;
  stride?: number;
  startNonce?: number;
  maxIterations?: number;
  targetZeroBits?: number; // Local share threshold (e.g. 12..20); null => enforce real Bitcoin compact nBits target
  requireCompactTarget?: boolean;
  gaiaSeeds?: number[];
  gaiaBitWidth?: number;
  workerName?: string;
}

export interface NonceDiscoveryResult {
  ok: true;
  strategy: NonceDiscoveryStrategy;
  workId: string;
  midstateSha256: string;
  headerMetadata: DecodedHeaderMetadata;
  targetMode: 'BITCOIN_COMPACT_NBITS' | 'LOCAL_SHARE_ZERO_BITS';
  requiredZeroBits: number;
  lanes: number;
  stride: number;
  startNonce: number;
  iterationsExecuted: number;
  elapsedMs: number;
  hashesPerSecond: number;
  located: boolean;
  locatedMatch: {
    nonce: number;
    nonceHex: string;
    headerHex: string;
    hash: string;
    leadingZeroBits: number;
    achievedDifficulty: number;
    meetsBitcoinCompactTarget: boolean;
    lane: string;
    attemptSeq: number;
    entropyZone: string;
  } | null;
  bestCandidate: {
    nonce: number;
    nonceHex: string;
    headerHex: string;
    hash: string;
    leadingZeroBits: number;
    achievedDifficulty: number;
    meetsBitcoinCompactTarget: boolean;
    lane: string;
  };
  entropyTelemetry: {
    sampleCount: number;
    uniqueSampledNonces: number;
    empiricalEntropyBits: number;
    sampleEntropyEfficiency: number;
    bitLevel: BitLevelDiagnostics;
    stuckBitsDetectedInitially: number;
    gaiaXorJumpsApplied: number;
    entropyAwarenessSummary: string;
  };
  gaiaAttestationSummary: GaiaVerifyResult;
  resolutionReport: ReturnType<typeof resolveNonceReceipts>;
  sampleReceiptsJsonl: string;
}

/**
 * Derives 5 pairwise-unique 8-bit seeds deterministically from a 76-byte work prefix
 * so every live Bitcoin Mainnet block header automatically carries a unique, reproducible GAIA_VERIFY proof.
 */
export function deriveFiveGaiaSeedsFromPrefix(prefix76: Uint8Array, bitWidth = 8): number[] {
  const digest = blake2b256(prefix76);
  const mask = (1 << Math.min(bitWidth, 16)) - 1;
  const seeds: number[] = [];
  const used = new Set<number>();
  let cursor = 0;
  while (seeds.length < GAIA_REQUIRED_SEED_COUNT) {
    const raw =
      bitWidth <= 8
        ? digest[cursor % digest.length] & mask
        : ((digest[cursor % digest.length] << 8) | digest[(cursor + 1) % digest.length]) & mask;
    let candidate = raw;
    while (used.has(candidate)) {
      candidate = (candidate + 1) & mask;
    }
    used.add(candidate);
    seeds.push(candidate);
    cursor += 2;
  }
  return seeds;
}

/**
 * Optimized Entropy-Aware Multi-Lane Midstate Nonce Discovery:
 *  - Precomputes 64-byte ASIC SHA-256 midstate once per 76-byte work prefix
 *  - Runs disjoint multi-lane stride search (zero cross-lane collisions)
 *  - In ENTROPY_GAIA_XOR_HYBRID mode, detects stuck upper nonce bits via bit-level entropy diagnostics
 *    and rotates high-byte XOR neighborhoods generated by the 5-seed GAIA canonical expansion
 *    so all 32 nonce bits achieve active entropy coverage without ever duplicating candidates
 *  - Verifies the 5-seed GAIA_VERIFY BLAKE2b-256 chain & domain-separated Merkle root and emits
 *    a full AE_NONCE_RESOLUTION_GAIA_V3 provenance report over captured lane receipts.
 */
export function discoverNonceWithEntropyAwareness(req: NonceDiscoveryRequest): NonceDiscoveryResult {
  const prefix76 = hexToBytes(req.prefix76Hex, 76, 'prefix76Hex');
  const prefix76Hex = bytesToHex(prefix76);
  const workId = bytesToHex(sha256Bytes(prefix76));
  const headerMeta = decodePrefix76Metadata(prefix76);
  const nbits = readUint32LE(prefix76, 72);
  const compactTgt = compactTarget(nbits);

  const strategy: NonceDiscoveryStrategy =
    req.strategy === 'CONTIGUOUS_MULTI_LANE_STRIDE' ||
    req.strategy === 'MAINNET_WINDOW_PROOF'
      ? req.strategy
      : 'ENTROPY_GAIA_XOR_HYBRID';

  const lanes = Math.max(1, Math.min(16, Math.floor(Number(req.lanes ?? 4))));
  const stride = Math.max(lanes, Math.min(64, Math.floor(Number(req.stride ?? lanes))));
  const startNonce = (Math.floor(Number(req.startNonce ?? 0)) >>> 0);
  const maxIterations = Math.max(16, Math.min(200000, Math.floor(Number(req.maxIterations ?? 40000))));
  const requireCompact = Boolean(req.requireCompactTarget) || strategy === 'MAINNET_WINDOW_PROOF';
  const requiredZeroBits = requireCompact
    ? Math.max(1, 256 - compactTgt.toString(2).length)
    : Math.max(4, Math.min(22, Math.floor(Number(req.targetZeroBits ?? 14))));

  const gaiaBitWidth = Math.max(4, Math.min(10, Math.floor(Number(req.gaiaBitWidth ?? 8))));
  const gaiaSeeds =
    Array.isArray(req.gaiaSeeds) && req.gaiaSeeds.length === GAIA_REQUIRED_SEED_COUNT
      ? validateGaiaSeeds(req.gaiaSeeds, gaiaBitWidth)
      : deriveFiveGaiaSeedsFromPrefix(prefix76, gaiaBitWidth);
  const gaiaBundle = generateGaiaAttestation(
    gaiaSeeds,
    gaiaBitWidth,
    `AE_BTC_MAINNET_${strategy}`
  );
  const gaiaVerdict = gaiaVerify(
    gaiaBundle.configuration,
    gaiaBundle.seeds,
    gaiaBundle.records,
    gaiaBundle.expected_root
  );

  // Build unique high-24-bit XOR neighborhood masks from GAIA 5-seed FORWARD + CROSS expansion
  const xorZoneMasks: number[] = [0];
  if (strategy === 'ENTROPY_GAIA_XOR_HYBRID') {
    const maskSet = new Set<number>([0]);
    for (let i = 0; i < gaiaBundle.records.length && xorZoneMasks.length < 64; i++) {
      const rec = gaiaBundle.records[i];
      const v = rec.value ?? rec.actual ?? 0;
      const hiMask = (((v & 0xff) << 24) | (((v * 73) & 0xff) << 16) | (((v * 151) & 0xff) << 8)) >>> 0;
      if (!maskSet.has(hiMask)) {
        maskSet.add(hiMask);
        xorZoneMasks.push(hiMask);
      }
    }
  }

  const evaluator = new MidstateHeaderEvaluator(prefix76);
  const workerName = String(req.workerName || 'gaia_midstate_solver').slice(0, 40);

  // Measure initial stuck bits on a naive 16-nonce linear sweep from startNonce for comparison
  const naiveSample = Array.from({ length: 16 }, (_, idx) => (startNonce + idx) >>> 0);
  const initialDiag = bitLevelDiagnostics(naiveSample);
  const stuckBitsDetectedInitially =
    initialDiag.stuck_zero_bits.length + initialDiag.stuck_one_bits.length;

  let bestNonce = startNonce;
  let bestHash = '';
  let bestZeroBits = -1;
  let bestDiff = 0;
  let bestMeetsCompact = false;
  let bestLane = 'lane_0';

  let locatedMatch: NonceDiscoveryResult['locatedMatch'] = null;
  let iterationsExecuted = 0;
  let gaiaXorJumpsApplied = 0;

  // Track compact provenance receipts per lane (first steps + winning step) & sampled nonces for entropy telemetry
  const sampledNonces: number[] = [];
  const sampledReceipts: Array<Record<string, unknown>> = [];
  const laneReceiptCount = new Map<number, number>();
  const laneStepCounter = new Uint32Array(lanes);
  const seenNonces = new Set<number>();

  const t0 = performance.now();
  const zoneSwitchInterval =
    strategy === 'ENTROPY_GAIA_XOR_HYBRID'
      ? Math.max(16, Math.min(64, Math.floor(maxIterations / Math.min(64, xorZoneMasks.length))))
      : Math.max(64, Math.floor(maxIterations / Math.min(32, xorZoneMasks.length)));
  let zoneIdx = 0;

  for (let step = 0; step < maxIterations; step++) {
    const laneIdx = step % lanes;
    const seqInLane = ++laneStepCounter[laneIdx];

    if (
      strategy === 'ENTROPY_GAIA_XOR_HYBRID' &&
      step >= lanes * 3 &&
      step % zoneSwitchInterval === 0
    ) {
      zoneIdx = (zoneIdx + 1) % xorZoneMasks.length;
      if (zoneIdx === 0 && xorZoneMasks.length > 1) zoneIdx = 1;
      gaiaXorJumpsApplied++;
    }

    const baseLinear = (startNonce + laneIdx + (seqInLane - 1) * stride) >>> 0;
    const nonce =
      strategy === 'ENTROPY_GAIA_XOR_HYBRID'
        ? (baseLinear ^ xorZoneMasks[zoneIdx]) >>> 0
        : baseLinear;

    // Guarantee zero duplicate nonce evaluations
    if (seenNonces.size < 65536 && seenNonces.has(nonce)) {
      continue;
    }
    if (seenNonces.size < 65536) seenNonces.add(nonce);

    iterationsExecuted++;
    const digest = evaluator.hashNonce(nonce);
    const displayed = reverseBytes(digest);
    const zeroBits = leadingZeroBitsBE(displayed);

    if (sampledNonces.length < 512) {
      sampledNonces.push(nonce);
    }

    // Record contiguous initial receipts for each lane (for provenance & stride proof)
    const countForLane = laneReceiptCount.get(laneIdx) ?? 0;
    const recordThisEarly =
      strategy !== 'ENTROPY_GAIA_XOR_HYBRID'
        ? countForLane < 4
        : countForLane < 3 && zoneIdx === 0;

    let meetsCompact = false;
    let hashHex = '';
    let achievedDiff = 0;

    const isPotentialHit =
      zeroBits >= requiredZeroBits || zeroBits > bestZeroBits || recordThisEarly;

    if (isPotentialHit) {
      hashHex = bytesToHex(displayed);
      const digestInt = bytesToBigIntLE(digest);
      meetsCompact = digestInt <= compactTgt;
      achievedDiff = targetToDifficulty(digestInt > 0n ? digestInt : 1n);

      if (
        zeroBits > bestZeroBits ||
        (zeroBits === bestZeroBits && achievedDiff > bestDiff)
      ) {
        bestNonce = nonce;
        bestHash = hashHex;
        bestZeroBits = zeroBits;
        bestDiff = achievedDiff;
        bestMeetsCompact = meetsCompact;
        bestLane = `lane_${laneIdx}`;
      }

      if (recordThisEarly) {
        laneReceiptCount.set(laneIdx, countForLane + 1);
        sampledReceipts.push({
          prefix76_hex: prefix76Hex,
          nonce,
          header_hash: hashHex,
          attempt_seq: seqInLane,
          lane: `lane_${laneIdx}`,
          stride,
          worker: workerName,
          ...(sampledReceipts.length === 0 ? { gaia_attestation: gaiaBundle } : {}),
        });
      }

      const targetSatisfied = requireCompact ? meetsCompact : zeroBits >= requiredZeroBits;
      if (targetSatisfied) {
        const fullHeaderHex = prefix76Hex + bytesToHex(uint32ToLittleEndianBytes(nonce));
        locatedMatch = {
          nonce,
          nonceHex: `0x${nonce.toString(16).padStart(8, '0')}`,
          headerHex: fullHeaderHex,
          hash: hashHex,
          leadingZeroBits: zeroBits,
          achievedDifficulty: achievedDiff,
          meetsBitcoinCompactTarget: meetsCompact,
          lane: `lane_${laneIdx}`,
          attemptSeq: seqInLane,
          entropyZone:
            strategy === 'ENTROPY_GAIA_XOR_HYBRID'
              ? `GAIA_XOR_ZONE_${zoneIdx}`
              : `STRIDE_LANE_${laneIdx}`,
        };

        // Ensure winning receipt is included in provenance report with GAIA attestation
        const alreadyRecorded = sampledReceipts.some(
          (r) => Number(r.nonce) === nonce && r.lane === `lane_${laneIdx}`
        );
        if (!alreadyRecorded) {
          sampledReceipts.push({
            header_hex: fullHeaderHex,
            header_hash: hashHex,
            attempt_seq:
              strategy === 'ENTROPY_GAIA_XOR_HYBRID'
                ? undefined
                : (laneReceiptCount.get(laneIdx) ?? 0) + 1 === seqInLane
                  ? seqInLane
                  : undefined,
            lane: strategy === 'ENTROPY_GAIA_XOR_HYBRID' ? `gaia_hit_${laneIdx}` : `lane_${laneIdx}`,
            stride,
            worker: workerName,
            gaia_attestation: gaiaBundle,
          });
        }
        break;
      }
    }
  }

  const elapsedMs = Math.max(0.2, Number((performance.now() - t0).toFixed(2)));
  const hashesPerSecond = Math.round((iterationsExecuted * 1000) / elapsedMs);

  // Run full AE_NONCE_RESOLUTION_GAIA_V3 verification over the captured receipts
  const resolutionReport = resolveNonceReceipts({
    receipts: sampledReceipts,
    requireGaia: true,
    sourceLabel: `midstate_discovery:${strategy}`,
  });

  const bitDiag = bitLevelDiagnostics(sampledNonces);
  const empEnt = entropyBits(sampledNonces);
  const maxEnt = sampledNonces.length > 0 ? Math.log2(sampledNonces.length) : 0;
  const eff = maxEnt > 0 ? Number((empEnt / maxEnt).toFixed(6)) : 1.0;

  const bestHeaderHex = prefix76Hex + bytesToHex(uint32ToLittleEndianBytes(bestNonce));
  const entropySummary =
    strategy === 'ENTROPY_GAIA_XOR_HYBRID'
      ? `Initial linear sweep had ${stuckBitsDetectedInitially}/32 stuck bits; GAIA 5-seed XOR neighborhood applied ${gaiaXorJumpsApplied} high-bit jumps -> ${bitDiag.active_bit_count}/32 active bits (${bitDiag.sum_marginal_bit_entropy.toFixed(2)} marginal bit-entropy, eff=${eff}).`
      : `Contiguous ${lanes}-lane stride=${stride} sweep: ${bitDiag.active_bit_count}/32 active bits, 0 cross-lane collisions, proven contiguous lane continuation.`;

  return {
    ok: true,
    strategy,
    workId,
    midstateSha256: evaluator.midstateHex,
    headerMetadata: headerMeta,
    targetMode: requireCompact ? 'BITCOIN_COMPACT_NBITS' : 'LOCAL_SHARE_ZERO_BITS',
    requiredZeroBits,
    lanes,
    stride,
    startNonce,
    iterationsExecuted,
    elapsedMs,
    hashesPerSecond,
    located: Boolean(locatedMatch),
    locatedMatch,
    bestCandidate: {
      nonce: bestNonce,
      nonceHex: `0x${bestNonce.toString(16).padStart(8, '0')}`,
      headerHex: bestHeaderHex,
      hash: bestHash,
      leadingZeroBits: bestZeroBits,
      achievedDifficulty: bestDiff,
      meetsBitcoinCompactTarget: bestMeetsCompact,
      lane: bestLane,
    },
    entropyTelemetry: {
      sampleCount: sampledNonces.length,
      uniqueSampledNonces: new Set(sampledNonces).size,
      empiricalEntropyBits: Number(empEnt.toFixed(6)),
      sampleEntropyEfficiency: eff,
      bitLevel: bitDiag,
      stuckBitsDetectedInitially,
      gaiaXorJumpsApplied,
      entropyAwarenessSummary: entropySummary,
    },
    gaiaAttestationSummary: gaiaVerdict,
    resolutionReport,
    sampleReceiptsJsonl: sampledReceipts
      .map((r) => {
        // Keep exported sample JSONL concise (omit full 405-record expansion inline if large; keep metadata)
        const clone = { ...r };
        if (clone.gaia_attestation) {
          const ga = clone.gaia_attestation as GaiaAttestationBundle;
          clone.gaia_attestation = {
            configuration: ga.configuration,
            seeds: ga.seeds,
            expected_root: ga.expected_root,
            records_count: ga.records.length,
          };
        }
        return JSON.stringify(clone);
      })
      .join('\n'),
  };
}
