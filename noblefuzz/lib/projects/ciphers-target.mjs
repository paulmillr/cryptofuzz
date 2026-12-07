import { createCipheriv, createDecipheriv, getCiphers } from 'node:crypto';
import { AES } from '@stablelib/aes';
import { SIV } from '@stablelib/siv';
import sodium from 'libsodium-wrappers-sumo';
import {
  allocGuardedOutput,
  assertGuardedOutputIntact,
  assertOwnedOutput,
  assertUnmodified,
  wrapBytes,
} from '../layout.mjs';
import { packageImporter } from '../package-importer.mjs';

const NODE_CIPHERS = new Set(getCiphers());
const AES_KW_IV = Uint8Array.from([0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6]);
const AES_KWP_IV = Uint8Array.from([0xa6, 0x59, 0x59, 0xa6]);
const SIGMA_32 = Uint32Array.from([0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
const GCM_IV_LENGTHS = Object.freeze([
  ...Array.from({ length: 25 }, (_, index) => 8 + index),
  64, 128, 513, 528, 1024,
]);
// Node < 24.22 WebCrypto AES-GCM rejects IVs shorter than 12 bytes (fixed in nodejs/node#66237).
const WEBCRYPTO_GCM_IV_LENGTHS = Object.freeze([12, 16, 24, 32, 64, 128]);
const AES_KEY_LENGTHS = Object.freeze([16, 24, 32]);
const FF1_RADICES = Object.freeze([2, 3, 8, 10, 16, 26, 36, 62, 256, 1000, 65535]);
const GF128_R = 0xe1000000000000000000000000000000n;

function aesSpecs(kind, suffix, extra = {}) {
  return [128, 192, 256].map((bits) => ({
    name: `AES_${bits}_${suffix}`,
    kind,
    keyLength: bits / 8,
    ...extra,
  }));
}

export const CIPHER_SPECS = Object.freeze([
  // Existing 34 specs (names preserved for backwards compatibility)
  ...aesSpecs('ecb', 'ECB', { ivLength: 0, supportsOutput: true, supportsInplace: true, alignedOutput: true }),
  ...aesSpecs('cbc', 'CBC', { ivLength: 16, padded: true, supportsOutput: true, supportsInplace: true, alignedOutput: true }),
  ...aesSpecs('ctr', 'CTR', { ivLength: 16, supportsOutput: true, supportsInplace: true, alignedOutput: true, counterBE: true }),
  ...aesSpecs('cfb', 'CFB', { ivLength: 16, supportsOutput: true, alignedOutput: true }),
  ...aesSpecs('cfb', 'CFB128', { ivLength: 16, supportsOutput: true, alignedOutput: true }),
  ...aesSpecs('gcm', 'GCM', { ivLengths: GCM_IV_LENGTHS, aead: true, counterBE: true, managedNonce: true }),
  { name: 'AES_128_GCM_SIV', kind: 'gcmsiv', keyLength: 16, ivLength: 12, aead: true, counterLE: true },
  { name: 'AES_192_GCM_SIV', kind: 'gcmsiv', keyLength: 24, ivLength: 12, aead: true, counterLE: true },
  { name: 'AES_256_GCM_SIV', kind: 'gcmsiv', keyLength: 32, ivLength: 12, aead: true, counterLE: true },
  ...aesSpecs('aessiv', 'SIV_CMAC', {
    keyScale: 2,
    ivLengths: [0, 1, 8, 12, 16, 24, 32],
    aead: true,
    tagAtStart: true,
    multiAad: true,
    counterBE: true,
  }),
  ...aesSpecs('aeskw', 'WRAP', { ivLength: 0 }),
  ...aesSpecs('aeskwp', 'WRAP_PAD', { ivLength: 0 }),
  { name: 'CHACHA20', kind: 'chacha20', keyLength: 32, ivLength: 12, stream: true, supportsOutput: true, supportsInplace: true, counterLE: true },
  { name: 'CHACHA20_POLY1305', kind: 'chacha20poly1305', keyLength: 32, ivLength: 12, aead: true, supportsOutput: true, supportsInplace: true, counterLE: true, managedNonce: true },
  { name: 'XCHACHA20_POLY1305', kind: 'xchacha20poly1305', keyLength: 32, ivLength: 24, aead: true, supportsOutput: true, supportsInplace: true, counterLE: true, managedNonce: true },
  { name: 'SALSA20_128', kind: 'salsa20', keyLength: 16, ivLength: 8, stream: true, selfTested: true, supportsOutput: true, supportsInplace: true, counterLE: true },
  { name: 'SALSA20_256', kind: 'salsa20', keyLength: 32, ivLength: 8, stream: true, supportsOutput: true, supportsInplace: true, counterLE: true },

  // Newly added specs
  { name: 'XSALSA20_POLY1305', kind: 'xsalsa20poly1305', keyLength: 32, ivLength: 24, aead: true, noAad: true, tagAtStart: true, supportsOutput: true, supportsInplace: true, counterLE: true, managedNonce: true },
  ...aesSpecs('ecb_pad', 'ECB_PAD', { ivLength: 0, padded: true, supportsOutput: true, supportsInplace: true, alignedOutput: true }),
  ...aesSpecs('cbc_nopad', 'CBC_NOPAD', { ivLength: 16, supportsOutput: true, supportsInplace: true, alignedOutput: true }),
  { name: 'CHACHA20_ORIG', kind: 'chacha20orig', keyLength: 32, ivLength: 8, stream: true, supportsOutput: true, supportsInplace: true, counterLE: true },
  { name: 'XCHACHA20', kind: 'xchacha20', keyLength: 32, ivLength: 24, stream: true, supportsOutput: true, supportsInplace: true, counterLE: true },
  { name: 'XSALSA20', kind: 'xsalsa20', keyLength: 32, ivLength: 24, stream: true, supportsOutput: true, supportsInplace: true, counterLE: true },
  { name: 'CHACHA8', kind: 'chacha8', keyLength: 32, ivLength: 12, stream: true, selfTested: true, supportsOutput: true, supportsInplace: true, counterLE: true },
  { name: 'CHACHA12', kind: 'chacha12', keyLength: 32, ivLength: 12, stream: true, selfTested: true, supportsOutput: true, supportsInplace: true, counterLE: true },
  { name: 'HCHACHA', kind: 'hchacha', keyLength: 32, ivLength: 16, core: true },
  { name: 'HSALSA', kind: 'hsalsa', keyLength: 32, ivLength: 16, core: true },
  { name: 'POLY1305', kind: 'poly1305', keyLength: 32, ivLength: 0, mac: true },
  { name: 'GHASH', kind: 'ghash', keyLength: 16, ivLength: 0, mac: true, segmentPaddedMac: true },
  { name: 'POLYVAL', kind: 'polyval', keyLength: 16, ivLength: 0, mac: true, segmentPaddedMac: true },
  ...aesSpecs('cmac', 'CMAC', { ivLength: 0, mac: true }),
  { name: 'FF1', kind: 'ff1', keyLength: 16, keyLengths: AES_KEY_LENGTHS, ivLength: 0, ivMaxLength: 64, fpe: true, selfTested: true },
  { name: 'BINARY_FF1', kind: 'binary_ff1', keyLength: 16, keyLengths: AES_KEY_LENGTHS, ivLength: 0, ivMaxLength: 64, fpe: true, selfTested: true },
  { name: 'RNG_AES_CTR_DRBG_128', kind: 'rng', rngKind: 'aes128', keyLength: 32, ivLength: 0, ivMaxLength: 32, rng: true },
  { name: 'RNG_AES_CTR_DRBG_256', kind: 'rng', rngKind: 'aes256', keyLength: 48, ivLength: 0, ivMaxLength: 48, rng: true },
  { name: 'RNG_CHACHA20', kind: 'rng', rngKind: 'chacha20', keyLength: 32, ivLength: 0, rng: true },
  { name: 'RNG_CHACHA8', kind: 'rng', rngKind: 'chacha8', keyLength: 32, ivLength: 0, rng: true },
  { name: 'WEBCRYPTO_AES_CBC', kind: 'webcrypto_cbc', keyLength: 16, keyLengths: AES_KEY_LENGTHS, ivLength: 16, padded: true, async: true },
  { name: 'WEBCRYPTO_AES_CTR', kind: 'webcrypto_ctr', keyLength: 16, keyLengths: AES_KEY_LENGTHS, ivLength: 16, counterBE: true, async: true },
  { name: 'WEBCRYPTO_AES_GCM', kind: 'webcrypto_gcm', keyLength: 16, keyLengths: AES_KEY_LENGTHS, ivLengths: WEBCRYPTO_GCM_IV_LENGTHS, aead: true, counterBE: true, async: true },
].map((spec) => ({ ...spec, keyLength: spec.keyLength * (spec.keyScale ?? 1) })));

const SPECS_BY_NAME = new Map(CIPHER_SPECS.map((spec) => [spec.name, spec]));

export function ff1MinDigits(radix) {
  return Math.max(2, Math.ceil(Math.log(100) / Math.log(radix)));
}

export function ff1DataToDigits(data, radix) {
  if (radix <= 256) {
    const digits = new Array(data.length);
    for (let i = 0; i < data.length; i++) digits[i] = data[i] % radix;
    return digits;
  }
  const count = Math.floor(data.length / 2);
  const digits = new Array(count);
  for (let i = 0; i < count; i++) {
    digits[i] = ((data[i * 2] << 8) | data[i * 2 + 1]) % radix;
  }
  return digits;
}

export function ff1DigitsToData(digits, radix) {
  if (radix <= 256) {
    const out = new Uint8Array(digits.length);
    for (let i = 0; i < digits.length; i++) out[i] = digits[i] & 0xff;
    return out;
  }
  const out = new Uint8Array(digits.length * 2);
  for (let i = 0; i < digits.length; i++) {
    out[i * 2] = (digits[i] >>> 8) & 0xff;
    out[i * 2 + 1] = digits[i] & 0xff;
  }
  return out;
}

function equal(actual, expected, label, testcase) {
  if (!Buffer.from(actual).equals(Buffer.from(expected))) {
    const error = new Error(`${label} mismatch for Cipher/${testcase.cipher}`);
    error.actual = Buffer.from(actual).toString('hex');
    error.expected = Buffer.from(expected).toString('hex');
    throw error;
  }
}

function equalArray(actual, expected, label, testcase) {
  if (actual.length !== expected.length) {
    throw new Error(`${label} length mismatch for Cipher/${testcase.cipher}: ${actual.length} vs ${expected.length}`);
  }
  for (let i = 0; i < actual.length; i++) {
    if (actual[i] !== expected[i]) {
      throw new Error(`${label} mismatch at index ${i} for Cipher/${testcase.cipher}: ${actual[i]} vs ${expected[i]}`);
    }
  }
}

function outcome(run) {
  try {
    const value = run();
    return value === null ? { ok: false } : { ok: true, value };
  } catch {
    return { ok: false };
  }
}

async function asyncOutcome(run) {
  try {
    const value = await run();
    return value === null ? { ok: false } : { ok: true, value };
  } catch {
    return { ok: false };
  }
}

function equalOutcome(actual, expected, label, testcase) {
  if (actual.ok !== expected.ok) {
    const error = new Error(`${label} acceptance mismatch for ${testcase.operation}/${testcase.cipher}`);
    error.actual = actual.ok ? 'accepted' : 'rejected';
    error.expected = expected.ok ? 'accepted' : 'rejected';
    throw error;
  }
  if (actual.ok) equal(actual.value, expected.value, label, testcase);
}

// --- Pure BigInt GF(2^128) GHASH / POLYVAL / long-IV GCM & Node AES-ECB CMAC oracles ---

function bytesToBigIntBE(bytes, offset = 0, len = 16) {
  let x = 0n;
  for (let i = 0; i < len; i++) x = (x << 8n) | BigInt(offset + i < bytes.length ? bytes[offset + i] : 0);
  return x;
}

function bigIntToBytesBE(value) {
  const out = new Uint8Array(16);
  let x = value;
  for (let i = 15; i >= 0; i--) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

function gf128Mul(x, y) {
  let z = 0n;
  let v = y;
  for (let i = 127; i >= 0; i--) {
    if ((x >> BigInt(i)) & 1n) z ^= v;
    const lsb = v & 1n;
    v >>= 1n;
    if (lsb) v ^= GF128_R;
  }
  return z;
}

function makeGhashTable4(h) {
  // 4-bit shift-and-reduce table: 16 multiples of H in GF(2^128)
  const tbl = new Array(16);
  tbl[0] = 0n;
  tbl[8] = h;
  for (let bit = 4; bit >= 1; bit >>= 1) {
    const prev = tbl[bit << 1];
    tbl[bit] = (prev >> 1n) ^ ((prev & 1n) ? GF128_R : 0n);
  }
  for (let i = 2; i < 16; i <<= 1) {
    for (let j = 1; j < i; j++) tbl[i + j] = tbl[i] ^ tbl[j];
  }
  return tbl;
}

const R4_TABLE = Array.from({ length: 16 }, (_, nib) => {
  let r = 0n;
  for (let b = 0; b < 4; b++) {
    if (nib & (1 << b)) r ^= GF128_R >> BigInt(3 - b);
  }
  return r;
});

function ghashMul4(x, tbl) {
  let z = 0n;
  for (let shift = 0; shift < 128; shift += 4) {
    const nib = Number((x >> BigInt(shift)) & 0xfn);
    const low = Number(z & 0xfn);
    z = (z >> 4n) ^ R4_TABLE[low] ^ tbl[nib];
  }
  return z;
}

function ghashBlocksRef(key, segments) {
  const tbl = makeGhashTable4(bytesToBigIntBE(key));
  let y = 0n;
  for (const seg of segments) {
    for (let i = 0; i < seg.length; i += 16) {
      y = ghashMul4(y ^ bytesToBigIntBE(seg, i, 16), tbl);
    }
  }
  return bigIntToBytesBE(y);
}

function ghashRef(key, msg) {
  return ghashBlocksRef(key, [msg]);
}

function polyvalRef(key, msg) {
  // RFC 8452 Appendix A: POLYVAL(H, X_1..X_n) = ByteReverse(GHASH(mulX_GHASH(ByteReverse(H)), ByteReverse(X_1)..ByteReverse(X_n)))
  const revH = Uint8Array.from(key).reverse();
  const hInt = bytesToBigIntBE(revH);
  const hGhash = (hInt >> 1n) ^ ((hInt & 1n) ? GF128_R : 0n);
  const tbl = makeGhashTable4(hGhash);
  let y = 0n;
  const pad = new Uint8Array(16);
  for (let i = 0; i < msg.length; i += 16) {
    pad.fill(0);
    const slice = msg.subarray(i, Math.min(i + 16, msg.length));
    pad.set(slice);
    pad.reverse();
    y = ghashMul4(y ^ bytesToBigIntBE(pad), tbl);
  }
  return bigIntToBytesBE(y).reverse();
}

function nodeAesEcbBlock(key, block) {
  const c = createCipheriv(`aes-${key.length * 8}-ecb`, key, null);
  c.setAutoPadding(false);
  return Uint8Array.from(Buffer.concat([c.update(block), c.final()]));
}

function u64BEPair(hiBytes, loBytes) {
  const out = new Uint8Array(16);
  const view = new DataView(out.buffer);
  view.setBigUint64(0, BigInt(hiBytes) * 8n, false);
  view.setBigUint64(8, BigInt(loBytes) * 8n, false);
  return out;
}

function nodeLongIvGcmEncrypt(key, iv, aad, plaintext) {
  const H = nodeAesEcbBlock(key, new Uint8Array(16));
  const j0 = ghashBlocksRef(H, [iv, u64BEPair(0, iv.length)]);
  const incCounter = Uint8Array.from(j0);
  // NIST SP 800-38D inc_32(J0)
  const ctrView = new DataView(incCounter.buffer);
  ctrView.setUint32(12, (ctrView.getUint32(12, false) + 1) >>> 0, false);
  const ctr = createCipheriv(`aes-${key.length * 8}-ctr`, key, incCounter);
  const ciphertext = Uint8Array.from(Buffer.concat([ctr.update(plaintext), ctr.final()]));
  const s = ghashBlocksRef(H, [aad, ciphertext, u64BEPair(aad.length, ciphertext.length)]);
  const mask = nodeAesEcbBlock(key, j0);
  const tag = new Uint8Array(16);
  for (let i = 0; i < 16; i++) tag[i] = s[i] ^ mask[i];
  const out = new Uint8Array(ciphertext.length + 16);
  out.set(ciphertext, 0);
  out.set(tag, ciphertext.length);
  return out;
}

function nodeLongIvGcmDecrypt(key, iv, aad, sealed) {
  if (sealed.length < 16) throw new Error('ciphertext shorter than tag');
  const ciphertext = sealed.subarray(0, sealed.length - 16);
  const passedTag = sealed.subarray(sealed.length - 16);
  const H = nodeAesEcbBlock(key, new Uint8Array(16));
  const j0 = ghashBlocksRef(H, [iv, u64BEPair(0, iv.length)]);
  const s = ghashBlocksRef(H, [aad, ciphertext, u64BEPair(aad.length, ciphertext.length)]);
  const mask = nodeAesEcbBlock(key, j0);
  let diff = 0;
  for (let i = 0; i < 16; i++) diff |= (s[i] ^ mask[i]) ^ passedTag[i];
  if (diff !== 0) throw new Error('invalid tag');
  const incCounter = Uint8Array.from(j0);
  const ctrView = new DataView(incCounter.buffer);
  ctrView.setUint32(12, (ctrView.getUint32(12, false) + 1) >>> 0, false);
  const ctr = createDecipheriv(`aes-${key.length * 8}-ctr`, key, incCounter);
  return Uint8Array.from(Buffer.concat([ctr.update(ciphertext), ctr.final()]));
}

function cmacDouble(block) {
  const out = new Uint8Array(16);
  let carry = 0;
  for (let i = 15; i >= 0; i--) {
    const b = block[i];
    out[i] = ((b << 1) | carry) & 0xff;
    carry = (b >>> 7) & 1;
  }
  if (carry) out[15] ^= 0x87;
  return out;
}

function nodeCmacRef(key, msg) {
  const L = nodeAesEcbBlock(key, new Uint8Array(16));
  const K1 = cmacDouble(L);
  const K2 = cmacDouble(K1);
  const n = Math.max(1, Math.ceil(msg.length / 16));
  const complete = msg.length > 0 && msg.length % 16 === 0;
  const last = new Uint8Array(16);
  if (complete) {
    last.set(msg.subarray((n - 1) * 16));
    for (let i = 0; i < 16; i++) last[i] ^= K1[i];
  } else {
    const rem = msg.subarray((n - 1) * 16);
    last.set(rem);
    last[rem.length] = 0x80;
    for (let i = 0; i < 16; i++) last[i] ^= K2[i];
  }
  let x = new Uint8Array(16);
  for (let i = 0; i < n - 1; i++) {
    for (let j = 0; j < 16; j++) x[j] ^= msg[i * 16 + j];
    x = nodeAesEcbBlock(key, x);
  }
  for (let j = 0; j < 16; j++) x[j] ^= last[j];
  return nodeAesEcbBlock(key, x);
}

// --- Noble dispatch helpers ---

function aessivAssociated(testcase, aad = testcase.aad, iv = testcase.iv, extraAad = testcase.extraAad) {
  const associated = [aad];
  if (iv.length > 0) associated.push(iv);
  if (Array.isArray(extraAad)) {
    for (const part of extraAad) associated.push(part);
  }
  return associated;
}

function nobleCipher(functions, spec, key, iv, aad, extraAad) {
  if (spec.kind === 'ecb') return functions.ecb(key, { disablePadding: true });
  if (spec.kind === 'ecb_pad') return functions.ecb(key);
  if (spec.kind === 'cbc') return functions.cbc(key, iv);
  if (spec.kind === 'cbc_nopad') return functions.cbc(key, iv, { disablePadding: true });
  if (spec.kind === 'ctr') return functions.ctr(key, iv);
  if (spec.kind === 'cfb') return functions.cfb(key, iv);
  if (spec.kind === 'gcm') return functions.gcm(key, iv, aad);
  if (spec.kind === 'gcmsiv') return functions.gcmsiv(key, iv, aad);
  if (spec.kind === 'aessiv') {
    const associated = aessivAssociated({ aad, iv, extraAad }, aad, iv, extraAad);
    return functions.aessiv(key, ...associated);
  }
  if (spec.kind === 'aeskw') return functions.aeskw(key);
  if (spec.kind === 'aeskwp') return functions.aeskwp(key);
  if (spec.kind === 'chacha20poly1305') return functions.chacha20poly1305(key, iv, aad);
  if (spec.kind === 'xchacha20poly1305') return functions.xchacha20poly1305(key, iv, aad);
  if (spec.kind === 'xsalsa20poly1305') return functions.xsalsa20poly1305(key, iv);
  if (spec.kind === 'webcrypto_cbc') return functions.webcrypto.cbc(key, iv);
  if (spec.kind === 'webcrypto_ctr') return functions.webcrypto.ctr(key, iv);
  if (spec.kind === 'webcrypto_gcm') return functions.webcrypto.gcm(key, iv, aad);
  throw new Error(`no noble cipher for ${spec.kind}`);
}

function nobleStreamFn(functions, spec) {
  if (spec.kind === 'chacha20') return functions.chacha20;
  if (spec.kind === 'chacha20orig') return functions.chacha20orig;
  if (spec.kind === 'chacha8') return functions.chacha8;
  if (spec.kind === 'chacha12') return functions.chacha12;
  if (spec.kind === 'xchacha20') return functions.xchacha20;
  if (spec.kind === 'salsa20') return functions.salsa20;
  if (spec.kind === 'xsalsa20') return functions.xsalsa20;
  throw new Error(`no noble stream function for ${spec.kind}`);
}

function nobleCore(functions, spec, key, iv) {
  const kCopy = Uint8Array.from(key);
  const iCopy = Uint8Array.from(iv);
  const k32 = new Uint32Array(kCopy.buffer, 0, Math.floor(kCopy.length / 4));
  const i32 = new Uint32Array(iCopy.buffer, 0, Math.floor(iCopy.length / 4));
  const out32 = new Uint32Array(8);
  if (spec.kind === 'hchacha') functions.hchacha(SIGMA_32, k32, i32, out32);
  else if (spec.kind === 'hsalsa') functions.hsalsa(SIGMA_32, k32, i32, out32);
  else throw new Error(`no core function for ${spec.kind}`);
  return Uint8Array.from(new Uint8Array(out32.buffer, out32.byteOffset, 32));
}

function nobleMacOneShot(functions, spec, key, data) {
  if (spec.kind === 'poly1305') return functions.poly1305(data, key);
  if (spec.kind === 'ghash') return functions.ghash(data, key);
  if (spec.kind === 'polyval') return functions.polyval(data, key);
  if (spec.kind === 'cmac') return functions.cmac(data, key);
  throw new Error(`no noble MAC for ${spec.kind}`);
}

function nobleEncrypt(functions, spec, testcase, key = testcase.key, iv = testcase.iv, aad = testcase.aad, data = testcase.data, extraAad = testcase.extraAad, output = undefined) {
  if (spec.stream) return nobleStreamFn(functions, spec)(key, iv, data, output);
  if (spec.core) return nobleCore(functions, spec, key, iv);
  if (spec.mac) return nobleMacOneShot(functions, spec, key, data);
  if (spec.kind === 'ff1') {
    const radix = testcase.ff1Radix ?? 10;
    const digits = ff1DataToDigits(data, radix);
    const enc = functions.FF1(radix, key, iv).encrypt(digits);
    return ff1DigitsToData(enc, radix);
  }
  if (spec.kind === 'binary_ff1') return functions.BinaryFF1(key, iv).encrypt(data);
  const cipher = nobleCipher(functions, spec, key, iv, aad, extraAad);
  return output === undefined ? cipher.encrypt(data) : cipher.encrypt(data, output);
}

function nobleDecrypt(functions, spec, testcase, sealed, key = testcase.key, iv = testcase.iv, aad = testcase.aad, extraAad = testcase.extraAad, output = undefined) {
  if (spec.stream) return nobleStreamFn(functions, spec)(key, iv, sealed, output);
  if (spec.core) return nobleCore(functions, spec, key, iv);
  if (spec.mac) return nobleMacOneShot(functions, spec, key, sealed);
  if (spec.kind === 'ff1') {
    const radix = testcase.ff1Radix ?? 10;
    const digits = ff1DataToDigits(sealed, radix);
    const dec = functions.FF1(radix, key, iv).decrypt(digits);
    return ff1DigitsToData(dec, radix);
  }
  if (spec.kind === 'binary_ff1') return functions.BinaryFF1(key, iv).decrypt(sealed);
  const cipher = nobleCipher(functions, spec, key, iv, aad, extraAad);
  return output === undefined ? cipher.decrypt(sealed) : cipher.decrypt(sealed, output);
}

// --- Node / OpenSSL oracle ---

function nodeGcmSivDerive(key, nonce) {
  const encBlocks = key.length / 8;
  const totalBlocks = 2 + encBlocks;
  const derived = new Uint8Array(totalBlocks * 8);
  const block = new Uint8Array(16);
  block.set(nonce, 4);
  const view = new DataView(block.buffer);
  for (let i = 0; i < totalBlocks; i++) {
    view.setUint32(0, i, true);
    derived.set(nodeAesEcbBlock(key, block).subarray(0, 8), i * 8);
  }
  return { authKey: derived.subarray(0, 16), encKey: derived.subarray(16) };
}

function nodeGcmSivTag(authKey, encKey, nonce, aad, plaintext) {
  const aadPad = (16 - (aad.length % 16)) % 16;
  const ptPad = (16 - (plaintext.length % 16)) % 16;
  const buf = new Uint8Array(aad.length + aadPad + plaintext.length + ptPad + 16);
  buf.set(aad, 0);
  buf.set(plaintext, aad.length + aadPad);
  const view = new DataView(buf.buffer);
  view.setBigUint64(buf.length - 16, BigInt(aad.length) * 8n, true);
  view.setBigUint64(buf.length - 8, BigInt(plaintext.length) * 8n, true);
  const s = polyvalRef(authKey, buf);
  for (let i = 0; i < 12; i++) s[i] ^= nonce[i];
  s[15] &= 0x7f;
  return nodeAesEcbBlock(encKey, s);
}

function nodeGcmSivCtr(encKey, tag, input) {
  const out = new Uint8Array(input.length);
  const ctr = Uint8Array.from(tag);
  ctr[15] |= 0x80;
  const view = new DataView(ctr.buffer);
  for (let pos = 0; pos < input.length; pos += 16) {
    const ks = nodeAesEcbBlock(encKey, ctr);
    const take = Math.min(16, input.length - pos);
    for (let i = 0; i < take; i++) out[pos + i] = input[pos + i] ^ ks[i];
    view.setUint32(0, (view.getUint32(0, true) + 1) >>> 0, true);
  }
  return out;
}

function nodeGcmSivEncrypt(key, nonce, aad, plaintext) {
  const { authKey, encKey } = nodeGcmSivDerive(key, nonce);
  const tag = nodeGcmSivTag(authKey, encKey, nonce, aad, plaintext);
  const ct = nodeGcmSivCtr(encKey, tag, plaintext);
  const out = new Uint8Array(ct.length + 16);
  out.set(ct, 0);
  out.set(tag, ct.length);
  return out;
}

function nodeGcmSivDecrypt(key, nonce, aad, sealed) {
  if (sealed.length < 16) throw new Error('GCM-SIV ciphertext too short');
  const ct = sealed.subarray(0, sealed.length - 16);
  const tag = sealed.subarray(sealed.length - 16);
  const { authKey, encKey } = nodeGcmSivDerive(key, nonce);
  const pt = nodeGcmSivCtr(encKey, tag, ct);
  const expected = nodeGcmSivTag(authKey, encKey, nonce, aad, pt);
  if (!Buffer.from(tag).equals(Buffer.from(expected))) throw new Error('GCM-SIV tag mismatch');
  return pt;
}

function nodeName(spec, keyLength = spec.keyLength) {
  const bits = keyLength * 8;
  let name;
  if (['ecb', 'ecb_pad'].includes(spec.kind)) name = `aes-${bits}-ecb`;
  else if (['cbc', 'cbc_nopad', 'webcrypto_cbc'].includes(spec.kind)) name = `aes-${bits}-cbc`;
  else if (['ctr', 'webcrypto_ctr'].includes(spec.kind)) name = `aes-${bits}-ctr`;
  else if (spec.kind === 'cfb') name = `aes-${bits}-cfb`;
  else if (['gcm', 'webcrypto_gcm'].includes(spec.kind)) name = `aes-${bits}-gcm`;
  else if (spec.kind === 'gcmsiv') name = `aes-${bits}-gcm-siv`;
  else if (spec.kind === 'aeskw') name = `id-aes${bits}-wrap`;
  else if (spec.kind === 'aeskwp') name = `id-aes${bits}-wrap-pad`;
  else if (spec.kind === 'chacha20') name = 'chacha20';
  else if (spec.kind === 'chacha20poly1305') name = 'chacha20-poly1305';
  if (name === undefined) return undefined;
  return NODE_CIPHERS.has(name) ? name : undefined;
}

function nodeIv(spec, testcase) {
  if (spec.kind === 'ecb' || spec.kind === 'ecb_pad') return null;
  if (spec.kind === 'aeskw') return AES_KW_IV;
  if (spec.kind === 'aeskwp') return AES_KWP_IV;
  if (spec.kind === 'chacha20') {
    const iv = new Uint8Array(16);
    iv.set(testcase.iv, 4);
    return iv;
  }
  return testcase.iv;
}

function nodeEncrypt(spec, testcase) {
  if (spec.kind === 'gcm' && testcase.iv.length > 128) {
    return nodeLongIvGcmEncrypt(testcase.key, testcase.iv, testcase.aad, testcase.data);
  }
  if (spec.kind === 'cmac') {
    return nodeCmacRef(testcase.key, testcase.data);
  }
  const name = nodeName(spec, testcase.key.length);
  if (name === undefined) {
    if (spec.kind === 'gcmsiv') return nodeGcmSivEncrypt(testcase.key, testcase.iv, testcase.aad, testcase.data);
    return undefined;
  }
  const options = spec.kind === 'chacha20poly1305' ? { authTagLength: 16 } : undefined;
  const cipher = createCipheriv(name, testcase.key, nodeIv(spec, testcase), options);
  if (spec.kind === 'ecb' || spec.kind === 'cbc_nopad') cipher.setAutoPadding(false);
  if (spec.aead && !spec.noAad) cipher.setAAD(testcase.aad);
  const body = Buffer.concat([cipher.update(testcase.data), cipher.final()]);
  if (!spec.aead) return Uint8Array.from(body);
  return Uint8Array.from(Buffer.concat([body, cipher.getAuthTag()]));
}

function nodeDecrypt(spec, testcase, sealed) {
  if (spec.kind === 'gcm' && testcase.iv.length > 128) {
    return nodeLongIvGcmDecrypt(testcase.key, testcase.iv, testcase.aad, sealed);
  }
  if (spec.kind === 'cmac') {
    return nodeCmacRef(testcase.key, sealed);
  }
  const name = nodeName(spec, testcase.key.length);
  if (name === undefined) {
    if (spec.kind === 'gcmsiv') return nodeGcmSivDecrypt(testcase.key, testcase.iv, testcase.aad, sealed);
    return undefined;
  }
  const options = spec.kind === 'chacha20poly1305' ? { authTagLength: 16 } : undefined;
  const decipher = createDecipheriv(name, testcase.key, nodeIv(spec, testcase), options);
  if (spec.kind === 'ecb' || spec.kind === 'cbc_nopad') decipher.setAutoPadding(false);
  let body = sealed;
  if (spec.aead) {
    body = sealed.subarray(0, sealed.length - 16);
    if (!spec.noAad) decipher.setAAD(testcase.aad);
    decipher.setAuthTag(sealed.subarray(sealed.length - 16));
  }
  return Uint8Array.from(Buffer.concat([decipher.update(body), decipher.final()]));
}

// --- libsodium WASM & StableLib & GF(2^128) independent oracles ---

function requireSodiumWasm() {
  for (const name of [
    '_crypto_stream_salsa20_xor',
    '_crypto_stream_xsalsa20_xor',
    '_crypto_stream_chacha20_xor',
    '_crypto_stream_xchacha20_xor',
    '_crypto_core_hchacha20',
    '_crypto_core_hsalsa20',
    '_crypto_onetimeauth_poly1305',
  ]) {
    const wasmExport = sodium.libsodium?.[name];
    if (typeof wasmExport !== 'function' || !Function.prototype.toString.call(wasmExport).includes('[native code]')) {
      throw new Error(`libsodium WebAssembly export ${name} is unavailable`);
    }
  }
}

function sodiumStreamXor(fnName, key, nonce, message) {
  const raw = sodium.libsodium;
  const bufferLength = Math.max(1, message.length);
  const allocationLength = bufferLength * 2 + nonce.length + key.length;
  const allocation = raw._malloc(allocationLength);
  if (allocation === 0) throw new Error('libsodium allocation failed');
  try {
    const outputPointer = allocation;
    const messagePointer = outputPointer + bufferLength;
    const noncePointer = messagePointer + bufferLength;
    const keyPointer = noncePointer + nonce.length;
    raw.HEAPU8.set(message, messagePointer);
    raw.HEAPU8.set(nonce, noncePointer);
    raw.HEAPU8.set(key, keyPointer);
    // Emscripten legalizes the uint64_t message length as low/high uint32_t arguments.
    const status = raw[fnName](
      outputPointer, messagePointer, message.length, 0, noncePointer, keyPointer,
    );
    if (status !== 0) throw new Error(`libsodium ${fnName} failed`);
    return Uint8Array.from(raw.HEAPU8.subarray(outputPointer, outputPointer + message.length));
  } finally {
    raw.HEAPU8.fill(0, allocation, allocation + allocationLength);
    raw._free(allocation);
  }
}

function sodiumCore(fnName, key, input) {
  const raw = sodium.libsodium;
  const allocationLength = 32 + 16 + 32;
  const allocation = raw._malloc(allocationLength);
  if (allocation === 0) throw new Error('libsodium allocation failed');
  try {
    const outPtr = allocation;
    const inPtr = outPtr + 32;
    const keyPtr = inPtr + 16;
    raw.HEAPU8.set(input, inPtr);
    raw.HEAPU8.set(key, keyPtr);
    const status = raw[fnName](outPtr, inPtr, keyPtr, 0);
    if (status !== 0) throw new Error(`libsodium ${fnName} failed`);
    return Uint8Array.from(raw.HEAPU8.subarray(outPtr, outPtr + 32));
  } finally {
    raw.HEAPU8.fill(0, allocation, allocation + allocationLength);
    raw._free(allocation);
  }
}

function sodiumPoly1305(key, message) {
  const raw = sodium.libsodium;
  const msgBufLen = Math.max(1, message.length);
  const allocationLength = 16 + msgBufLen + 32;
  const allocation = raw._malloc(allocationLength);
  if (allocation === 0) throw new Error('libsodium allocation failed');
  try {
    const outPtr = allocation;
    const msgPtr = outPtr + 16;
    const keyPtr = msgPtr + msgBufLen;
    raw.HEAPU8.set(message, msgPtr);
    raw.HEAPU8.set(key, keyPtr);
    const status = raw._crypto_onetimeauth_poly1305(outPtr, msgPtr, message.length, 0, keyPtr);
    if (status !== 0) throw new Error('libsodium Poly1305 failed');
    return Uint8Array.from(raw.HEAPU8.subarray(outPtr, outPtr + 16));
  } finally {
    raw.HEAPU8.fill(0, allocation, allocation + allocationLength);
    raw._free(allocation);
  }
}

function externalEncrypt(spec, testcase) {
  if (spec.kind === 'salsa20' && spec.keyLength === 32) {
    return sodiumStreamXor('_crypto_stream_salsa20_xor', testcase.key, testcase.iv, testcase.data);
  }
  if (spec.kind === 'chacha20orig') {
    return sodiumStreamXor('_crypto_stream_chacha20_xor', testcase.key, testcase.iv, testcase.data);
  }
  if (spec.kind === 'xchacha20') {
    return sodiumStreamXor('_crypto_stream_xchacha20_xor', testcase.key, testcase.iv, testcase.data);
  }
  if (spec.kind === 'xsalsa20') {
    return sodiumStreamXor('_crypto_stream_xsalsa20_xor', testcase.key, testcase.iv, testcase.data);
  }
  if (spec.kind === 'hchacha') {
    return sodiumCore('_crypto_core_hchacha20', testcase.key, testcase.iv);
  }
  if (spec.kind === 'hsalsa') {
    return sodiumCore('_crypto_core_hsalsa20', testcase.key, testcase.iv);
  }
  if (spec.kind === 'poly1305') {
    return sodiumPoly1305(testcase.key, testcase.data);
  }
  if (spec.kind === 'ghash') {
    return ghashRef(testcase.key, testcase.data);
  }
  if (spec.kind === 'polyval') {
    return polyvalRef(testcase.key, testcase.data);
  }
  if (spec.kind === 'xchacha20poly1305') {
    return sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
      testcase.data, testcase.aad, null, testcase.iv, testcase.key,
    );
  }
  if (spec.kind === 'xsalsa20poly1305') {
    return sodium.crypto_secretbox_easy(testcase.data, testcase.iv, testcase.key);
  }
  if (spec.kind === 'aessiv') {
    const associated = aessivAssociated(testcase);
    const cipher = new SIV(AES, testcase.key);
    const result = cipher.seal(associated, testcase.data);
    cipher.clean();
    return result;
  }
  return undefined;
}

function externalDecrypt(spec, testcase, sealed) {
  if (spec.kind === 'salsa20' && spec.keyLength === 32) {
    return sodiumStreamXor('_crypto_stream_salsa20_xor', testcase.key, testcase.iv, sealed);
  }
  if (spec.kind === 'chacha20orig') {
    return sodiumStreamXor('_crypto_stream_chacha20_xor', testcase.key, testcase.iv, sealed);
  }
  if (spec.kind === 'xchacha20') {
    return sodiumStreamXor('_crypto_stream_xchacha20_xor', testcase.key, testcase.iv, sealed);
  }
  if (spec.kind === 'xsalsa20') {
    return sodiumStreamXor('_crypto_stream_xsalsa20_xor', testcase.key, testcase.iv, sealed);
  }
  if (spec.kind === 'hchacha') {
    return sodiumCore('_crypto_core_hchacha20', testcase.key, testcase.iv);
  }
  if (spec.kind === 'hsalsa') {
    return sodiumCore('_crypto_core_hsalsa20', testcase.key, testcase.iv);
  }
  if (spec.kind === 'poly1305') {
    return sodiumPoly1305(testcase.key, sealed);
  }
  if (spec.kind === 'ghash') {
    return ghashRef(testcase.key, sealed);
  }
  if (spec.kind === 'polyval') {
    return polyvalRef(testcase.key, sealed);
  }
  if (spec.kind === 'xchacha20poly1305') {
    return sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
      null, sealed, testcase.aad, testcase.iv, testcase.key,
    );
  }
  if (spec.kind === 'xsalsa20poly1305') {
    return sodium.crypto_secretbox_open_easy(sealed, testcase.iv, testcase.key);
  }
  if (spec.kind === 'aessiv') {
    const associated = aessivAssociated(testcase);
    const cipher = new SIV(AES, testcase.key);
    const result = cipher.open(associated, sealed);
    cipher.clean();
    return result;
  }
  return undefined;
}

function hasNodeOracle(spec, keyLength = spec.keyLength) {
  return spec.kind === 'cmac' || spec.kind === 'gcmsiv' || nodeName(spec, keyLength) !== undefined;
}

function hasExternalOracle(spec) {
  return (spec.kind === 'salsa20' && spec.keyLength === 32) ||
    spec.kind === 'chacha20orig' ||
    spec.kind === 'xchacha20' ||
    spec.kind === 'xsalsa20' ||
    spec.kind === 'hchacha' ||
    spec.kind === 'hsalsa' ||
    spec.kind === 'poly1305' ||
    spec.kind === 'ghash' ||
    spec.kind === 'polyval' ||
    spec.kind === 'xchacha20poly1305' ||
    spec.kind === 'xsalsa20poly1305' ||
    spec.kind === 'aessiv';
}

function externalOracleLabel(spec) {
  if (spec.kind === 'aessiv') return 'StableLib AES-SIV oracle';
  if (spec.kind === 'ghash' || spec.kind === 'polyval') return 'GF(2^128) BigInt oracle';
  return 'libsodium WASM oracle';
}

function validKeyLength(spec, len) {
  if (spec.keyLengths !== undefined) return spec.keyLengths.includes(len);
  return len === spec.keyLength;
}

function validIvLength(spec, len) {
  if (spec.ivLengths !== undefined) return spec.ivLengths.includes(len);
  if (spec.ivMaxLength !== undefined) return len >= 0 && len <= spec.ivMaxLength;
  return len === spec.ivLength;
}

function interoperableShape(spec, testcase) {
  if (!validKeyLength(spec, testcase.key.length)) return false;
  if (!validIvLength(spec, testcase.iv.length)) return false;
  if ((!spec.aead || spec.noAad) && testcase.aad.length !== 0) return false;
  if ((spec.kind === 'ecb' || spec.kind === 'cbc_nopad') && testcase.data.length % 16 !== 0) return false;
  if ((spec.kind === 'cbc' || spec.kind === 'ecb_pad' || spec.kind === 'webcrypto_cbc') &&
      testcase.operation === 'SymmetricDecrypt' &&
      (testcase.data.length === 0 || testcase.data.length % 16 !== 0)) return false;
  const kwMinimum = testcase.operation === 'SymmetricDecrypt' ? 24 : 16;
  if (spec.kind === 'aeskw' && (testcase.data.length < kwMinimum || testcase.data.length % 8 !== 0)) return false;
  if (spec.kind === 'aeskwp' && (testcase.operation === 'SymmetricEncrypt'
    ? testcase.data.length === 0 : testcase.data.length < 16 || testcase.data.length % 8 !== 0)) return false;
  if (spec.aead && testcase.operation === 'SymmetricDecrypt' && testcase.data.length < 16) return false;
  return true;
}

// --- Shared scratch-poisoning probe after auth/decrypt failure ---

const PROBE_KEY_16 = Uint8Array.from({ length: 16 }, (_, i) => (i * 7 + 3) & 0xff);
const PROBE_KEY_32 = Uint8Array.from({ length: 32 }, (_, i) => (i * 11 + 5) & 0xff);
const PROBE_IV_12 = Uint8Array.from({ length: 12 }, (_, i) => (i * 13 + 1) & 0xff);
const PROBE_IV_16 = Uint8Array.from({ length: 16 }, (_, i) => (i * 17 + 2) & 0xff);
const PROBE_IV_24 = Uint8Array.from({ length: 24 }, (_, i) => (i * 19 + 4) & 0xff);
const PROBE_AAD = Uint8Array.from([0x10, 0x20, 0x30, 0x40, 0x50]);
const PROBE_PT = Uint8Array.from({ length: 37 }, (_, i) => (i * 29 + 7) & 0xff);

function verifyScratchClean(functions, spec, probes, testcase) {
  if (spec.kind === 'gcm' || spec.kind === 'gcmsiv' || spec.kind === 'aessiv' ||
      spec.kind === 'cbc' || spec.kind === 'ecb_pad' || spec.kind === 'aeskw' || spec.kind === 'aeskwp') {
    const gcmOut = functions.gcm(PROBE_KEY_16, PROBE_IV_12, PROBE_AAD).encrypt(PROBE_PT);
    equal(gcmOut, probes.gcm, 'post-error scratch-poison GCM probe', testcase);
    const gcmSivOut = functions.gcmsiv(PROBE_KEY_16, PROBE_IV_12, PROBE_AAD).encrypt(PROBE_PT);
    equal(gcmSivOut, probes.gcmsiv, 'post-error scratch-poison GCM-SIV probe', testcase);
  } else if (spec.kind === 'chacha20poly1305' || spec.kind === 'xchacha20poly1305' || spec.kind === 'xsalsa20poly1305') {
    const ccOut = functions.chacha20poly1305(PROBE_KEY_32, PROBE_IV_12, PROBE_AAD).encrypt(PROBE_PT);
    equal(ccOut, probes.chacha, 'post-error scratch-poison ChaCha-Poly1305 probe', testcase);
  }
}

// --- Output / in-place / overlap helpers ---

function expectedEncryptDstLen(spec, ptLen) {
  if (spec.kind === 'ecb_pad' || spec.kind === 'cbc') return ptLen + (16 - (ptLen % 16));
  if (spec.kind === 'chacha20poly1305' || spec.kind === 'xchacha20poly1305') return ptLen + 16;
  if (spec.kind === 'xsalsa20poly1305') return ptLen + 32;
  return ptLen;
}

function expectedDecryptDstLen(spec, ctLen) {
  if (spec.kind === 'ecb_pad' || spec.kind === 'cbc') return ctLen;
  if (spec.kind === 'chacha20poly1305' || spec.kind === 'xchacha20poly1305') return ctLen - 16;
  if (spec.kind === 'xsalsa20poly1305') return ctLen + 32;
  return ctLen;
}

function exerciseDstModes(functions, spec, testcase, wrappedKey, wrappedIv, wrappedAad, wrappedData, expectedSealed, expectedPlaintext, isV24) {
  const dstMode = testcase.dstMode ?? 'alloc';
  const offset = testcase.offset ?? 0;
  const asBuffer = testcase.asBuffer === true;
  if (!spec.supportsOutput || dstMode === 'alloc') return;

  const encDstOffset = spec.alignedOutput ? 0 : offset;
  const decDstOffset = spec.alignedOutput ? 0 : ((offset + 1) & 3);

  // Verify AES block ciphers cleanly reject unaligned caller-supplied output buffers
  if (spec.alignedOutput && offset !== 0) {
    const encDstLen = expectedEncryptDstLen(spec, wrappedData.view.length);
    const badGuarded = allocGuardedOutput(encDstLen, offset, 0, asBuffer);
    const rejected = outcome(() => nobleEncrypt(functions, spec, testcase, wrappedKey.view, wrappedIv.view, wrappedAad.view, wrappedData.view, undefined, badGuarded.view));
    if (rejected.ok) equal(rejected.value, expectedSealed, 'unaligned-dst encrypt', testcase);
    assertGuardedOutputIntact(badGuarded, `Cipher/${testcase.cipher} unaligned dst guard`);
  }

  if (dstMode === 'fresh') {
    const encDstLen = expectedEncryptDstLen(spec, wrappedData.view.length);
    const encGuarded = allocGuardedOutput(encDstLen, encDstOffset, 0, asBuffer);
    const encOut = nobleEncrypt(functions, spec, testcase, wrappedKey.view, wrappedIv.view, wrappedAad.view, wrappedData.view, undefined, encGuarded.view);
    equal(encOut, expectedSealed, 'caller-dst encrypt', testcase);
    assertGuardedOutputIntact(encGuarded, `Cipher/${testcase.cipher} fresh dst encrypt`);

    const decDstLen = expectedDecryptDstLen(spec, expectedSealed.length);
    const decGuarded = allocGuardedOutput(decDstLen, decDstOffset, 0, asBuffer);
    const sealedWrap = wrapBytes(expectedSealed, (offset + 2) & 3, asBuffer);
    const decOut = nobleDecrypt(functions, spec, testcase, sealedWrap.view, wrappedKey.view, wrappedIv.view, wrappedAad.view, undefined, decGuarded.view);
    equal(decOut, expectedPlaintext, 'caller-dst decrypt', testcase);
    assertUnmodified(sealedWrap, `Cipher/${testcase.cipher} fresh dst sealed input`);
    assertGuardedOutputIntact(decGuarded, `Cipher/${testcase.cipher} fresh dst decrypt`);
    return;
  }

  if (dstMode === 'inplace') {
    if (!spec.supportsInplace) {
      // CFB explicitly rejects overlapping src and dst; assert it fails cleanly rather than corrupting output.
      const len = wrappedData.view.length;
      if (len > 0) {
        const guarded = allocGuardedOutput(len, encDstOffset, 0, asBuffer);
        guarded.view.set(wrappedData.view);
        const res = outcome(() => nobleEncrypt(functions, spec, testcase, wrappedKey.view, wrappedIv.view, wrappedAad.view, guarded.view, undefined, guarded.view));
        if (res.ok) equal(res.value, expectedSealed, 'inplace encrypt', testcase);
        assertGuardedOutputIntact(guarded, `Cipher/${testcase.cipher} non-inplace overlap guard`);
      }
      return;
    }

    // In-place encrypt
    const ptLen = wrappedData.view.length;
    const encDstLen = expectedEncryptDstLen(spec, ptLen);
    const encGuarded = allocGuardedOutput(encDstLen, encDstOffset, 0, asBuffer);
    const encSrcOff = spec.kind === 'xsalsa20poly1305' ? 32 : 0;
    encGuarded.view.set(wrappedData.view, encSrcOff);
    const encSrcView = encGuarded.view.subarray(encSrcOff, encSrcOff + ptLen);
    const encOut = nobleEncrypt(functions, spec, testcase, wrappedKey.view, wrappedIv.view, wrappedAad.view, encSrcView, undefined, encGuarded.view);
    equal(encOut, expectedSealed, 'in-place encrypt', testcase);
    assertGuardedOutputIntact(encGuarded, `Cipher/${testcase.cipher} in-place encrypt`);

    // In-place decrypt
    const ctLen = expectedSealed.length;
    const decDstLen = expectedDecryptDstLen(spec, ctLen);
    const decBufLen = Math.max(ctLen, decDstLen);
    const decGuarded = allocGuardedOutput(decBufLen, decDstOffset, 0, asBuffer);
    decGuarded.view.set(expectedSealed, 0);
    const decSrcView = decGuarded.view.subarray(0, ctLen);
    const decDstView = decGuarded.view.subarray(0, decDstLen);
    const decOut = nobleDecrypt(functions, spec, testcase, decSrcView, wrappedKey.view, wrappedIv.view, wrappedAad.view, undefined, decDstView);
    equal(decOut, expectedPlaintext, 'in-place decrypt', testcase);
    assertGuardedOutputIntact(decGuarded, `Cipher/${testcase.cipher} in-place decrypt`);
    return;
  }

  if (dstMode === 'overlap') {
    const ptLen = wrappedData.view.length;
    const encDstLen = expectedEncryptDstLen(spec, ptLen);
    // 1. Safe backward overlap (dst starts before src): valid on both v2.3 and v2.4+
    //    (CFB rejects all overlap, others must match oracle cleanly).
    if (ptLen > 0) {
      const shift = spec.kind === 'xsalsa20poly1305' ? 48 : 16;
      const total = Math.max(encDstLen, shift + ptLen);
      const guarded = allocGuardedOutput(total, encDstOffset, 0, asBuffer);
      guarded.view.set(wrappedData.view, shift);
      const srcView = guarded.view.subarray(shift, shift + ptLen);
      const dstView = guarded.view.subarray(0, encDstLen);
      const res = outcome(() => nobleEncrypt(functions, spec, testcase, wrappedKey.view, wrappedIv.view, wrappedAad.view, srcView, undefined, dstView));
      if (res.ok) equal(res.value, expectedSealed, 'backward-overlap encrypt', testcase);
      assertGuardedOutputIntact(guarded, `Cipher/${testcase.cipher} backward-overlap encrypt`);
    }
    // 2. Complex forward overlap (src < dst): v2.4+ guards all ciphers (v2.3 only guarded AES modes).
    if (ptLen > 4 && (isV24 || !spec.stream)) {
      const total = encDstLen + 4;
      const guarded = allocGuardedOutput(total, encDstOffset, 0, asBuffer);
      guarded.view.set(wrappedData.view, 0);
      const srcView = guarded.view.subarray(0, ptLen);
      const dstView = guarded.view.subarray(4, 4 + encDstLen);
      const res = outcome(() => nobleEncrypt(functions, spec, testcase, wrappedKey.view, wrappedIv.view, wrappedAad.view, srcView, undefined, dstView));
      if (res.ok) equal(res.value, expectedSealed, 'complex-overlap encrypt', testcase);
      assertGuardedOutputIntact(guarded, `Cipher/${testcase.cipher} complex-overlap encrypt`);
    }
    // 3. dst overlapping key buffer: v2.4+ guards all ciphers (v2.3 lacked key-overlap check on ChaCha/XSalsa AEADs).
    const isArxAead = spec.kind === 'chacha20poly1305' || spec.kind === 'xchacha20poly1305' || spec.kind === 'xsalsa20poly1305';
    if (encDstLen >= 8 && (isV24 || !isArxAead)) {
      const kLen = wrappedKey.view.length;
      const overlapStart = Math.min(4, kLen);
      const total = Math.max(kLen, overlapStart + encDstLen);
      const guarded = allocGuardedOutput(total, encDstOffset, 0, asBuffer);
      guarded.view.set(wrappedKey.view, 0);
      const keyView = guarded.view.subarray(0, kLen);
      const dstView = guarded.view.subarray(overlapStart, overlapStart + encDstLen);
      const res = outcome(() => nobleEncrypt(functions, spec, testcase, keyView, wrappedIv.view, wrappedAad.view, wrappedData.view, undefined, dstView));
      if (res.ok) equal(res.value, expectedSealed, 'key-overlap encrypt', testcase);
      assertGuardedOutputIntact(guarded, `Cipher/${testcase.cipher} key-overlap encrypt`);
    }
  }
}

// --- Specialized execution paths: MAC, Core, FPE, RNG, WebCrypto ---

function computeSplitBounds(length, splitPoints, segmentPadded) {
  if (length === 0) return [0];
  const rawPoints = Array.isArray(splitPoints) && splitPoints.length > 0
    ? splitPoints
    : [Math.floor(length / 3), Math.floor((2 * length) / 3)];
  const unique = new Set();
  for (const p of rawPoints) {
    let clamped = Math.max(0, Math.min(length, p | 0));
    if (segmentPadded) clamped -= clamped % 16;
    if (clamped > 0 && clamped < length) unique.add(clamped);
  }
  const sorted = [...unique].sort((a, b) => a - b);
  sorted.push(length);
  return sorted;
}

function executeMac(functions, spec, testcase, isV24) {
  const offset = testcase.offset ?? 0;
  const asBuffer = testcase.asBuffer === true;
  const wKey = wrapBytes(testcase.key, offset, asBuffer);
  const wData = wrapBytes(testcase.data, (offset + 1) & 3, asBuffer);

  const oneShot = nobleMacOneShot(functions, spec, wKey.view, wData.view);
  assertUnmodified(wKey, `MAC/${testcase.cipher} one-shot key`);
  assertUnmodified(wData, `MAC/${testcase.cipher} one-shot data`);
  assertOwnedOutput(oneShot, [wKey.view, wData.view], `MAC/${testcase.cipher} one-shot`);

  // Incremental streaming parity crossing thresholds (16/32/128B for poly1305, 512B for ghash/polyval)
  const macCtor = spec.kind === 'poly1305' ? functions.poly1305
    : spec.kind === 'ghash' ? functions.ghash
      : spec.kind === 'polyval' ? functions.polyval
        : functions.cmac;
  const expectedLength = spec.segmentPaddedMac ? testcase.expectedLength : undefined;
  const inst = expectedLength !== undefined ? macCtor.create(wKey.view, expectedLength) : macCtor.create(wKey.view);
  const bounds = computeSplitBounds(testcase.data.length, testcase.splitPoints, spec.segmentPaddedMac === true);
  let prev = 0;
  // Also feed an empty chunk to exercise zero-length update handling
  inst.update(wrapBytes(new Uint8Array(0), offset, asBuffer).view);
  for (let idx = 0; idx < bounds.length; idx++) {
    const end = bounds[idx];
    const chunk = wrapBytes(testcase.data.subarray(prev, end), (offset + idx) & 3, asBuffer);
    inst.update(chunk.view);
    assertUnmodified(chunk, `MAC/${testcase.cipher} chunk[${idx}]`);
    prev = end;
  }
  const streamed = inst.digest();
  equal(streamed, oneShot, 'MAC incremental vs one-shot', testcase);
  assertOwnedOutput(streamed, [wKey.view, wData.view], `MAC/${testcase.cipher} streamed`);
  // Post-digest must reject further update/digest calls
  if (outcome(() => inst.update(new Uint8Array(1))).ok) {
    throw new Error(`MAC/${testcase.cipher} accepted update() after digest()`);
  }
  if (outcome(() => inst.digest()).ok) {
    throw new Error(`MAC/${testcase.cipher} accepted second digest()`);
  }

  // digestInto with trailing guard bytes (CMAC always requires 4-byte aligned output;
  // GHASH/Polyval require 4-byte aligned output on v2.3 and accept unaligned on v2.4+)
  const instInto = expectedLength !== undefined ? macCtor.create(wKey.view, expectedLength) : macCtor.create(wKey.view);
  instInto.update(wData.view);
  const needsAlignedInto = spec.kind === 'cmac' || (spec.segmentPaddedMac && !isV24);
  if (needsAlignedInto && offset !== 0) {
    const badGuarded = allocGuardedOutput(16, offset, 8, asBuffer);
    if (outcome(() => instInto.digestInto(badGuarded.view)).ok) {
      throw new Error(`MAC/${testcase.cipher} unexpectedly accepted unaligned digestInto`);
    }
    assertGuardedOutputIntact(badGuarded, `MAC/${testcase.cipher} unaligned digestInto guard`);
  }
  const intoOffset = needsAlignedInto ? 0 : offset;
  const guarded = allocGuardedOutput(16, intoOffset, 8, asBuffer);
  instInto.digestInto(guarded.view);
  equal(guarded.view.subarray(0, 16), oneShot, 'MAC digestInto', testcase);
  assertGuardedOutputIntact(guarded, `MAC/${testcase.cipher} digestInto`);
  instInto.destroy();
  if (outcome(() => instInto.digest()).ok) {
    throw new Error(`MAC/${testcase.cipher} accepted digest() after destroy()`);
  }

  // Independent oracle check
  const oracle = hasNodeOracle(spec, testcase.key.length)
    ? nodeEncrypt(spec, testcase)
    : externalEncrypt(spec, testcase);
  if (oracle !== undefined) {
    const label = hasNodeOracle(spec, testcase.key.length) ? 'Node/OpenSSL MAC oracle' : externalOracleLabel(spec);
    equal(oneShot, oracle, label, testcase);
  }
  return oneShot;
}

function executeCore(functions, spec, testcase) {
  const offset = testcase.offset ?? 0;
  const asBuffer = testcase.asBuffer === true;
  const wKey = wrapBytes(testcase.key, offset, asBuffer);
  const wIv = wrapBytes(testcase.iv, (offset + 1) & 3, asBuffer);
  const actual = nobleCore(functions, spec, wKey.view, wIv.view);
  assertUnmodified(wKey, `Core/${testcase.cipher} key`);
  assertUnmodified(wIv, `Core/${testcase.cipher} iv`);
  const oracle = externalEncrypt(spec, testcase);
  equal(actual, oracle, externalOracleLabel(spec), testcase);
  return actual;
}

function executeFpe(functions, spec, testcase) {
  const offset = testcase.offset ?? 0;
  const asBuffer = testcase.asBuffer === true;
  const wKey = wrapBytes(testcase.key, offset, asBuffer);
  const wTweak = wrapBytes(testcase.iv, (offset + 1) & 3, asBuffer);
  const wData = wrapBytes(testcase.data, (offset + 2) & 3, asBuffer);

  if (spec.kind === 'ff1') {
    const radix = testcase.ff1Radix ?? 10;
    const digits = ff1DataToDigits(wData.view, radix);
    const ff1 = functions.FF1(radix, wKey.view, wTweak.view);
    if (testcase.operation === 'SymmetricDecrypt') {
      const dec = ff1.decrypt(digits);
      const reEnc = ff1.encrypt(dec);
      equalArray(reEnc, digits, 'FF1 decrypt->encrypt bijection', testcase);
      assertUnmodified(wKey, 'FF1 key');
      assertUnmodified(wTweak, 'FF1 tweak');
      return ff1DigitsToData(dec, radix);
    }
    const enc = ff1.encrypt(digits);
    const dec = ff1.decrypt(enc);
    equalArray(dec, digits, 'FF1 encrypt->decrypt bijection', testcase);
    assertUnmodified(wKey, 'FF1 key');
    assertUnmodified(wTweak, 'FF1 tweak');
    return ff1DigitsToData(enc, radix);
  }

  // BinaryFF1
  const bf = functions.BinaryFF1(wKey.view, wTweak.view);
  if (testcase.operation === 'SymmetricDecrypt') {
    const dec = bf.decrypt(wData.view);
    const reEnc = bf.encrypt(dec);
    equal(reEnc, wData.view, 'BinaryFF1 decrypt->encrypt bijection', testcase);
    assertUnmodified(wKey, 'BinaryFF1 key');
    assertUnmodified(wTweak, 'BinaryFF1 tweak');
    assertUnmodified(wData, 'BinaryFF1 data');
    return dec;
  }
  const enc = bf.encrypt(wData.view);
  const dec = bf.decrypt(enc);
  equal(dec, wData.view, 'BinaryFF1 encrypt->decrypt bijection', testcase);
  // Also exercise number[] array input contract on BinaryFF1
  const encFromArray = bf.encrypt(Array.from(wData.view));
  equal(encFromArray, enc, 'BinaryFF1 Array vs Uint8Array parity', testcase);
  assertUnmodified(wKey, 'BinaryFF1 key');
  assertUnmodified(wTweak, 'BinaryFF1 tweak');
  assertUnmodified(wData, 'BinaryFF1 data');
  return enc;
}

function executeRng(functions, spec, testcase, isV24) {
  const offset = testcase.offset ?? 0;
  // On v2.3.0, rngAesCtrDrbg128/256 used `seed.slice()` which aliases Node Buffers and zeroes them in clean().
  // On v2.4+, Buffer seeds must NEVER be zeroed.
  const isAesDrbg = spec.rngKind === 'aes128' || spec.rngKind === 'aes256';
  const useBufferSeed = isAesDrbg ? (isV24 ? true : false) : (testcase.asBuffer === true);
  const wSeed1 = wrapBytes(testcase.key, offset, useBufferSeed);
  const wSeed2 = wrapBytes(testcase.key, (offset + 1) & 3, false);
  const wPers = testcase.iv.length > 0 ? wrapBytes(testcase.iv, (offset + 2) & 3, testcase.asBuffer === true) : undefined;

  const ctor = spec.rngKind === 'aes128' ? functions.rngAesCtrDrbg128
    : spec.rngKind === 'aes256' ? functions.rngAesCtrDrbg256
      : spec.rngKind === 'chacha20' ? functions.rngChacha20
        : functions.rngChacha8;

  const r1 = isAesDrbg && wPers !== undefined ? ctor(wSeed1.view, wPers.view) : ctor(wSeed1.view);
  const r2 = isAesDrbg && wPers !== undefined ? ctor(wSeed2.view, wPers.view) : ctor(wSeed2.view);
  assertUnmodified(wSeed1, `RNG/${testcase.cipher} constructor seed (${useBufferSeed ? 'Buffer' : 'Uint8Array'})`);
  assertUnmodified(wSeed2, `RNG/${testcase.cipher} constructor seed2`);
  if (wPers !== undefined) assertUnmodified(wPers, `RNG/${testcase.cipher} personalization`);

  // Derive deterministic output sizes from testcase.data
  const n1 = 1 + ((testcase.data[0] ?? 31) % 64);
  const n2 = 1 + ((testcase.data[1] ?? 15) % 64);
  const out1a = r1.randomBytes(n1);
  const out2a = r2.randomBytes(n1);
  equal(out1a, out2a, 'RNG determinism step 1', testcase);
  assertOwnedOutput(out1a, [wSeed1.view], `RNG/${testcase.cipher} randomBytes(1)`);

  // Prepare reseed entropy
  const reseedRaw = isAesDrbg
    ? (() => {
      const buf = new Uint8Array(spec.keyLength);
      for (let i = 0; i < buf.length; i++) buf[i] = testcase.data[i % Math.max(1, testcase.data.length)] ?? (i ^ 0x5a);
      return buf;
    })()
    : (testcase.data.length > 0 ? testcase.data : Uint8Array.of(1, 2, 3, 4));
  const wReseed = wrapBytes(reseedRaw, (offset + 3) & 3, useBufferSeed);
  r1.addEntropy(wReseed.view);
  r2.addEntropy(wReseed.view);
  assertUnmodified(wReseed, `RNG/${testcase.cipher} addEntropy`);

  // Test clone() fork determinism & isolation on ChaCha RNGs (clone() advances the parent stream)
  if (!isAesDrbg && typeof r1.clone === 'function') {
    const c1 = r1.clone();
    const c2 = r2.clone();
    const cOut1 = c1.randomBytes(n2);
    const cOut2 = c2.randomBytes(n2);
    equal(cOut1, cOut2, 'RNG clone fork determinism', testcase);
    c1.clean();
    c2.clean();
  }

  const out1b = r1.randomBytes(n2);
  const out2b = r2.randomBytes(n2);
  equal(out1b, out2b, 'RNG determinism step 2', testcase);

  r1.clean();
  r2.clean();
  if (isV24) {
    if (outcome(() => r1.randomBytes(1)).ok) {
      throw new Error(`RNG/${testcase.cipher} produced bytes after clean()`);
    }
    if (outcome(() => r1.addEntropy(wReseed.view)).ok) {
      throw new Error(`RNG/${testcase.cipher} accepted addEntropy() after clean()`);
    }
  }
  return out1b;
}

async function executeWebCrypto(functions, spec, testcase) {
  const offset = testcase.offset ?? 0;
  const asBuffer = testcase.asBuffer === true;
  const wKey = wrapBytes(testcase.key, offset, asBuffer);
  const wIv = wrapBytes(testcase.iv, (offset + 1) & 3, asBuffer);
  const wAad = wrapBytes(testcase.aad, (offset + 2) & 3, asBuffer);
  const wData = wrapBytes(testcase.data, (offset + 3) & 3, asBuffer);

  const syncCipher = () => {
    if (spec.kind === 'webcrypto_cbc') return functions.cbc(wKey.view, wIv.view);
    if (spec.kind === 'webcrypto_ctr') return functions.ctr(wKey.view, wIv.view);
    return functions.gcm(wKey.view, wIv.view, wAad.view);
  };
  const asyncCipher = () => nobleCipher(functions, spec, wKey.view, wIv.view, wAad.view);

  if (testcase.mode === 'raw') {
    const encrypting = testcase.operation === 'SymmetricEncrypt';
    const actual = await asyncOutcome(() => encrypting
      ? asyncCipher().encrypt(wData.view)
      : asyncCipher().decrypt(wData.view));
    if (interoperableShape(spec, testcase)) {
      const syncRef = outcome(() => encrypting
        ? syncCipher().encrypt(testcase.data)
        : syncCipher().decrypt(testcase.data));
      equalOutcome(actual, syncRef, 'raw WebCrypto vs sync Noble', testcase);
      const nodeRef = outcome(() => encrypting
        ? nodeEncrypt(spec, testcase)
        : nodeDecrypt(spec, testcase, testcase.data));
      equalOutcome(actual, nodeRef, 'raw WebCrypto vs Node/OpenSSL', testcase);
    }
    return { outcome: actual.ok ? 'accept' : 'reject', value: actual.value };
  }

  if (testcase.operation === 'SymmetricDecrypt') {
    const actual = await asyncOutcome(() => asyncCipher().decrypt(wData.view));
    const syncRef = outcome(() => syncCipher().decrypt(testcase.data));
    const nodeRef = outcome(() => nodeDecrypt(spec, testcase, testcase.data));
    equalOutcome(actual, syncRef, 'WebCrypto decrypt vs sync Noble', testcase);
    equalOutcome(actual, nodeRef, 'WebCrypto decrypt vs Node/OpenSSL', testcase);
    assertUnmodified(wKey, `WebCrypto/${testcase.cipher} key`);
    assertUnmodified(wIv, `WebCrypto/${testcase.cipher} iv`);
    assertUnmodified(wAad, `WebCrypto/${testcase.cipher} aad`);
    assertUnmodified(wData, `WebCrypto/${testcase.cipher} data`);
    return actual.ok ? actual.value : new Uint8Array();
  }

  // SymmetricEncrypt
  const inst = asyncCipher();
  const sealed = await inst.encrypt(wData.view);
  // Verify double-encrypt throws on WebCrypto cipher instance
  if ((await asyncOutcome(() => inst.encrypt(wData.view))).ok) {
    throw new Error(`WebCrypto/${testcase.cipher} allowed second encrypt()`);
  }
  const opened = await asyncCipher().decrypt(sealed);
  equal(opened, testcase.data, 'WebCrypto encrypt/decrypt', testcase);
  equal(sealed, syncCipher().encrypt(testcase.data), 'WebCrypto vs sync Noble', testcase);
  equal(sealed, nodeEncrypt(spec, testcase), 'WebCrypto vs Node/OpenSSL', testcase);
  assertUnmodified(wKey, `WebCrypto/${testcase.cipher} key`);
  assertUnmodified(wIv, `WebCrypto/${testcase.cipher} iv`);
  assertUnmodified(wAad, `WebCrypto/${testcase.cipher} aad`);
  assertUnmodified(wData, `WebCrypto/${testcase.cipher} data`);

  if (spec.aead) {
    const damaged = Uint8Array.from(sealed);
    damaged[damaged.length - 1] ^= 1;
    if ((await asyncOutcome(() => asyncCipher().decrypt(damaged))).ok) {
      throw new Error(`WebCrypto/${testcase.cipher} accepted modified tag`);
    }
  }
  return sealed;
}

// --- Raw mode execution ---

function executeRaw(functions, spec, testcase) {
  if (spec.async) return executeWebCrypto(functions, spec, testcase);
  const offset = testcase.offset ?? 0;
  const asBuffer = testcase.asBuffer === true;
  const wKey = wrapBytes(testcase.key, offset, asBuffer);
  const wIv = wrapBytes(testcase.iv, (offset + 1) & 3, asBuffer);
  const wAad = wrapBytes(testcase.aad, (offset + 2) & 3, asBuffer);
  const wData = wrapBytes(testcase.data, (offset + 3) & 3, asBuffer);

  if (spec.rng) {
    const res = outcome(() => executeRng(functions, spec, testcase, true));
    return { outcome: res.ok ? 'accept' : 'reject', value: res.value };
  }

  const encrypting = testcase.operation === 'SymmetricEncrypt';
  const actual = outcome(() => encrypting
    ? nobleEncrypt(functions, spec, testcase, wKey.view, wIv.view, wAad.view, wData.view, testcase.extraAad)
    : nobleDecrypt(functions, spec, testcase, wData.view, wKey.view, wIv.view, wAad.view, testcase.extraAad));
  assertUnmodified(wKey, `raw Cipher/${testcase.cipher} key`);
  assertUnmodified(wIv, `raw Cipher/${testcase.cipher} iv`);
  assertUnmodified(wAad, `raw Cipher/${testcase.cipher} aad`);
  assertUnmodified(wData, `raw Cipher/${testcase.cipher} data`);

  const hasNode = hasNodeOracle(spec, testcase.key.length);
  const interoperable = interoperableShape(spec, testcase);
  if (interoperable && (hasNode || hasExternalOracle(spec))) {
    const oracle = hasNode
      ? outcome(() => encrypting ? nodeEncrypt(spec, testcase) : nodeDecrypt(spec, testcase, testcase.data))
      : outcome(() => encrypting ? externalEncrypt(spec, testcase) : externalDecrypt(spec, testcase, testcase.data));
    const label = hasNode ? 'raw Node/OpenSSL oracle' : `raw ${externalOracleLabel(spec)}`;
    equalOutcome(actual, oracle, label, testcase);
  }
  return { outcome: actual.ok ? 'accept' : 'reject', value: actual.value };
}

// --- Encrypt-then-mutate materialization for SymmetricDecrypt ---

function materializeDecryptCase(functions, testcase, prng) {
  const spec = SPECS_BY_NAME.get(testcase.cipher);
  if (spec === undefined || spec.mac || spec.core || spec.rng || spec.fpe) return testcase;

  // Encrypt valid plaintext synchronously (for webcrypto_*, use sync Noble AES counterpart)
  let sealed;
  if (spec.kind === 'webcrypto_cbc') sealed = functions.cbc(testcase.key, testcase.iv).encrypt(testcase.data);
  else if (spec.kind === 'webcrypto_ctr') sealed = functions.ctr(testcase.key, testcase.iv).encrypt(testcase.data);
  else if (spec.kind === 'webcrypto_gcm') sealed = functions.gcm(testcase.key, testcase.iv, testcase.aad).encrypt(testcase.data);
  else sealed = nobleEncrypt(functions, spec, testcase);

  const result = {
    ...testcase,
    key: Uint8Array.from(testcase.key),
    iv: Uint8Array.from(testcase.iv),
    aad: Uint8Array.from(testcase.aad),
    data: Uint8Array.from(sealed),
  };
  if (Array.isArray(testcase.extraAad)) {
    result.extraAad = testcase.extraAad.map((part) => Uint8Array.from(part));
  }

  const kind = testcase.tamperKind ?? 'none';
  if (kind === 'none') return result;

  if (kind === 'tag-bit') {
    if (spec.aead && result.data.length >= 16) {
      const start = spec.tagAtStart ? 0 : result.data.length - 16;
      const idx = start + (prng ? prng.int(16) : 0);
      result.data[idx] ^= 1 << (prng ? prng.int(8) : 0);
    } else if ((spec.kind === 'aeskw' || spec.kind === 'aeskwp') && result.data.length >= 8) {
      const idx = prng ? prng.int(8) : 0;
      result.data[idx] ^= 1 << (prng ? prng.int(8) : 0);
    } else if (result.data.length > 0) {
      result.data[result.data.length - 1] ^= 1;
    }
    return result;
  }

  if (kind === 'body-bit') {
    if (spec.aead && result.data.length > 16) {
      const bodyStart = spec.tagAtStart ? 16 : 0;
      const bodyLen = result.data.length - 16;
      const idx = bodyStart + (prng ? prng.int(bodyLen) : Math.floor(bodyLen / 2));
      result.data[idx] ^= 1 << (prng ? prng.int(8) : 0);
    } else if (result.data.length > 0) {
      const idx = prng ? prng.int(result.data.length) : 0;
      result.data[idx] ^= 1 << (prng ? prng.int(8) : 0);
    }
    return result;
  }

  if (kind === 'aad-bit' && spec.aead && !spec.noAad) {
    if (result.aad.length > 0) {
      const idx = prng ? prng.int(result.aad.length) : 0;
      result.aad[idx] ^= 1 << (prng ? prng.int(8) : 0);
    } else if (Array.isArray(result.extraAad) && result.extraAad.some((part) => part.length > 0)) {
      const targetPart = result.extraAad.find((part) => part.length > 0);
      targetPart[prng ? prng.int(targetPart.length) : 0] ^= 1;
    } else {
      result.aad = Uint8Array.of(0x42);
    }
    return result;
  }

  if (kind === 'iv-bit' && result.iv.length > 0) {
    const idx = prng ? prng.int(result.iv.length) : 0;
    result.iv[idx] ^= 1 << (prng ? prng.int(8) : 0);
    return result;
  }

  if (kind === 'pad-corrupt' && spec.padded && result.data.length >= 16) {
    const targetPads = [0x00, 0x01, 0x02, 0x10, 0x11];
    const desired = targetPads[prng ? prng.int(targetPads.length) : 0];
    const origPad = 16 - (testcase.data.length % 16);
    if (spec.kind === 'cbc' || spec.kind === 'webcrypto_cbc') {
      // In CBC, flipping the penultimate block's last byte (or IV's last byte for 1-block ct)
      // forces the decrypted last byte to equal `desired`.
      const delta = origPad ^ desired;
      if (result.data.length >= 32) {
        result.data[result.data.length - 17] ^= delta || 1;
      } else {
        result.iv[15] ^= delta || 1;
      }
    } else {
      result.data[result.data.length - 1] ^= (desired || 1);
    }
    return result;
  }

  if (kind === 'truncate' && result.data.length > 0) {
    result.data = result.data.subarray(0, result.data.length - 1);
    if (!interoperableShape(spec, result)) {
      result.mode = 'raw';
      result.matched = false;
    }
    return result;
  }

  if (kind === 'append') {
    const next = new Uint8Array(result.data.length + 1);
    next.set(result.data);
    next[result.data.length] = prng ? (prng.next() & 0xff) : 0x01;
    result.data = next;
    if (!interoperableShape(spec, result)) {
      result.mode = 'raw';
      result.matched = false;
    }
    return result;
  }

  return result;
}

// --- Startup self-tests (KATs + oracle cross-checks) ---

function selfTest(functions, isV24) {
  const gcm = {
    version: 1,
    operation: 'Cipher',
    cipher: 'AES_128_GCM',
    key: new Uint8Array(16),
    iv: new Uint8Array(12),
    aad: new Uint8Array(),
    data: new Uint8Array(),
  };
  equal(nobleEncrypt(functions, SPECS_BY_NAME.get(gcm.cipher), gcm),
    Buffer.from('58e2fccefa7e3061367f1d57a4e7455a', 'hex'), 'NIST GCM known-answer', gcm);

  const gcmSiv = {
    version: 1,
    operation: 'Cipher',
    cipher: 'AES_128_GCM_SIV',
    key: Uint8Array.from(Buffer.from('01000000000000000000000000000000', 'hex')),
    iv: Uint8Array.from(Buffer.from('030000000000000000000000', 'hex')),
    aad: new Uint8Array(),
    data: new Uint8Array(),
  };
  const gcmSivOut = nobleEncrypt(functions, SPECS_BY_NAME.get(gcmSiv.cipher), gcmSiv);
  equal(gcmSivOut, Buffer.from('dc20e2d83f25705bb49e439eca56de25', 'hex'), 'RFC 8452 known-answer', gcmSiv);
  equal(gcmSivOut, nodeEncrypt(SPECS_BY_NAME.get(gcmSiv.cipher), gcmSiv), 'Node OpenSSL AES-128-GCM-SIV oracle', gcmSiv);

  const gcmSivPayload = { ...gcmSiv, data: Uint8Array.from(Buffer.from('0100000000000000', 'hex')) };
  equal(nobleEncrypt(functions, SPECS_BY_NAME.get(gcmSivPayload.cipher), gcmSivPayload),
    Buffer.from('b5d839330ac7b786578782fff6013b815b287c22493a364c', 'hex'),
    'RFC 8452 payload known-answer', gcmSivPayload);

  const gcmSiv192 = {
    version: 1,
    operation: 'Cipher',
    cipher: 'AES_192_GCM_SIV',
    key: Uint8Array.from({ length: 24 }, (_, i) => i + 1),
    iv: Uint8Array.from({ length: 12 }, (_, i) => i + 30),
    aad: Uint8Array.from([1, 2, 3, 4, 5]),
    data: Uint8Array.from({ length: 65 }, (_, i) => (i * 7) & 0xff),
  };
  equal(nobleEncrypt(functions, SPECS_BY_NAME.get(gcmSiv192.cipher), gcmSiv192),
    nodeEncrypt(SPECS_BY_NAME.get(gcmSiv192.cipher), gcmSiv192),
    'Node OpenSSL AES-192-GCM-SIV oracle', gcmSiv192);

  const siv = {
    version: 1,
    operation: 'Cipher',
    cipher: 'AES_128_SIV_CMAC',
    key: Uint8Array.from(Buffer.from('fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff', 'hex')),
    iv: new Uint8Array(),
    aad: Uint8Array.from(Buffer.from('101112131415161718191a1b1c1d1e1f2021222324252627', 'hex')),
    data: Uint8Array.from(Buffer.from('112233445566778899aabbccddee', 'hex')),
  };
  equal(nobleEncrypt(functions, SPECS_BY_NAME.get(siv.cipher), siv),
    Buffer.from('85632d07c6e8f37f950acd320a2ecc9340c02b9690c4dc04daef7f6afe5c', 'hex'),
    'RFC 5297 known-answer', siv);

  // RFC 5649 requires every recovered KWP pad octet to be zero.
  const kwpKey = new Uint8Array(16);
  const malformedKwpBlock = Buffer.from('a65959a6000000014200000000000001', 'hex');
  const kwpCipher = createCipheriv('aes-128-ecb', kwpKey, null);
  kwpCipher.setAutoPadding(false);
  const malformedKwp = Buffer.concat([kwpCipher.update(malformedKwpBlock), kwpCipher.final()]);
  if (outcome(() => functions.aeskwp(kwpKey).decrypt(malformedKwp)).ok) {
    throw new Error('AES-KWP accepted nonzero recovered padding');
  }

  // eSTREAM Salsa20/20 KATs
  const salsa = {
    version: 1,
    operation: 'Cipher',
    cipher: 'SALSA20_128',
    key: Uint8Array.of(0x80, ...new Uint8Array(15)),
    iv: new Uint8Array(8),
    aad: new Uint8Array(),
    data: new Uint8Array(64),
  };
  equal(nobleEncrypt(functions, SPECS_BY_NAME.get(salsa.cipher), salsa), Buffer.from(
    '4dfa5e481da23ea09a31022050859936da52fcee218005164f267cb65f5cfd7f' +
    '2b4f97e0ff16924a52df269515110a07f9e460bc65ef95da58f740b7d1dbb0aa', 'hex'),
  'eSTREAM Salsa20/20 known-answer', salsa);

  const salsa256 = { ...salsa, cipher: 'SALSA20_256', key: Uint8Array.of(0x80, ...new Uint8Array(31)) };
  const salsa256Sealed = nobleEncrypt(functions, SPECS_BY_NAME.get(salsa256.cipher), salsa256);
  equal(salsa256Sealed, externalEncrypt(SPECS_BY_NAME.get(salsa256.cipher), salsa256),
    'libsodium WASM oracle', salsa256);
  equal(salsa256Sealed, Buffer.from(
    'e3be8fdd8beca2e3ea8ef9475b29a6e7003951e1097a5c38d23b7a5fad9f6844' +
    'b22c97559e2723c7cbbd3fe4fc8d9a0744652a83e72a9c461876af4d7ef1a117', 'hex'),
  'eSTREAM Salsa20/20 known-answer', salsa256);

  // DJB ChaCha8 / ChaCha12 all-zero 64-byte KATs
  const cc8 = { version: 1, operation: 'Cipher', cipher: 'CHACHA8', key: new Uint8Array(32), iv: new Uint8Array(12), aad: new Uint8Array(), data: new Uint8Array(64) };
  equal(nobleEncrypt(functions, SPECS_BY_NAME.get('CHACHA8'), cc8), Buffer.from(
    '3e00ef2f895f40d67f5bb8e81f09a5a12c840ec3ce9a7f3b181be188ef711a1e' +
    '984ce172b9216f419f445367456d5619314a42a3da86b001387bfdb80e0cfe42', 'hex'),
  'ChaCha8 known-answer', cc8);

  const cc12 = { ...cc8, cipher: 'CHACHA12' };
  equal(nobleEncrypt(functions, SPECS_BY_NAME.get('CHACHA12'), cc12), Buffer.from(
    '9bf49a6a0755f953811fce125f2683d50429c3bb49e074147e0089a52eae155f' +
    '0564f879d27ae3c02ce82834acfa8c793a629f2ca0de6919610be82f411326be', 'hex'),
  'ChaCha12 known-answer', cc12);

  // XChaCha20-Poly1305 & XSalsa20-Poly1305 / secretbox
  const xchacha = {
    version: 1,
    operation: 'Cipher',
    cipher: 'XCHACHA20_POLY1305',
    key: Uint8Array.from({ length: 32 }, (_, index) => index),
    iv: Uint8Array.from({ length: 24 }, (_, index) => index + 32),
    aad: Uint8Array.of(1, 3, 3, 7),
    data: Uint8Array.from({ length: 65 }, (_, index) => (index * 5) & 0xff),
  };
  const xchachaSpec = SPECS_BY_NAME.get(xchacha.cipher);
  const xchachaSealed = nobleEncrypt(functions, xchachaSpec, xchacha);
  equal(xchachaSealed, externalEncrypt(xchachaSpec, xchacha), 'libsodium WASM oracle', xchacha);
  equal(externalDecrypt(xchachaSpec, xchacha, xchachaSealed), xchacha.data, 'libsodium WASM decrypt', xchacha);

  const xsalsa = {
    version: 1,
    operation: 'Cipher',
    cipher: 'XSALSA20_POLY1305',
    key: Uint8Array.from(Buffer.from('givKPH4F/eDcIEUZcws1+BIWqcnx35Ul4qkA7Ilxj1c=', 'base64')),
    iv: Uint8Array.from(Buffer.from('crkCCNKADjatFscwlBoDjXw62dhwMNMp', 'base64')),
    aad: new Uint8Array(),
    data: new Uint8Array(),
  };
  const xsalsaSealed = functions.xsalsa20poly1305(xsalsa.key, xsalsa.iv).encrypt(xsalsa.data);
  equal(xsalsaSealed, functions.secretbox(xsalsa.key, xsalsa.iv).seal(xsalsa.data), 'secretbox seal parity', xsalsa);
  equal(xsalsaSealed, sodium.crypto_secretbox_easy(xsalsa.data, xsalsa.iv, xsalsa.key), 'libsodium WASM oracle', xsalsa);
  equal(xsalsaSealed, Buffer.from('ebNFUe0iT6F8tkYMy5Cg2Q==', 'base64'), 'TweetNaCl secretbox known-answer', xsalsa);
  const damaged = Uint8Array.from(xsalsaSealed);
  damaged[0] ^= 1;
  if (outcome(() => functions.xsalsa20poly1305(xsalsa.key, xsalsa.iv).decrypt(damaged)).ok) {
    throw new Error('TweetNaCl secretbox accepted modified tag');
  }
  if (outcome(() => sodium.crypto_secretbox_open_easy(damaged, xsalsa.iv, xsalsa.key)).ok) {
    throw new Error('libsodium secretbox accepted modified tag');
  }

  // RFC 4493 AES-128-CMAC KATs (empty, 16B, 40B) + Node AES-ECB CMAC oracle
  const cmacKey = Uint8Array.from(Buffer.from('2b7e151628aed2a6abf7158809cf4f3c', 'hex'));
  const cmac1 = { version: 1, operation: 'Cipher', cipher: 'AES_128_CMAC', key: cmacKey, iv: new Uint8Array(), aad: new Uint8Array(), data: new Uint8Array() };
  equal(functions.cmac(cmac1.data, cmacKey), Buffer.from('bb1d6929e95937287fa37d129b756746', 'hex'), 'RFC 4493 CMAC empty', cmac1);
  equal(nodeCmacRef(cmacKey, cmac1.data), Buffer.from('bb1d6929e95937287fa37d129b756746', 'hex'), 'Node CMAC ref empty', cmac1);
  const cmac16 = Uint8Array.from(Buffer.from('6bc1bee22e409f96e93d7e117393172a', 'hex'));
  equal(functions.cmac(cmac16, cmacKey), Buffer.from('070a16b46b4d4144f79bdd9dd04a287c', 'hex'), 'RFC 4493 CMAC 16B', cmac1);
  const cmac40 = Uint8Array.from(Buffer.from('6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411', 'hex'));
  equal(functions.cmac(cmac40, cmacKey), Buffer.from('dfa66747de9ae63030ca32611497c827', 'hex'), 'RFC 4493 CMAC 40B', cmac1);
  equal(nodeCmacRef(cmacKey, cmac40), Buffer.from('dfa66747de9ae63030ca32611497c827', 'hex'), 'Node CMAC ref 40B', cmac1);

  // NIST SP 800-38G FF1 Sample 1 & Sample 2 KATs
  const ff1Case = { version: 1, operation: 'Cipher', cipher: 'FF1' };
  const ff1Sample1 = functions.FF1(10, cmacKey, new Uint8Array()).encrypt([0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
  equalArray(ff1Sample1, [2, 4, 3, 3, 4, 7, 7, 4, 8, 4], 'NIST SP 800-38G FF1 Sample 1', ff1Case);
  const ff1Tweak = Uint8Array.from(Buffer.from('39383736353433323130', 'hex'));
  const ff1Sample2 = functions.FF1(10, cmacKey, ff1Tweak).encrypt([0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
  equalArray(ff1Sample2, [6, 1, 2, 4, 2, 0, 0, 7, 7, 3], 'NIST SP 800-38G FF1 Sample 2', ff1Case);
  const bff1In = Uint8Array.from([0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]);
  equal(functions.BinaryFF1(cmacKey, ff1Tweak).decrypt(functions.BinaryFF1(cmacKey, ff1Tweak).encrypt(bff1In)),
    bff1In, 'BinaryFF1 round-trip', { cipher: 'BINARY_FF1' });

  // HChaCha / HSalsa vs libsodium WASM
  const coreKey = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
  const coreIv = Uint8Array.from({ length: 16 }, (_, i) => i + 40);
  equal(nobleCore(functions, SPECS_BY_NAME.get('HCHACHA'), coreKey, coreIv),
    sodiumCore('_crypto_core_hchacha20', coreKey, coreIv), 'HChaCha vs libsodium WASM', { cipher: 'HCHACHA' });
  equal(nobleCore(functions, SPECS_BY_NAME.get('HSALSA'), coreKey, coreIv),
    sodiumCore('_crypto_core_hsalsa20', coreKey, coreIv), 'HSalsa vs libsodium WASM', { cipher: 'HSALSA' });

  // Poly1305 all-0xff adversarial vector >= 128B (2-way kernel + s=0xff..ff carry wrap)
  const ffKey32 = new Uint8Array(32).fill(0xff);
  const ffMsg160 = new Uint8Array(160).fill(0xff);
  equal(functions.poly1305(ffMsg160, ffKey32), sodiumPoly1305(ffKey32, ffMsg160),
    'Poly1305 all-0xff 2-way vs libsodium WASM', { cipher: 'POLY1305' });

  // GHASH & POLYVAL > 512B (Quarter-M8 promotion threshold) vs BigInt GF(2^128)
  const ghKey = Uint8Array.from({ length: 16 }, (_, i) => (i * 17 + 9) & 0xff);
  const ghMsg = Uint8Array.from({ length: 545 }, (_, i) => (i * 31 + 3) & 0xff);
  equal(functions.ghash(ghMsg, ghKey), ghashRef(ghKey, ghMsg), 'GHASH >512B vs GF(2^128)', { cipher: 'GHASH' });
  equal(functions.polyval(ghMsg, ghKey), polyvalRef(ghKey, ghMsg), 'POLYVAL >512B vs GF(2^128)', { cipher: 'POLYVAL' });

  // RNG smoke & v2.4+ Buffer-seed safety check
  if (isV24) {
    for (const [name, fn, len] of [
      ['RNG_AES_CTR_DRBG_128', functions.rngAesCtrDrbg128, 32],
      ['RNG_AES_CTR_DRBG_256', functions.rngAesCtrDrbg256, 48],
      ['RNG_CHACHA20', functions.rngChacha20, 32],
      ['RNG_CHACHA8', functions.rngChacha8, 32],
    ]) {
      const seed = Buffer.alloc(len, 0x3c);
      const rng = fn(seed);
      rng.randomBytes(16);
      rng.clean();
      if (!seed.every((b) => b === 0x3c)) {
        throw new Error(`${name} mutated or zeroed caller Buffer seed`);
      }
    }
  }
}

export async function createCiphersTarget(sourceDirectory) {
  await sodium.ready;
  requireSodiumWasm();
  const load = await packageImporter('@noble/ciphers', sourceDirectory);
  const [aes, chacha, salsa, p1305, pval, ff1, webcrypto, utils] = await Promise.all([
    load('aes.js'),
    load('chacha.js'),
    load('salsa.js'),
    load('_poly1305.js'),
    load('_polyval.js'),
    load('ff1.js'),
    load('webcrypto.js'),
    load('utils.js'),
  ]);
  const isV24 = typeof utils._consumeEncryption === 'function';
  const functions = {
    ...aes,
    ...chacha,
    ...salsa,
    ...p1305,
    ...pval,
    ...ff1,
    webcrypto,
    utils,
  };
  selfTest(functions, isV24);

  // Precompute known-good scratch-poisoning probes once at startup
  const probes = Object.freeze({
    gcm: functions.gcm(PROBE_KEY_16, PROBE_IV_12, PROBE_AAD).encrypt(PROBE_PT),
    gcmsiv: functions.gcmsiv(PROBE_KEY_16, PROBE_IV_12, PROBE_AAD).encrypt(PROBE_PT),
    chacha: functions.chacha20poly1305(PROBE_KEY_32, PROBE_IV_12, PROBE_AAD).encrypt(PROBE_PT),
  });

  return {
    specs: CIPHER_SPECS,
    isV24,
    spec(name) {
      return SPECS_BY_NAME.get(name);
    },
    materializeDecrypt(testcase, prng) {
      return materializeDecryptCase(functions, testcase, prng);
    },
    execute(testcase) {
      const spec = SPECS_BY_NAME.get(testcase.cipher);
      if (spec.async) return executeWebCrypto(functions, spec, testcase);
      if (testcase.mode === 'raw') return executeRaw(functions, spec, testcase);
      if (spec.mac) return executeMac(functions, spec, testcase, isV24);
      if (spec.core) return executeCore(functions, spec, testcase);
      if (spec.fpe) return executeFpe(functions, spec, testcase);
      if (spec.rng) return executeRng(functions, spec, testcase, isV24);

      const offset = testcase.offset ?? 0;
      const asBuffer = testcase.asBuffer === true;
      const wKey = wrapBytes(testcase.key, offset, asBuffer);
      const wIv = wrapBytes(testcase.iv, (offset + 1) & 3, asBuffer);
      const wAad = wrapBytes(testcase.aad, (offset + 2) & 3, asBuffer);
      const wData = wrapBytes(testcase.data, (offset + 3) & 3, asBuffer);
      const wExtraAad = Array.isArray(testcase.extraAad)
        ? testcase.extraAad.map((part, idx) => wrapBytes(part, (offset + idx) & 3, asBuffer))
        : undefined;
      const extraViews = wExtraAad?.map((w) => w.view);

      const assertAllInputsUnmodified = (stage) => {
        assertUnmodified(wKey, `Cipher/${testcase.cipher} ${stage} key`);
        assertUnmodified(wIv, `Cipher/${testcase.cipher} ${stage} iv`);
        assertUnmodified(wAad, `Cipher/${testcase.cipher} ${stage} aad`);
        assertUnmodified(wData, `Cipher/${testcase.cipher} ${stage} data`);
        if (wExtraAad !== undefined) {
          for (let i = 0; i < wExtraAad.length; i++) {
            assertUnmodified(wExtraAad[i], `Cipher/${testcase.cipher} ${stage} extraAad[${i}]`);
          }
        }
      };

      const hasNode = hasNodeOracle(spec, testcase.key.length);
      const hasExternal = hasExternalOracle(spec);

      if (testcase.operation === 'SymmetricDecrypt') {
        const actual = outcome(() => nobleDecrypt(
          functions, spec, testcase, wData.view, wKey.view, wIv.view, wAad.view, extraViews,
        ));
        assertAllInputsUnmodified('decrypt');

        // Exercise secretbox(key, iv).open() parity on XSALSA20_POLY1305
        if (spec.kind === 'xsalsa20poly1305') {
          const sbActual = outcome(() => functions.secretbox(wKey.view, wIv.view).open(wData.view));
          equalOutcome(sbActual, actual, 'secretbox.open vs xsalsa20poly1305.decrypt', testcase);
        }

        if (hasNode || hasExternal) {
          const oracle = hasNode
            ? outcome(() => nodeDecrypt(spec, testcase, testcase.data))
            : outcome(() => externalDecrypt(spec, testcase, testcase.data));
          equalOutcome(actual, oracle,
            hasNode ? 'Node/OpenSSL decrypt oracle' : `${externalOracleLabel(spec)} decrypt`, testcase);
        }

        if (!actual.ok) {
          // Verify failed auth/padding decrypt did not poison shared module scratch
          verifyScratchClean(functions, spec, probes, testcase);
        } else if (actual.value.buffer === wData.view.buffer || actual.value.buffer === wKey.view.buffer) {
          throw new Error(`Cipher/${testcase.cipher} decrypt output aliases caller input buffer`);
        }
        return actual.ok ? actual.value : new Uint8Array();
      }

      // SymmetricEncrypt
      let sealed;
      if (spec.stream) {
        sealed = nobleEncrypt(functions, spec, testcase, wKey.view, wIv.view, wAad.view, wData.view);
      } else {
        const encInstance = nobleCipher(functions, spec, wKey.view, wIv.view, wAad.view, extraViews);
        sealed = encInstance.encrypt(wData.view);
        // Verify nonce-consuming wrapped cipher rejects a second encrypt() call
        if (outcome(() => encInstance.encrypt(wData.view)).ok) {
          throw new Error(`Cipher/${testcase.cipher} allowed second encrypt() on same instance`);
        }
      }
      assertAllInputsUnmodified('encrypt');

      // Output buffer ownership check
      if (spec.kind !== 'xsalsa20poly1305') {
        assertOwnedOutput(sealed, [wKey.view, wIv.view, wAad.view, wData.view], `Cipher/${testcase.cipher} encrypt`);
      } else if (sealed.buffer === wKey.view.buffer || sealed.buffer === wData.view.buffer) {
        throw new Error(`Cipher/${testcase.cipher} encrypt output aliases caller input buffer`);
      }

      // secretbox(key, iv).seal() / open() parity on XSALSA20_POLY1305
      if (spec.kind === 'xsalsa20poly1305') {
        const sbSealed = functions.secretbox(wKey.view, wIv.view).seal(wData.view);
        equal(sbSealed, sealed, 'secretbox.seal vs xsalsa20poly1305.encrypt', testcase);
        const sbOpened = functions.secretbox(wKey.view, wIv.view).open(sbSealed);
        equal(sbOpened, testcase.data, 'secretbox.open round-trip', testcase);
      }

      // Round-trip decrypt with wrapped sealed buffer
      const wSealed = wrapBytes(sealed, (offset + 2) & 3, asBuffer);
      const decrypted = nobleDecrypt(functions, spec, testcase, wSealed.view, wKey.view, wIv.view, wAad.view, extraViews);
      equal(decrypted, testcase.data, 'Noble encrypt/decrypt', testcase);
      assertUnmodified(wSealed, `Cipher/${testcase.cipher} round-trip sealed`);
      assertAllInputsUnmodified('round-trip');

      // Independent oracle verification
      const oracle = hasNode ? nodeEncrypt(spec, testcase) : externalEncrypt(spec, testcase);
      if (oracle !== undefined) {
        equal(sealed, oracle, hasNode ? 'Node/OpenSSL oracle' : externalOracleLabel(spec), testcase);
        const opened = hasNode
          ? nodeDecrypt(spec, testcase, oracle)
          : externalDecrypt(spec, testcase, oracle);
        if (opened !== undefined) {
          equal(opened, testcase.data,
            hasNode ? 'Node/OpenSSL decrypt oracle' : `${externalOracleLabel(spec)} decrypt`, testcase);
        }
      }

      // Exercise caller-supplied dst / in-place / overlap modes
      exerciseDstModes(functions, spec, testcase, wKey, wIv, wAad, wData, sealed, testcase.data, isV24);

      // Exercise managedNonce wrapper deterministically when requested
      if (testcase.managedNonce === true && spec.managedNonce) {
        const baseFn = spec.kind === 'gcm' ? functions.gcm
          : spec.kind === 'chacha20poly1305' ? functions.chacha20poly1305
            : spec.kind === 'xchacha20poly1305' ? functions.xchacha20poly1305
              : functions.xsalsa20poly1305;
        const nonceLen = baseFn.nonceLength;
        if (testcase.iv.length === nonceLen) {
          const detRand = (len) => {
            if (len !== nonceLen) throw new Error(`unexpected managedNonce length ${len}`);
            return Uint8Array.from(testcase.iv);
          };
          const managed = functions.utils.managedNonce(baseFn, detRand);
          const inst = spec.noAad ? managed(wKey.view) : managed(wKey.view, wAad.view);
          const mSealed = inst.encrypt(wData.view);
          const expectedManaged = new Uint8Array(nonceLen + sealed.length);
          expectedManaged.set(testcase.iv, 0);
          expectedManaged.set(sealed, nonceLen);
          equal(mSealed, expectedManaged, 'managedNonce encrypt parity', testcase);
          equal(inst.decrypt(mSealed), testcase.data, 'managedNonce decrypt round-trip', testcase);
          const badManaged = Uint8Array.from(mSealed);
          badManaged[0] ^= 1;
          if (outcome(() => inst.decrypt(badManaged)).ok) {
            throw new Error(`managedNonce/${testcase.cipher} accepted modified prepended nonce`);
          }
        }
      }

      // Multi-site AEAD tamper checks + post-error scratch-poisoning probe
      if (spec.aead) {
        // 1. Tag bit flip (start for tagAtStart ciphers, end otherwise)
        const tagIdx = spec.tagAtStart ? 0 : sealed.length - 1;
        const badTag = Uint8Array.from(sealed);
        badTag[tagIdx] ^= 1;
        if (outcome(() => nobleDecrypt(functions, spec, testcase, badTag, wKey.view, wIv.view, wAad.view, extraViews)).ok) {
          throw new Error(`Noble accepted modified tag for ${testcase.cipher}`);
        }
        if (hasNode || hasExternal) {
          const ind = hasNode
            ? outcome(() => nodeDecrypt(spec, testcase, badTag))
            : outcome(() => externalDecrypt(spec, testcase, badTag));
          if (ind.ok) throw new Error(`independent oracle accepted modified tag for ${testcase.cipher}`);
        }

        // 2. Ciphertext body bit flip (when body is non-empty)
        if (sealed.length > 16) {
          const bodyMid = (spec.tagAtStart ? 16 : 0) + Math.floor((sealed.length - 16) / 2);
          const badBody = Uint8Array.from(sealed);
          badBody[bodyMid] ^= 0x80;
          if (outcome(() => nobleDecrypt(functions, spec, testcase, badBody, wKey.view, wIv.view, wAad.view, extraViews)).ok) {
            throw new Error(`Noble accepted modified body for ${testcase.cipher}`);
          }
        }

        // 3. AAD bit flip (for AAD-capable ciphers)
        if (!spec.noAad) {
          const badAad = testcase.aad.length > 0
            ? (() => { const copy = Uint8Array.from(testcase.aad); copy[copy.length >> 1] ^= 1; return copy; })()
            : Uint8Array.of(1);
          if (outcome(() => nobleDecrypt(functions, spec, testcase, sealed, wKey.view, wIv.view, badAad, extraViews)).ok) {
            throw new Error(`Noble accepted modified AAD for ${testcase.cipher}`);
          }
        }

        // 4. IV bit flip (when IV is non-empty)
        if (testcase.iv.length > 0) {
          const badIv = Uint8Array.from(testcase.iv);
          badIv[badIv.length - 1] ^= 1;
          if (outcome(() => nobleDecrypt(functions, spec, testcase, sealed, wKey.view, badIv, wAad.view, extraViews)).ok) {
            throw new Error(`Noble accepted modified IV for ${testcase.cipher}`);
          }
        }

        // 5. Verify shared module scratch was NOT poisoned by any auth failure above
        verifyScratchClean(functions, spec, probes, testcase);
      }

      return sealed;
    },
  };
}
