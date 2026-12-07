import { CIPHER_SPECS, createCiphersTarget, ff1MinDigits } from './ciphers-target.mjs';
import { adversarialBytes } from '../layout.mjs';
import { byteSize, cloneCase, compatibleDonor, mutateBytes as mutateRawBytes } from '../mutation.mjs';

const LENGTHS = [
  0, 1, 7, 8, 15, 16, 17, 31, 32, 63, 64, 65,
  127, 128, 129, 255, 256, 511, 512, 513,
  1023, 1024, 2048, 4095, 4096, 4097,
  8191, 8192, 12288, 16000,
];
const FF1_RADICES = [2, 3, 8, 10, 16, 26, 36, 62, 256, 1000, 65535];
const DST_MODES = ['alloc', 'fresh', 'inplace', 'overlap'];
const TAMPER_KINDS = ['none', 'tag-bit', 'body-bit', 'aad-bit', 'iv-bit', 'pad-corrupt', 'truncate', 'append'];
const EXPECTED_LENGTHS = [0, 16, 128, 512, 513, 1024, 4096, 65536];
const SPECS = new Map(CIPHER_SPECS.map((spec) => [spec.name, spec]));

function totalByteSize(testcase) {
  let size = byteSize(testcase);
  if (Array.isArray(testcase.extraAad)) {
    for (const part of testcase.extraAad) {
      if (part instanceof Uint8Array) size += part.length;
    }
  }
  return size;
}

function boundedLength(prng, maximum, minimum = 0) {
  const hi = Math.max(minimum, maximum);
  const candidates = LENGTHS.filter((length) => length >= minimum && length <= hi);
  if (candidates.length === 0) return minimum;
  if (prng.bool(4, 5)) return prng.pick(candidates);
  return minimum + prng.int(hi - minimum + 1);
}

function counterWrapIv(prng, length, littleEndian) {
  const iv = new Uint8Array(length);
  if (length === 0) return iv;
  const variant = prng.int(8);
  if (littleEndian) {
    if (variant === 0) {
      // ...00fffffe in LE (first 4 bytes)
      iv.set(prng.bytes(length));
      if (length >= 4) { iv[0] = 0xfe; iv[1] = 0xff; iv[2] = 0xff; iv[3] = 0x00; }
    } else if (variant === 1) {
      iv.set(prng.bytes(length));
      if (length >= 4) { iv[0] = 0xff; iv[1] = 0xff; iv[2] = 0xff; iv[3] = 0x00; }
    } else if (variant === 2) {
      iv.set(prng.bytes(length));
      if (length >= 4) { iv[0] = 0xff; iv[1] = 0xff; iv[2] = 0xff; iv[3] = 0xff; }
    } else if (variant === 3) {
      iv.set(prng.bytes(length));
      if (length >= 4) { iv[0] = 0x00; iv[1] = 0x00; iv[2] = 0x00; iv[3] = 0xfe; }
    } else if (variant === 4) {
      iv.set(prng.bytes(length));
      if (length >= 4) { iv[0] = 0x00; iv[1] = 0x00; iv[2] = 0x00; iv[3] = 0xff; }
    } else if (variant === 5) {
      iv.fill(0xff);
      iv[0] = 0xfe;
    } else if (variant === 6) {
      iv.fill(0xff);
    } else {
      // Carry boundary at tail too (e.g. 24B XChaCha/XSalsa last 8B)
      iv.fill(0xff);
      iv[length - 1] = 0xfe;
    }
    return iv;
  }
  // Big-endian counter boundaries (AES-CTR, AES-GCM, AES-SIV)
  if (variant === 0) {
    iv.set(prng.bytes(length));
    if (length >= 4) { iv[length - 4] = 0x00; iv[length - 3] = 0xff; iv[length - 2] = 0xff; iv[length - 1] = 0xfe; }
  } else if (variant === 1) {
    iv.set(prng.bytes(length));
    if (length >= 4) { iv[length - 4] = 0x00; iv[length - 3] = 0xff; iv[length - 2] = 0xff; iv[length - 1] = 0xff; }
  } else if (variant === 2) {
    iv.set(prng.bytes(length));
    if (length >= 4) { iv[length - 4] = 0xff; iv[length - 3] = 0xff; iv[length - 2] = 0xff; iv[length - 1] = 0xff; }
  } else if (variant === 3) {
    iv.set(prng.bytes(length));
    if (length >= 4) { iv[length - 4] = 0xfe; iv[length - 3] = 0x00; iv[length - 2] = 0x00; iv[length - 1] = 0x00; }
  } else if (variant === 4) {
    iv.set(prng.bytes(length));
    if (length >= 4) { iv[length - 4] = 0xff; iv[length - 3] = 0x00; iv[length - 2] = 0x00; iv[length - 1] = 0x00; }
  } else if (variant === 5) {
    iv.fill(0xff);
    iv[length - 1] = 0xfe;
  } else if (variant === 6) {
    iv.fill(0xff);
  } else {
    iv.fill(0x00);
    if (length >= 4) { iv[length - 3] = 0xff; iv[length - 2] = 0xff; iv[length - 1] = 0xfe; }
  }
  return iv;
}

function poly1305AdversarialKey(prng) {
  const mode = prng.int(4);
  if (mode === 0) return new Uint8Array(32).fill(0xff);
  const key = prng.bytes(32);
  if (mode === 1) {
    // Maximal clamped r + s = 0xff..ff to trigger carry wrap mod 2^128
    key.fill(0xff);
    key[3] &= 0x0f; key[7] &= 0x0f; key[11] &= 0x0f; key[15] &= 0x0f;
    key[4] &= 0xfc; key[8] &= 0xfc; key[12] &= 0xfc;
    return key;
  }
  if (mode === 2) {
    // Random r + s = 0xff..ff
    key.fill(0xff, 16);
    return key;
  }
  // r = 1, s = 0xff..ff -> h accumulates block sums directly near 2^130 - 5
  key.fill(0, 0, 16);
  key[0] = 1;
  key.fill(0xff, 16);
  return key;
}

function poly1305AdversarialData(prng, length) {
  const mode = prng.int(3);
  if (mode === 0) return new Uint8Array(length).fill(0xff);
  const out = new Uint8Array(length).fill(0xff);
  if (mode === 1) {
    // Blocks equal to 2^128 - 5 (0xfb, 0xff * 15) push h + 5 >= 2^130
    for (let i = 0; i < length; i += 16) out[i] = 0xfb;
  } else {
    for (let i = 0; i < length; i += 16) out[i] = 0xfc;
  }
  return out;
}

function isPoly1305Family(spec) {
  return spec.kind === 'poly1305' ||
    spec.kind === 'chacha20poly1305' ||
    spec.kind === 'xchacha20poly1305' ||
    spec.kind === 'xsalsa20poly1305';
}

function makeSplitPoints(prng, length, segmentPadded) {
  if (length <= 1) return [];
  const boundaries = segmentPadded
    ? [16, 32, 64, 128, 256, 496, 512, 528, 1024, 2048, 4096]
    : [1, 7, 15, 16, 17, 31, 32, 33, 64, 127, 128, 129, 256, 512, 4096];
  const valid = boundaries.filter((p) => p < length);
  const count = 1 + prng.int(4);
  const points = [];
  for (let i = 0; i < count; i++) {
    if (valid.length > 0 && prng.bool(3, 4)) {
      points.push(prng.pick(valid));
    } else {
      let p = 1 + prng.int(length - 1);
      if (segmentPadded) p -= p % 16;
      if (p > 0 && p < length) points.push(p);
    }
  }
  return [...new Set(points)].sort((a, b) => a - b);
}

function minimumPlaintextLength(spec, ff1Radix = 10) {
  if (spec.kind === 'aeskw') return 16;
  if (spec.kind === 'aeskwp') return 1;
  if (spec.kind === 'binary_ff1') return 1;
  if (spec.kind === 'ff1') {
    const bytesPerDigit = ff1Radix > 256 ? 2 : 1;
    return ff1MinDigits(ff1Radix) * bytesPerDigit;
  }
  return 0;
}

function minimumCiphertextLength(spec, ff1Radix = 10) {
  if (spec.kind === 'cbc' || spec.kind === 'ecb_pad' || spec.kind === 'webcrypto_cbc') return 16;
  if (spec.kind === 'aeskw') return 24;
  if (spec.kind === 'aeskwp' || spec.aead) return 16;
  if (spec.kind === 'binary_ff1') return 1;
  if (spec.kind === 'ff1') {
    const bytesPerDigit = ff1Radix > 256 ? 2 : 1;
    return ff1MinDigits(ff1Radix) * bytesPerDigit;
  }
  return 0;
}

function plaintextLength(prng, spec, maximum, ff1Radix = 10) {
  if (spec.core) return 0;
  if (spec.rng) return Math.min(maximum, 2 + prng.int(Math.max(1, Math.min(62, maximum - 1))));
  if (spec.kind === 'ff1') {
    const bytesPerDigit = ff1Radix > 256 ? 2 : 1;
    const minDigits = ff1MinDigits(ff1Radix);
    const maxDigits = Math.max(minDigits, Math.min(256, Math.floor(maximum / bytesPerDigit)));
    const digits = minDigits + prng.int(maxDigits - minDigits + 1);
    return digits * bytesPerDigit;
  }
  if (spec.kind === 'binary_ff1') {
    const hi = Math.max(1, Math.min(64, maximum));
    return 1 + prng.int(hi);
  }
  if (spec.kind === 'ecb' || spec.kind === 'cbc_nopad') {
    const maxBlocks = Math.floor(maximum / 16);
    const blockBuckets = [0, 1, 2, 4, 8, 16, 32, 33, 64, 128, 255, 256, 257, 512, 768, 1000]
      .filter((b) => b <= maxBlocks);
    if (blockBuckets.length > 0 && prng.bool(4, 5)) return 16 * prng.pick(blockBuckets);
    return 16 * prng.int(maxBlocks + 1);
  }
  if (spec.kind === 'aeskw') {
    if (maximum < 16) return 16;
    return 16 + 8 * prng.int(Math.floor((maximum - 16) / 8) + 1);
  }
  if (spec.kind === 'aeskwp') return 1 + prng.int(Math.max(1, maximum));
  return boundedLength(prng, maximum, 0);
}

function pickTamperKind(prng, spec) {
  const choices = ['none', 'none', 'body-bit'];
  if (spec.aead) {
    choices.push('tag-bit', 'tag-bit');
    if (!spec.noAad) choices.push('aad-bit');
    choices.push('truncate', 'append');
  }
  if (spec.kind === 'aeskw' || spec.kind === 'aeskwp') {
    choices.push('tag-bit', 'truncate', 'append');
  }
  if (spec.padded) {
    choices.push('pad-corrupt', 'pad-corrupt', 'truncate', 'append');
  }
  if ((spec.ivLength ?? 0) > 0 || (spec.ivLengths !== undefined && spec.ivLengths.some((l) => l > 0))) {
    choices.push('iv-bit');
  }
  return prng.pick(choices);
}

function makeExtraAad(prng, maxBudget) {
  if (maxBudget <= 0 || prng.bool(1, 2)) return undefined;
  const count = 1 + prng.int(6);
  const parts = [];
  let remaining = Math.min(maxBudget, 512);
  for (let i = 0; i < count; i++) {
    const len = remaining === 0 ? 0 : boundedLength(prng, Math.min(remaining, 128));
    parts.push(adversarialBytes(prng, len));
    remaining = Math.max(0, remaining - len);
  }
  return parts;
}

function makeCase(prng, maxLength, selected, operation, target) {
  const spec = typeof selected === 'string' ? SPECS.get(selected) : selected;
  const keyLength = spec.keyLengths !== undefined ? prng.pick(spec.keyLengths) : spec.keyLength;
  const ff1Radix = spec.kind === 'ff1' ? prng.pick(FF1_RADICES) : undefined;
  const decryptHeadroom = operation === 'SymmetricDecrypt' ? 24 : 0;
  const minData = minimumPlaintextLength(spec, ff1Radix) + decryptHeadroom;

  let ivLength;
  if (spec.ivLengths !== undefined) {
    const feasible = spec.ivLengths.filter((len) => keyLength + len + minData <= maxLength);
    ivLength = feasible.length > 0 ? prng.pick(feasible) : spec.ivLengths[0];
  } else if (spec.ivMaxLength !== undefined) {
    const limit = Math.min(spec.ivMaxLength, Math.max(0, maxLength - keyLength - minData));
    ivLength = prng.bool(1, 4) ? 0 : prng.int(limit + 1);
  } else {
    ivLength = spec.ivLength;
  }

  const hasAad = spec.aead === true && !spec.noAad;
  const aadMaximum = hasAad
    ? Math.min(2048, Math.max(0, maxLength - keyLength - ivLength - minData))
    : 0;
  const aadLength = hasAad ? boundedLength(prng, aadMaximum) : 0;

  let extraAad;
  let extraAadBytes = 0;
  if (spec.multiAad) {
    const extraBudget = Math.max(0, maxLength - keyLength - ivLength - aadLength - minData);
    extraAad = makeExtraAad(prng, extraBudget);
    if (extraAad !== undefined) {
      extraAadBytes = extraAad.reduce((sum, part) => sum + part.length, 0);
    }
  }

  const available = Math.max(
    minimumPlaintextLength(spec, ff1Radix),
    maxLength - keyLength - ivLength - aadLength - extraAadBytes - decryptHeadroom,
  );
  const dataLen = plaintextLength(prng, spec, available, ff1Radix);

  const polyAdversarial = isPoly1305Family(spec) && prng.bool(1, 4);
  const key = polyAdversarial && keyLength === 32
    ? poly1305AdversarialKey(prng)
    : adversarialBytes(prng, keyLength);
  const iv = (spec.counterBE || spec.counterLE) && ivLength > 0 && prng.bool(1, 3)
    ? counterWrapIv(prng, ivLength, spec.counterLE === true)
    : adversarialBytes(prng, ivLength);
  const aad = adversarialBytes(prng, aadLength);
  const data = polyAdversarial
    ? poly1305AdversarialData(prng, dataLen)
    : adversarialBytes(prng, dataLen);

  const testcase = {
    version: 1,
    operation,
    cipher: spec.name,
    key,
    iv,
    aad,
    data,
    offset: prng.int(4),
    asBuffer: prng.bool(1, 3),
  };

  if (spec.supportsOutput) testcase.dstMode = prng.pick(DST_MODES);
  if (spec.managedNonce && operation === 'SymmetricEncrypt' && prng.bool(1, 5)) {
    testcase.managedNonce = true;
  }
  if (extraAad !== undefined) testcase.extraAad = extraAad;
  if (ff1Radix !== undefined) testcase.ff1Radix = ff1Radix;
  if (spec.mac) {
    testcase.splitPoints = makeSplitPoints(prng, data.length, spec.segmentPaddedMac === true);
    if (spec.segmentPaddedMac) {
      testcase.expectedLength = prng.bool(3, 4) ? prng.pick(EXPECTED_LENGTHS) : data.length;
    }
  }

  if (operation === 'SymmetricDecrypt' && !spec.mac && !spec.core && !spec.rng && !spec.fpe) {
    if (target !== undefined) {
      testcase.tamperKind = pickTamperKind(prng, spec);
      const materialized = target.materializeDecrypt(testcase, prng);
      if (totalByteSize(materialized) <= maxLength) return materialized;
      // Fallback without append if maxLength was tight
      testcase.tamperKind = 'tag-bit';
      return target.materializeDecrypt(testcase, prng);
    }
    // No target supplied: fallback to valid ciphertext length
    const ctLen = Math.max(minimumCiphertextLength(spec, ff1Radix), dataLen);
    testcase.data = adversarialBytes(prng, Math.min(maxLength - keyLength - ivLength - aadLength, ctLen));
  }
  return testcase;
}

function clone(testcase) {
  return Object.fromEntries(Object.entries(testcase).map(([key, value]) => {
    if (value instanceof Uint8Array) return [key, Uint8Array.from(value)];
    if (Array.isArray(value)) {
      return [key, value.map((item) => (item instanceof Uint8Array ? Uint8Array.from(item) : item))];
    }
    return [key, value];
  }));
}

function mutateFixedBytes(value, prng) {
  const result = Uint8Array.from(value);
  if (result.length === 0) return result;
  const action = prng.int(6);
  if (action <= 2) {
    result[prng.int(result.length)] ^= 1 << prng.int(8);
  } else if (action === 3) {
    result[prng.int(result.length)] = prng.next() & 0xff;
  } else if (action === 4) {
    result.fill(prng.bool() ? 0x00 : 0xff);
  } else {
    return adversarialBytes(prng, result.length);
  }
  return result;
}

function lengthBucket(length) {
  if (length === 0) return '0';
  const lower = 2 ** Math.floor(Math.log2(length));
  return `${lower}-${2 * lower - 1}`;
}

export function validateCipherCase(testcase, maxLength = 4096, phase) {
  if (phase !== undefined && phase !== 'ciphers') throw new Error(`Cipher does not belong to ${phase}`);
  if (testcase?.version !== 1 || !['SymmetricEncrypt', 'SymmetricDecrypt'].includes(testcase.operation)) {
    throw new Error('invalid cipher testcase envelope');
  }
  const spec = SPECS.get(testcase.cipher);
  if (spec === undefined) throw new Error(`unsupported cipher ${JSON.stringify(testcase.cipher)}`);
  for (const field of ['key', 'iv', 'aad', 'data']) {
    if (!(testcase[field] instanceof Uint8Array)) throw new Error(`${field} must be bytes`);
  }
  if (testcase.mode !== undefined && testcase.mode !== 'raw') throw new Error('invalid cipher testcase mode');
  if (testcase.mode === 'raw' && testcase.matched !== undefined && typeof testcase.matched !== 'boolean') {
    throw new Error('matched must be boolean');
  }
  if (testcase.offset !== undefined && (!Number.isSafeInteger(testcase.offset) || testcase.offset < 0 || testcase.offset > 3)) {
    throw new Error('invalid offset');
  }
  if (testcase.asBuffer !== undefined && typeof testcase.asBuffer !== 'boolean') {
    throw new Error('asBuffer must be boolean');
  }
  if (testcase.dstMode !== undefined && !DST_MODES.includes(testcase.dstMode)) {
    throw new Error('invalid dstMode');
  }
  if (testcase.managedNonce !== undefined && typeof testcase.managedNonce !== 'boolean') {
    throw new Error('managedNonce must be boolean');
  }
  if (testcase.tamperKind !== undefined && !TAMPER_KINDS.includes(testcase.tamperKind)) {
    throw new Error('invalid tamperKind');
  }
  if (testcase.extraAad !== undefined) {
    if (!Array.isArray(testcase.extraAad) || testcase.extraAad.length > 6 ||
        testcase.extraAad.some((part) => !(part instanceof Uint8Array))) {
      throw new Error('invalid extraAad');
    }
    if (testcase.mode !== 'raw' && !spec.multiAad) {
      throw new Error('extraAad supplied to a non-multi-AAD cipher');
    }
  }
  if (testcase.splitPoints !== undefined) {
    if (!Array.isArray(testcase.splitPoints) || testcase.splitPoints.length > 16 ||
        testcase.splitPoints.some((p) => !Number.isSafeInteger(p) || p < 0)) {
      throw new Error('invalid splitPoints');
    }
  }
  if (testcase.expectedLength !== undefined && (!Number.isSafeInteger(testcase.expectedLength) || testcase.expectedLength < 0)) {
    throw new Error('invalid expectedLength');
  }
  if (testcase.ff1Radix !== undefined && (!Number.isSafeInteger(testcase.ff1Radix) || testcase.ff1Radix < 2 || testcase.ff1Radix > 65535)) {
    throw new Error('invalid ff1Radix');
  }
  if (totalByteSize(testcase) > maxLength) throw new Error(`testcase exceeds max length ${maxLength}`);
  if (testcase.mode === 'raw') return testcase;

  if (spec.keyLengths !== undefined) {
    if (!spec.keyLengths.includes(testcase.key.length)) throw new Error('invalid cipher key length');
  } else if (testcase.key.length !== spec.keyLength) {
    throw new Error('invalid cipher key length');
  }
  if (spec.ivLengths !== undefined) {
    if (!spec.ivLengths.includes(testcase.iv.length)) throw new Error('invalid cipher IV length');
  } else if (spec.ivMaxLength !== undefined) {
    if (testcase.iv.length > spec.ivMaxLength) throw new Error('invalid cipher IV length');
  } else if (testcase.iv.length !== spec.ivLength) {
    throw new Error('invalid cipher IV length');
  }
  if ((!spec.aead || spec.noAad) && testcase.aad.length !== 0) {
    throw new Error('AAD supplied to a non-AEAD cipher');
  }
  if ((spec.kind === 'ecb' || spec.kind === 'cbc_nopad') && testcase.data.length % 16 !== 0) {
    throw new Error('invalid unpadded block cipher data length');
  }
  if ((spec.kind === 'cbc' || spec.kind === 'ecb_pad' || spec.kind === 'webcrypto_cbc') &&
      testcase.operation === 'SymmetricDecrypt' &&
      (testcase.data.length === 0 || testcase.data.length % 16 !== 0)) {
    throw new Error('invalid padded block ciphertext length');
  }
  const kwMinimum = testcase.operation === 'SymmetricDecrypt' ? 24 : 16;
  if (spec.kind === 'aeskw' && (testcase.data.length < kwMinimum || testcase.data.length % 8 !== 0)) {
    throw new Error('invalid AES-KW data length');
  }
  if (spec.kind === 'aeskwp') {
    if (testcase.operation === 'SymmetricEncrypt' && testcase.data.length === 0) throw new Error('invalid AES-KWP data length');
    if (testcase.operation === 'SymmetricDecrypt' && (testcase.data.length < 16 || testcase.data.length % 8 !== 0)) {
      throw new Error('invalid AES-KWP ciphertext length');
    }
  }
  if (spec.aead && testcase.operation === 'SymmetricDecrypt' && testcase.data.length < 16) {
    throw new Error('authenticated ciphertext is shorter than its tag');
  }
  if (spec.kind === 'ff1') {
    const radix = testcase.ff1Radix ?? 10;
    const bytesPerDigit = radix > 256 ? 2 : 1;
    const digits = Math.floor(testcase.data.length / bytesPerDigit);
    if (digits < ff1MinDigits(radix) || digits > 256) {
      throw new Error('invalid FF1 data length for radix');
    }
  }
  if (spec.kind === 'binary_ff1' && (testcase.data.length < 1 || testcase.data.length > 64)) {
    throw new Error('invalid BinaryFF1 data length');
  }
  return testcase;
}

function buildTargetedSeeds(prng, target, maxLength) {
  const seeds = [];
  const pushValid = (tc) => {
    if (totalByteSize(tc) <= maxLength) {
      validateCipherCase(tc, maxLength, 'ciphers');
      seeds.push(tc);
    }
  };

  // 1. Large > 4096B (or near maxLength) unaligned fast-path seeds
  const bigLen = maxLength >= 5000 ? 4112 : Math.max(256, maxLength - 256);
  const bigUnalignedLen = maxLength >= 5000 ? 4097 : Math.max(257, maxLength - 256);
  const bigSpecs = [
    ['AES_128_CTR', bigUnalignedLen, 1, 'fresh'],
    ['AES_256_CTR', bigLen, 2, 'inplace'],
    ['AES_128_CBC', bigUnalignedLen, 3, 'fresh'],
    ['AES_256_CBC_NOPAD', bigLen - (bigLen % 16), 1, 'inplace'],
    ['AES_128_GCM', bigUnalignedLen, 1, 'alloc'],
    ['AES_256_GCM_SIV', bigUnalignedLen, 2, 'alloc'],
    ['CHACHA20_POLY1305', bigUnalignedLen, 3, 'fresh'],
    ['XCHACHA20_POLY1305', bigUnalignedLen, 1, 'inplace'],
    ['XSALSA20_POLY1305', bigUnalignedLen, 2, 'fresh'],
    ['POLY1305', bigUnalignedLen, 1, undefined],
    ['GHASH', bigUnalignedLen, 2, undefined],
    ['POLYVAL', bigUnalignedLen, 3, undefined],
  ];
  for (const [name, len, offset, dstMode] of bigSpecs) {
    const spec = SPECS.get(name);
    const ivLen = spec.ivLengths !== undefined ? spec.ivLengths[4] : spec.ivLength;
    const aadLen = spec.aead && !spec.noAad ? Math.min(600, Math.max(0, maxLength - spec.keyLength - ivLen - len - 32)) : 0;
    const avail = Math.max(0, maxLength - spec.keyLength - ivLen - aadLen);
    const clampedLen = (spec.kind === 'ecb' || spec.kind === 'cbc_nopad')
      ? Math.floor(Math.min(len, avail) / 16) * 16
      : Math.min(len, avail);
    const tc = {
      version: 1,
      operation: 'SymmetricEncrypt',
      cipher: name,
      key: isPoly1305Family(spec) ? poly1305AdversarialKey(prng) : adversarialBytes(prng, spec.keyLength),
      iv: (spec.counterBE || spec.counterLE) && ivLen > 0
        ? counterWrapIv(prng, ivLen, spec.counterLE === true)
        : adversarialBytes(prng, ivLen),
      aad: adversarialBytes(prng, aadLen),
      data: isPoly1305Family(spec) ? poly1305AdversarialData(prng, clampedLen) : adversarialBytes(prng, clampedLen),
      offset,
      asBuffer: offset === 2,
    };
    if (dstMode !== undefined && spec.supportsOutput) tc.dstMode = dstMode;
    if (spec.mac) {
      tc.splitPoints = makeSplitPoints(prng, clampedLen, spec.segmentPaddedMac === true);
      if (spec.segmentPaddedMac) tc.expectedLength = 16; // Force promotion crossing 512B!
    }
    pushValid(tc);
  }

  // 2. Non-12B GCM nonce > 512B + AAD > 512B (Quarter-M8 J0 & AAD promotion)
  if (maxLength >= 1500) {
    pushValid({
      version: 1,
      operation: 'SymmetricEncrypt',
      cipher: 'AES_128_GCM',
      key: adversarialBytes(prng, 16),
      iv: adversarialBytes(prng, 528),
      aad: adversarialBytes(prng, 600),
      data: adversarialBytes(prng, 257),
      offset: 3,
      asBuffer: true,
    });
  }

  // 3. Multi-AAD AES-SIV seed
  pushValid({
    version: 1,
    operation: 'SymmetricEncrypt',
    cipher: 'AES_128_SIV_CMAC',
    key: adversarialBytes(prng, 32),
    iv: counterWrapIv(prng, 16, false),
    aad: adversarialBytes(prng, 33),
    extraAad: [
      adversarialBytes(prng, 0),
      adversarialBytes(prng, 17),
      adversarialBytes(prng, 64),
      adversarialBytes(prng, 129),
    ],
    data: adversarialBytes(prng, 129),
    offset: 1,
    asBuffer: true,
  });

  // 4. All-0xff Poly1305 & ChaCha20-Poly1305 >= 128B seeds
  pushValid({
    version: 1,
    operation: 'SymmetricEncrypt',
    cipher: 'POLY1305',
    key: new Uint8Array(32).fill(0xff),
    iv: new Uint8Array(0),
    aad: new Uint8Array(0),
    data: new Uint8Array(192).fill(0xff),
    splitPoints: [16, 32, 128, 145],
    offset: 0,
    asBuffer: false,
  });

  // 5. managedNonce seeds
  for (const name of ['AES_128_GCM', 'CHACHA20_POLY1305', 'XCHACHA20_POLY1305', 'XSALSA20_POLY1305']) {
    const spec = SPECS.get(name);
    const ivLen = spec.kind === 'gcm' ? 12 : spec.ivLength;
    pushValid({
      version: 1,
      operation: 'SymmetricEncrypt',
      cipher: name,
      key: adversarialBytes(prng, spec.keyLength),
      iv: adversarialBytes(prng, ivLen),
      aad: spec.noAad ? new Uint8Array(0) : adversarialBytes(prng, 37),
      data: adversarialBytes(prng, 130),
      offset: 1,
      asBuffer: false,
      managedNonce: true,
    });
  }

  // 6. Materialized SymmetricDecrypt tamper seeds (tag-bit, body-bit, aad-bit, pad-corrupt)
  for (const [name, tamperKind] of [
    ['AES_128_GCM', 'tag-bit'],
    ['AES_256_GCM_SIV', 'body-bit'],
    ['AES_128_SIV_CMAC', 'tag-bit'],
    ['XSALSA20_POLY1305', 'tag-bit'],
    ['CHACHA20_POLY1305', 'aad-bit'],
    ['AES_128_CBC', 'pad-corrupt'],
    ['AES_128_ECB_PAD', 'pad-corrupt'],
  ]) {
    const spec = SPECS.get(name);
    const ivLen = spec.ivLengths !== undefined ? 12 : spec.ivLength;
    const base = {
      version: 1,
      operation: 'SymmetricDecrypt',
      cipher: name,
      key: adversarialBytes(prng, spec.keyLength),
      iv: adversarialBytes(prng, ivLen),
      aad: spec.aead && !spec.noAad ? adversarialBytes(prng, 25) : new Uint8Array(0),
      data: adversarialBytes(prng, 65),
      offset: 2,
      asBuffer: false,
      tamperKind,
    };
    pushValid(target.materializeDecrypt(base, prng));
  }

  return seeds;
}

export const ciphersProject = {
  name: 'noble-ciphers',
  packageName: '@noble/ciphers',
  phases: ['ciphers'],
  createTarget: createCiphersTarget,
  operations() {
    return ['SymmetricEncrypt', 'SymmetricDecrypt'];
  },
  chooseOperation(phase, prng) {
    return prng.bool() ? 'SymmetricEncrypt' : 'SymmetricDecrypt';
  },
  generateCase(phase, prng, target, maxLength, operation) {
    const testcase = makeCase(prng, maxLength, prng.pick(target.specs), operation, target);
    if (testcase.mode === 'raw') return testcase;
    return prng.bool(1, 4) ? { ...testcase, mode: 'raw', matched: true } : testcase;
  },
  mutateCase(base, phase, prng, target, maxLength, corpus) {
    if (prng.bool(1, 6)) {
      const operation = prng.bool() ? 'SymmetricEncrypt' : 'SymmetricDecrypt';
      return makeCase(prng, maxLength, prng.pick(target.specs), operation, target);
    }
    const testcase = base.mode === 'raw' ? cloneCase(base) : clone(base);
    const spec = SPECS.get(testcase.cipher);

    if (testcase.mode === 'raw') {
      const field = prng.pick(['key', 'iv', 'aad', 'data']);
      const donor = compatibleDonor(corpus, testcase, ['key', 'iv', 'aad', 'data'], prng,
        (candidate, current) => candidate.mode === 'raw' && candidate.cipher === current.cipher);
      const maximum = Math.max(0, maxLength - totalByteSize(testcase) + testcase[field].length);
      testcase[field] = mutateRawBytes(testcase[field], prng, maximum, donor?.[field]);
      testcase.matched = false;
      if (prng.bool(1, 3)) testcase.offset = prng.int(4);
      if (prng.bool(1, 4)) testcase.asBuffer = prng.bool();
      validateCipherCase(testcase, maxLength, phase);
      return testcase;
    }

    // Structure-aware valid-shape mutations
    const mutationKind = prng.int(10);

    // For SymmetricDecrypt on real ciphers, frequently re-materialize from a fresh plaintext + tamperKind
    if (testcase.operation === 'SymmetricDecrypt' && !spec.mac && !spec.core && !spec.rng && !spec.fpe && mutationKind <= 3) {
      const fresh = makeCase(prng, maxLength, spec, 'SymmetricDecrypt', target);
      // Keep base key/iv/aad half the time to explore tamper variations around an interesting key/nonce
      if (prng.bool() && totalByteSize(testcase) <= maxLength - 32) {
        fresh.key = Uint8Array.from(testcase.key);
        if (prng.bool()) fresh.iv = Uint8Array.from(testcase.iv);
        if (spec.aead && !spec.noAad && prng.bool()) fresh.aad = Uint8Array.from(testcase.aad);
        fresh.tamperKind = pickTamperKind(prng, spec);
        const remat = target.materializeDecrypt(
          { ...fresh, data: adversarialBytes(prng, plaintextLength(prng, spec, Math.max(minimumPlaintextLength(spec), Math.min(2048, maxLength - fresh.key.length - fresh.iv.length - fresh.aad.length - 32)))) },
          prng,
        );
        if (totalByteSize(remat) <= maxLength) {
          validateCipherCase(remat, maxLength, phase);
          return remat;
        }
      }
      validateCipherCase(fresh, maxLength, phase);
      return fresh;
    }

    if (mutationKind === 0) {
      // Mutate layout geometry (offset, asBuffer, dstMode, managedNonce)
      testcase.offset = prng.int(4);
      testcase.asBuffer = prng.bool(1, 2);
      if (spec.supportsOutput) testcase.dstMode = prng.pick(DST_MODES);
      if (spec.managedNonce && testcase.operation === 'SymmetricEncrypt') {
        testcase.managedNonce = prng.bool(1, 3);
      }
    } else if (mutationKind === 1 && (spec.counterBE || spec.counterLE) && testcase.iv.length > 0) {
      // Counter-wrap boundary IV mutation
      testcase.iv = counterWrapIv(prng, testcase.iv.length, spec.counterLE === true);
    } else if (mutationKind === 2 && isPoly1305Family(spec)) {
      // Poly1305 adversarial key/data mutation
      if (prng.bool() && testcase.key.length === 32) {
        testcase.key = poly1305AdversarialKey(prng);
      } else {
        const other = totalByteSize(testcase) - testcase.data.length;
        const maxData = Math.max(testcase.data.length, maxLength - other);
        const minData = testcase.operation === 'SymmetricDecrypt' ? minimumCiphertextLength(spec) : 0;
        const nextLen = boundedLength(prng, maxData, minData);
        testcase.data = poly1305AdversarialData(prng, nextLen);
      }
    } else if (mutationKind === 3 && !spec.core) {
      // Change data length across LENGTHS buckets (crucial to cross 128B / 512B / 4096B thresholds!)
      const other = totalByteSize(testcase) - testcase.data.length;
      const avail = Math.max(0, maxLength - other);
      if (testcase.operation === 'SymmetricEncrypt' || spec.mac || spec.fpe || spec.rng) {
        if (spec.kind === 'ff1' && prng.bool(1, 3)) {
          testcase.ff1Radix = prng.pick(FF1_RADICES);
        }
        const nextLen = plaintextLength(prng, spec, avail, testcase.ff1Radix ?? 10);
        if (other + nextLen <= maxLength) {
          testcase.data = adversarialBytes(prng, nextLen);
          if (spec.mac) {
            testcase.splitPoints = makeSplitPoints(prng, nextLen, spec.segmentPaddedMac === true);
          }
        }
      } else {
        // SymmetricDecrypt length change preserving valid ciphertext shape
        const minCt = minimumCiphertextLength(spec, testcase.ff1Radix ?? 10);
        if (avail >= minCt) {
          let nextLen;
          if (spec.kind === 'cbc' || spec.kind === 'ecb_pad' || spec.kind === 'webcrypto_cbc' ||
              spec.kind === 'ecb' || spec.kind === 'cbc_nopad') {
            const minBlocks = minCt / 16;
            const maxBlocks = Math.max(minBlocks, Math.floor(avail / 16));
            nextLen = 16 * (minBlocks + prng.int(maxBlocks - minBlocks + 1));
          } else if (spec.kind === 'aeskw' || spec.kind === 'aeskwp') {
            nextLen = minCt + 8 * prng.int(Math.floor((avail - minCt) / 8) + 1);
          } else {
            nextLen = boundedLength(prng, avail, minCt);
          }
          testcase.data = adversarialBytes(prng, nextLen);
        }
      }
    } else if (mutationKind === 4 && spec.aead && !spec.noAad) {
      // Change AAD length across buckets (including > 512B)
      const other = totalByteSize(testcase) - testcase.aad.length;
      const maxAad = Math.min(2048, Math.max(0, maxLength - other));
      testcase.aad = adversarialBytes(prng, boundedLength(prng, maxAad));
    } else if (mutationKind === 5 && (spec.ivLengths !== undefined || spec.ivMaxLength !== undefined)) {
      // Change IV length (hits non-12B GCM nonces including 513/528/1024B!)
      const other = totalByteSize(testcase) - testcase.iv.length;
      const avail = Math.max(0, maxLength - other);
      if (spec.ivLengths !== undefined) {
        const feasible = spec.ivLengths.filter((len) => len <= avail);
        if (feasible.length > 0) testcase.iv = adversarialBytes(prng, prng.pick(feasible));
      } else {
        const limit = Math.min(spec.ivMaxLength, avail);
        testcase.iv = adversarialBytes(prng, prng.int(limit + 1));
      }
    } else if (mutationKind === 6 && spec.multiAad) {
      // Mutate multi-AAD components on AES-SIV
      const baseBytes = byteSize(testcase);
      testcase.extraAad = makeExtraAad(prng, Math.max(0, maxLength - baseBytes));
    } else if (mutationKind === 7 && spec.mac) {
      // Mutate MAC splitPoints and expectedLength
      testcase.splitPoints = makeSplitPoints(prng, testcase.data.length, spec.segmentPaddedMac === true);
      if (spec.segmentPaddedMac) {
        testcase.expectedLength = prng.bool(3, 4) ? prng.pick(EXPECTED_LENGTHS) : testcase.data.length;
      }
    } else {
      // In-place bit/byte mutation on one of key/iv/aad/data
      const field = prng.pick(['key', 'iv', 'aad', 'data']);
      testcase[field] = mutateFixedBytes(testcase[field], prng);
    }

    validateCipherCase(testcase, maxLength, phase);
    return testcase;
  },
  seedCases(phase, prng, target, maxLength) {
    const baseSeeds = this.operations().flatMap((operation) => target.specs.flatMap((spec) => {
      const testcase = makeCase(prng, maxLength, spec, operation, target);
      if (testcase.mode === 'raw') {
        const valid = makeCase(prng, maxLength, spec, operation, target);
        return [valid.mode === 'raw' ? { ...valid, mode: undefined, matched: undefined } : valid, testcase];
      }
      return [testcase, { ...testcase, mode: 'raw', matched: true }];
    }));
    const targeted = buildTargetedSeeds(prng, target, maxLength);
    // Deduplicate invalid-shape fallback edge cases cleanly
    return [...baseSeeds, ...targeted].filter((tc) => {
      try {
        validateCipherCase(tc, maxLength, phase);
        return true;
      } catch {
        return false;
      }
    });
  },
  validateCase: validateCipherCase,
  caseFeatures(testcase, target, result) {
    const spec = target.spec(testcase.cipher);
    const features = [
      `op:${testcase.operation}`,
      `cipher:${testcase.cipher}`,
      `cipher-kind:${spec.kind}`,
      `cipher-op:${testcase.operation}:${testcase.cipher}`,
      `${testcase.operation}:mode:${testcase.mode ?? 'valid-shape'}`,
      `offset:${testcase.offset ?? 0}`,
      `buffer:${testcase.asBuffer ? 'node' : 'u8'}`,
    ];
    if (testcase.dstMode !== undefined) features.push(`dst:${spec.kind}:${testcase.dstMode}`);
    if (testcase.managedNonce === true) features.push(`managed-nonce:${testcase.cipher}`);
    if (testcase.tamperKind !== undefined) features.push(`tamper:${spec.kind}:${testcase.tamperKind}`);
    if (Array.isArray(testcase.extraAad)) features.push(`aessiv:extra-aad:${testcase.extraAad.length}`);
    if (testcase.ff1Radix !== undefined) features.push(`ff1:radix:${testcase.ff1Radix}`);
    if (testcase.expectedLength !== undefined) {
      features.push(`${testcase.cipher}:expected:${lengthBucket(testcase.expectedLength)}`);
    }

    if (testcase.data.length > 4096) features.push(`${spec.kind}:data-tier:gt4096`);
    else if (testcase.data.length > 512) features.push(`${spec.kind}:data-tier:gt512`);
    else if (testcase.data.length >= 128) features.push(`${spec.kind}:data-tier:ge128`);
    if (testcase.aad.length > 512) features.push(`${spec.kind}:aad-tier:gt512`);
    if (testcase.iv.length > 512) features.push(`${spec.kind}:iv-tier:gt512`);

    if (testcase.mode === 'raw') {
      features.push(`${testcase.operation}:raw-source:${testcase.matched === true ? 'matched' : 'mutated'}`);
      for (const field of ['key', 'iv', 'aad', 'data']) {
        features.push(`${testcase.operation}:raw:${field}-length:${lengthBucket(testcase[field].length)}`);
      }
      if (result?.outcome !== undefined) features.push(`${testcase.operation}:${testcase.cipher}:raw-outcome:${result.outcome}`);
      if (testcase.data.length % 16 === 0) features.push(`${testcase.operation}:raw:block:exact`);
      if (testcase.data.length > 0 && testcase.data.every((byte) => byte === 0)) {
        features.push(`${testcase.operation}:raw:data:all-zero`);
      }
    } else {
      features.push(
        `${testcase.cipher}:data:${lengthBucket(testcase.data.length)}`,
        `${testcase.cipher}:aad:${lengthBucket(testcase.aad.length)}`,
        `${testcase.cipher}:iv:${testcase.iv.length}`,
      );
      if (testcase.data.length % 16 === 0) features.push(`${testcase.cipher}:block:exact`);
      if (testcase.data.length > 0 && testcase.data.every((byte) => byte === 0)) {
        features.push(`${testcase.cipher}:data:all-zero`);
      }
      if (testcase.data.length > 0 && testcase.data.every((byte) => byte === 0xff)) {
        features.push(`${testcase.cipher}:data:all-ff`);
      }
    }
    return features;
  },
  executeCase(target, testcase) {
    return target.execute(testcase);
  },
  sampleMask() {
    return 31;
  },
  yieldInterval() {
    return 128;
  },
};
