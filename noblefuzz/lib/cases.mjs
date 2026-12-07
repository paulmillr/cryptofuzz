import { adversarialBytes } from './layout.mjs';

const LENGTHS = [
  0, 1, 2, 3, 7, 8, 15, 16, 31, 32, 55, 56, 63, 64, 65,
  111, 112, 127, 128, 129, 255, 256, 511, 512, 1023, 1024, 2048,
  4095, 4096, 4097, 8191, 8192, 8193, 16384,
];
const KEY_LENGTHS = [1, 2, 4, 16, 20, 28, 32, 48, 64, 114, 128, 255, 256, 511, 512, 1023, 1024];
const EXTRA_TAILS = [0, 1, 7, 16];

export const PHASE_OPERATIONS = Object.freeze({
  digest: ['Digest'],
  addons: ['SHA3Addons', 'BLAKE1', 'Utils', 'ESKDF', 'WebCrypto'],
  kdfs: ['HMAC', 'HKDF', 'PBKDF2', 'Scrypt'],
  argon2: ['Argon2'],
  stateful: ['StatefulHash', 'NegativeHash'],
});

export const ADDONS_OPERATION_BAG = Object.freeze([
  'SHA3Addons', 'SHA3Addons', 'SHA3Addons', 'SHA3Addons', 'SHA3Addons',
  'SHA3Addons', 'SHA3Addons', 'SHA3Addons', 'SHA3Addons', 'SHA3Addons',
  'BLAKE1', 'BLAKE1', 'BLAKE1', 'BLAKE1', 'BLAKE1', 'BLAKE1',
  'Utils', 'Utils', 'Utils', 'Utils',
  'WebCrypto', 'WebCrypto', 'WebCrypto', 'WebCrypto',
  'ESKDF',
]);

export const KDF_OPERATION_BAG = Object.freeze([
  'HMAC', 'HMAC', 'HMAC', 'HMAC', 'HKDF', 'HKDF', 'PBKDF2', 'PBKDF2', 'Scrypt',
]);

export const STATEFUL_OPERATION_BAG = Object.freeze([
  'StatefulHash', 'StatefulHash', 'NegativeHash',
]);

export const SHA3_ADDON_VARIANTS = Object.freeze([
  'cshake128', 'cshake256',
  'turboshake128', 'turboshake256',
  'kt128', 'kt256',
  'kmac128', 'kmac256', 'kmac128xof', 'kmac256xof',
  'tuplehash128', 'tuplehash256', 'tuplehash128xof', 'tuplehash256xof',
  'parallelhash128', 'parallelhash256', 'parallelhash128xof', 'parallelhash256xof',
  'HopMAC128', 'HopMAC256',
  'keccakprg', 'keccakP',
]);

export const BLAKE1_VARIANTS = Object.freeze(['blake224', 'blake256', 'blake384', 'blake512']);
export const UTILS_MODES = Object.freeze(['hex', 'concat', 'utf8', 'copy', 'checkOpts']);
export const WEBCRYPTO_MODES = Object.freeze(['digest', 'hmac', 'hkdf', 'pbkdf2']);
export const WEBCRYPTO_DIGESTS = Object.freeze(['SHA256', 'SHA384', 'SHA512']);

export const STATEFUL_ALGORITHMS = Object.freeze([
  'SHA256', 'SHA512', 'SHA3-256', 'KECCAK-256',
  'BLAKE2S256', 'BLAKE2B512', 'BLAKE3',
  'MD5', 'SHA1', 'RIPEMD160',
  'SHAKE128', 'SHAKE256',
  'blake256', 'blake512',
  'cshake128', 'cshake256', 'turboshake128', 'kt128',
  'kmac128', 'kmac128xof', 'tuplehash128', 'parallelhash128',
]);

export const STATEFUL_OPS = Object.freeze([
  'update', 'clone', 'cloneInto', 'interleaveOneShot', 'reset',
  'xof', 'xofInto', 'digestInto', 'digest', 'destroy',
]);

export const NEGATIVE_KINDS = Object.freeze([
  'wrongType', 'badLength', 'badParams', 'detachedBuffer',
  'protoPollution', 'useAfterDestroy', 'aliasedOutput', 'unknownOpt',
]);

const KECCAK_PRG_CAPACITIES = [254, 382, 510, 638, 766];
const PARALLEL_BLOCK_LENS = [1, 4, 8, 16, 32, 64, 136, 168, 256];
const ESKDF_PROTOCOLS = ['aes', 'ssh', 'tor', 'file', 'password', 'password1', 'ed25519'];
const ESKDF_STRING_ID_RE = /^(password\d{0,3}|ssh|tor|file)$/;
const ESKDF_MODULI = [
  'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141',
  '1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed',
  '010000000000000001',
  'ffffffffffffffffffffffffffffffff',
];

function boundedLength(prng, maxLength, minimum = 0) {
  const candidates = LENGTHS.filter((length) => length >= minimum && length <= maxLength);
  if (candidates.length === 0) return minimum;
  if (prng.bool(4, 5)) return prng.pick(candidates);
  return minimum + prng.int(Math.max(1, maxLength - minimum + 1));
}

function layoutFields(prng) {
  return {
    offset: prng.int(8),
    asBuffer: prng.bool(1, 3),
    extraTail: prng.pick(EXTRA_TAILS),
  };
}

function chunksFor(prng, length) {
  if (length === 0) return prng.bool() ? [0] : [0, 0];
  if (prng.bool(1, 3)) return [length];
  const chunks = [];
  let remaining = length;
  const wanted = 2 + prng.int(Math.min(8, length + 1));
  for (let index = 0; index < wanted - 1; index++) {
    if (prng.bool(1, 5)) chunks.push(0);
    if (remaining === 0) continue;
    const lengthHere = prng.int(remaining + 1);
    chunks.push(lengthHere);
    remaining -= lengthHere;
  }
  chunks.push(remaining);
  if (prng.bool(1, 5)) chunks.push(0);
  return chunks;
}

function xofSplitsFor(prng, maxTotal = 512) {
  const splitLengths = [0, 1, 7, 16, 32, 63, 64, 65, 135, 136, 137, 167, 168, 169];
  const count = 1 + prng.int(5);
  const splits = [];
  let total = 0;
  for (let i = 0; i < count; i++) {
    const remaining = maxTotal - total;
    if (remaining <= 0) break;
    const candidates = splitLengths.filter((len) => len <= remaining);
    const len = prng.bool(3, 4) && candidates.length > 0
      ? prng.pick(candidates)
      : prng.int(Math.min(remaining, 128) + 1);
    splits.push(len);
    total += len;
  }
  if (splits.length === 0) splits.push(0);
  return splits;
}

function isBlake2s(digest) {
  return digest.startsWith('BLAKE2S');
}

function isBlake2b(digest) {
  return digest.startsWith('BLAKE2B');
}

function isXofDigest(digest) {
  return digest === 'BLAKE3' || digest.startsWith('SHAKE');
}

function isXofAddon(variant) {
  return (
    variant === 'cshake128' || variant === 'cshake256' ||
    variant === 'turboshake128' || variant === 'turboshake256' ||
    variant === 'kt128' || variant === 'kt256' ||
    variant.endsWith('xof')
  );
}

function asciiString(prng, minLen, maxLen) {
  const len = minLen + prng.int(maxLen - minLen + 1);
  const chars = 'abcdefghijklmnopqrstuvwxyz0123456789-_';
  let out = '';
  for (let i = 0; i < len; i++) out += chars[prng.int(chars.length)];
  return out;
}

function digestCase(prng, algorithms, maxLength, digest = prng.pick(algorithms)) {
  const testcase = {
    version: 1,
    operation: 'Digest',
    digest,
    ...layoutFields(prng),
  };
  let reserved = 0;

  if (isBlake2s(digest)) {
    if (prng.bool(1, 2)) testcase.dkLen = 1 + prng.int(32);
    if (prng.bool(1, 3) && maxLength - reserved >= 1) {
      const kLen = 1 + prng.int(Math.min(32, maxLength - reserved));
      testcase.key = adversarialBytes(prng, kLen);
      reserved += kLen;
    }
    if (prng.bool(1, 3) && maxLength - reserved >= 8) {
      testcase.salt = adversarialBytes(prng, 8);
      reserved += 8;
    }
    if (prng.bool(1, 3) && maxLength - reserved >= 8) {
      testcase.personalization = adversarialBytes(prng, 8);
      reserved += 8;
    }
  } else if (isBlake2b(digest)) {
    if (prng.bool(1, 2)) testcase.dkLen = 1 + prng.int(64);
    if (prng.bool(1, 3) && maxLength - reserved >= 1) {
      const kLen = 1 + prng.int(Math.min(64, maxLength - reserved));
      testcase.key = adversarialBytes(prng, kLen);
      reserved += kLen;
    }
    if (prng.bool(1, 3) && maxLength - reserved >= 16) {
      testcase.salt = adversarialBytes(prng, 16);
      reserved += 16;
    }
    if (prng.bool(1, 3) && maxLength - reserved >= 16) {
      testcase.personalization = adversarialBytes(prng, 16);
      reserved += 16;
    }
  } else if (digest === 'BLAKE3') {
    if (prng.bool(1, 2)) {
      testcase.dkLen = prng.pick(KEY_LENGTHS.filter((len) => len <= 1024));
    }
    const mode = prng.int(3);
    if (mode === 1 && maxLength - reserved >= 32) {
      testcase.key = adversarialBytes(prng, 32);
      reserved += 32;
    } else if (mode === 2 && maxLength - reserved >= 1) {
      const ctxLen = boundedLength(prng, Math.min(128, maxLength - reserved));
      testcase.context = adversarialBytes(prng, ctxLen);
      reserved += ctxLen;
    }
    if (prng.bool(2, 3)) testcase.xofSplits = xofSplitsFor(prng, 512);
  } else if (digest.startsWith('SHAKE')) {
    if (prng.bool(1, 2)) {
      testcase.dkLen = prng.pick(KEY_LENGTHS.filter((len) => len <= 1024));
    }
    if (prng.bool(2, 3)) testcase.xofSplits = xofSplitsFor(prng, 512);
  }

  const msgLimit = Math.max(0, maxLength - reserved);
  const message = adversarialBytes(prng, boundedLength(prng, msgLimit));
  testcase.message = message;
  testcase.chunks = chunksFor(prng, message.length);
  return testcase;
}

function hmacCase(prng, algorithms, maxLength, digest = prng.pick(algorithms)) {
  const messageLength = boundedLength(prng, Math.max(0, maxLength - 1));
  const keyLength = boundedLength(prng, Math.max(1, maxLength - messageLength), 1);
  const message = adversarialBytes(prng, messageLength);
  return {
    version: 1,
    operation: 'HMAC',
    digest,
    message,
    chunks: chunksFor(prng, message.length),
    key: adversarialBytes(prng, keyLength),
    ...layoutFields(prng),
  };
}

function hkdfCase(prng, algorithms, maxLength, digest = prng.pick(algorithms)) {
  const fieldLimit = Math.max(1, Math.floor(maxLength / 3));
  const omitSalt = prng.bool(1, 4);
  const omitInfo = prng.bool(1, 4);
  return {
    version: 1,
    operation: 'HKDF',
    digest,
    password: adversarialBytes(prng, boundedLength(prng, fieldLimit)),
    salt: omitSalt ? new Uint8Array(0) : adversarialBytes(prng, boundedLength(prng, fieldLimit)),
    info: omitInfo ? new Uint8Array(0) : adversarialBytes(prng, boundedLength(prng, fieldLimit)),
    omitSalt,
    omitInfo,
    keySize: prng.pick(KEY_LENGTHS.filter((length) => length <= Math.min(1024, maxLength))),
    ...layoutFields(prng),
  };
}

function pbkdf2Case(prng, algorithms, maxLength, digest = prng.pick(algorithms)) {
  const fieldLimit = Math.max(1, Math.floor(maxLength / 2));
  return {
    version: 1,
    operation: 'PBKDF2',
    digest,
    password: adversarialBytes(prng, boundedLength(prng, fieldLimit)),
    salt: adversarialBytes(prng, boundedLength(prng, fieldLimit)),
    iterations: prng.pick([1, 2, 3, 4, 8, 16, 32]),
    keySize: prng.pick(KEY_LENGTHS.filter((length) => length <= Math.min(1024, maxLength))),
    async: prng.bool(1, 3),
    ...layoutFields(prng),
  };
}

function scryptCase(prng, maxLength) {
  const fieldLimit = Math.max(1, Math.floor(maxLength / 2));
  const r = prng.pick([1, 2, 4, 8]);
  const maximumN = Math.min(16384, 2 ** Math.max(1, Math.floor(Math.log2(262144 / r))));
  const nValues = [2, 16, 256, 1024, 4096, 16384].filter((value) => value <= maximumN);
  return {
    version: 1,
    operation: 'Scrypt',
    password: adversarialBytes(prng, boundedLength(prng, fieldLimit)),
    salt: adversarialBytes(prng, boundedLength(prng, fieldLimit)),
    N: prng.pick(nValues),
    r,
    p: 1 + prng.int(4),
    keySize: prng.pick(KEY_LENGTHS.filter((length) => length <= Math.min(1024, maxLength))),
    async: prng.bool(1, 3),
    ...layoutFields(prng),
  };
}

function argon2Case(prng, maxLength) {
  const p = 1 + prng.int(4);
  const fieldLimit = Math.max(8, Math.floor(maxLength / 4));
  const memory = prng.pick([8 * p, 32, 64, 256, 1024, 4096, 16384, 65536].filter((value) => value >= 8 * p));
  const testcase = {
    version: 1,
    operation: 'Argon2',
    type: prng.int(3),
    argon2Version: prng.bool(1, 4) ? 0x10 : 0x13,
    password: adversarialBytes(prng, boundedLength(prng, fieldLimit)),
    salt: adversarialBytes(prng, boundedLength(prng, fieldLimit, 8)),
    iterations: 1 + prng.int(3),
    memory,
    p,
    keySize: prng.pick(KEY_LENGTHS.filter((length) => length >= 4 && length <= Math.min(1024, maxLength))),
    async: prng.bool(1, 3),
    ...layoutFields(prng),
  };
  if (prng.bool(1, 2)) testcase.key = adversarialBytes(prng, boundedLength(prng, Math.min(64, fieldLimit)));
  if (prng.bool(1, 2)) testcase.personalization = adversarialBytes(prng, boundedLength(prng, Math.min(64, fieldLimit)));
  return testcase;
}

function sha3AddonsCase(prng, maxLength, variant = prng.pick(SHA3_ADDON_VARIANTS)) {
  const testcase = {
    version: 1,
    operation: 'SHA3Addons',
    variant,
    ...layoutFields(prng),
  };

  if (variant === 'keccakP') {
    testcase.rounds = 1 + prng.int(24);
    testcase.message = adversarialBytes(prng, Math.min(200, maxLength));
    return testcase;
  }
  if (variant === 'keccakprg') {
    testcase.capacity = prng.pick(KECCAK_PRG_CAPACITIES);
    testcase.message = adversarialBytes(prng, boundedLength(prng, Math.min(512, maxLength), 1));
    testcase.xofSplits = xofSplitsFor(prng, 256);
    return testcase;
  }
  if (variant === 'HopMAC128' || variant === 'HopMAC256') {
    const third = Math.max(1, Math.floor(maxLength / 3));
    testcase.key = adversarialBytes(prng, boundedLength(prng, Math.min(128, third)));
    testcase.message = adversarialBytes(prng, boundedLength(prng, third));
    testcase.personalization = adversarialBytes(prng, boundedLength(prng, Math.min(128, third)));
    testcase.dkLen = prng.pick(KEY_LENGTHS.filter((len) => len <= 512));
    return testcase;
  }
  if (variant.startsWith('tuplehash')) {
    const persLen = prng.bool(1, 2) ? boundedLength(prng, Math.min(64, Math.floor(maxLength / 4))) : 0;
    if (persLen > 0) testcase.personalization = adversarialBytes(prng, persLen);
    let remaining = Math.max(0, maxLength - persLen);
    const count = prng.int(6); // 0..5 tuple elements
    const elements = [];
    for (let i = 0; i < count; i++) {
      const elLen = boundedLength(prng, Math.min(remaining, Math.max(0, Math.floor(maxLength / 3))));
      elements.push(adversarialBytes(prng, elLen));
      remaining -= elLen;
    }
    testcase.elements = elements;
    testcase.dkLen = prng.pick(KEY_LENGTHS.filter((len) => len <= 512));
    if (variant.endsWith('xof')) testcase.xofSplits = xofSplitsFor(prng, 256);
    return testcase;
  }

  let reserved = 0;
  if (variant.startsWith('kmac')) {
    const keyLen = boundedLength(prng, Math.min(256, Math.floor(maxLength / 3)));
    testcase.key = adversarialBytes(prng, keyLen);
    reserved += keyLen;
  }
  if (variant === 'cshake128' || variant === 'cshake256' || variant.startsWith('kmac') || variant.startsWith('kt') || variant.startsWith('parallelhash')) {
    if (prng.bool(2, 3) && maxLength - reserved >= 1) {
      const pLen = boundedLength(prng, Math.min(128, Math.floor((maxLength - reserved) / 3)));
      testcase.personalization = adversarialBytes(prng, pLen);
      reserved += pLen;
    }
  }
  if ((variant === 'cshake128' || variant === 'cshake256') && prng.bool(1, 2) && maxLength - reserved >= 1) {
    const fnLen = boundedLength(prng, Math.min(64, Math.floor((maxLength - reserved) / 4)));
    testcase.NISTfn = adversarialBytes(prng, fnLen);
    reserved += fnLen;
  }
  if (variant === 'turboshake128' || variant === 'turboshake256') {
    testcase.D = 1 + prng.int(0x7f);
  }
  if (variant.startsWith('parallelhash')) {
    testcase.blockLen = prng.pick(PARALLEL_BLOCK_LENS);
  }
  testcase.dkLen = prng.pick(KEY_LENGTHS.filter((len) => len <= 512));
  if (isXofAddon(variant)) testcase.xofSplits = xofSplitsFor(prng, 256);

  const msgLimit = Math.max(0, maxLength - reserved);
  let msgLen;
  if ((variant === 'kt128' || variant === 'kt256') && msgLimit > 8192 && prng.bool(1, 2)) {
    const largeCandidates = [8192, 8193, 9000, 16384].filter((len) => len <= msgLimit);
    msgLen = prng.pick(largeCandidates);
  } else {
    msgLen = boundedLength(prng, msgLimit);
  }
  testcase.message = adversarialBytes(prng, msgLen);
  testcase.chunks = chunksFor(prng, msgLen);
  return testcase;
}

function blake1Case(prng, maxLength, variant = prng.pick(BLAKE1_VARIANTS)) {
  const saltSize = variant === 'blake224' || variant === 'blake256' ? 16 : 32;
  const withSalt = prng.bool(1, 2) && maxLength >= saltSize;
  const msgLimit = Math.max(0, maxLength - (withSalt ? saltSize : 0));
  const message = adversarialBytes(prng, boundedLength(prng, msgLimit));
  const testcase = {
    version: 1,
    operation: 'BLAKE1',
    variant,
    message,
    chunks: chunksFor(prng, message.length),
    ...layoutFields(prng),
  };
  if (withSalt) testcase.salt = adversarialBytes(prng, saltSize);
  return testcase;
}

function utilsCase(prng, maxLength, mode = prng.pick(UTILS_MODES)) {
  const msgLimit = mode === 'utf8' ? Math.min(2048, maxLength) : maxLength;
  const message = adversarialBytes(prng, boundedLength(prng, msgLimit));
  const testcase = {
    version: 1,
    operation: 'Utils',
    mode,
    message,
    offset: prng.int(8),
    asBuffer: prng.bool(1, 3),
  };
  if (mode === 'hex') testcase.uppercase = prng.bool();
  if (mode === 'concat') testcase.chunks = chunksFor(prng, message.length);
  return testcase;
}

function eskdfCase(prng) {
  const protocol = prng.pick(ESKDF_PROTOCOLS);
  const allowsStr = ESKDF_STRING_ID_RE.test(protocol);
  const accountId = allowsStr && prng.bool()
    ? asciiString(prng, 1, 24)
    : prng.next() >>> 0;
  const optMode = prng.pick(['default', 'keyLength', 'modulus']);
  const testcase = {
    version: 1,
    operation: 'ESKDF',
    username: asciiString(prng, 8, 24),
    password: asciiString(prng, 8, 24),
    protocol,
    accountId,
    optMode,
  };
  if (optMode === 'keyLength') {
    testcase.keyLength = prng.pick([16, 20, 32, 48, 64, 128, 256]);
  } else if (optMode === 'modulus') {
    testcase.modulusHex = prng.pick(ESKDF_MODULI);
  }
  return testcase;
}

function webcryptoCase(prng, maxLength, mode = prng.pick(WEBCRYPTO_MODES), digest = prng.pick(WEBCRYPTO_DIGESTS)) {
  const testcase = {
    version: 1,
    operation: 'WebCrypto',
    mode,
    digest,
    offset: prng.int(8),
    asBuffer: prng.bool(1, 3),
  };
  if (mode === 'digest') {
    testcase.message = adversarialBytes(prng, boundedLength(prng, maxLength));
  } else if (mode === 'hmac') {
    const msgLen = boundedLength(prng, Math.max(0, maxLength - 1));
    const keyLen = boundedLength(prng, Math.max(1, maxLength - msgLen), 1);
    testcase.message = adversarialBytes(prng, msgLen);
    testcase.key = adversarialBytes(prng, keyLen);
  } else if (mode === 'hkdf') {
    const fieldLimit = Math.max(1, Math.floor(maxLength / 3));
    const omitSalt = prng.bool(1, 4);
    const omitInfo = prng.bool(1, 4);
    testcase.password = adversarialBytes(prng, boundedLength(prng, fieldLimit));
    testcase.salt = omitSalt ? new Uint8Array(0) : adversarialBytes(prng, boundedLength(prng, fieldLimit));
    testcase.info = omitInfo ? new Uint8Array(0) : adversarialBytes(prng, boundedLength(prng, Math.min(1024, fieldLimit)));
    testcase.omitSalt = omitSalt;
    testcase.omitInfo = omitInfo;
    testcase.keySize = prng.pick(KEY_LENGTHS.filter((len) => len <= Math.min(1024, maxLength)));
  } else if (mode === 'pbkdf2') {
    const fieldLimit = Math.max(1, Math.floor(maxLength / 2));
    testcase.password = adversarialBytes(prng, boundedLength(prng, fieldLimit));
    testcase.salt = adversarialBytes(prng, boundedLength(prng, fieldLimit));
    testcase.iterations = prng.pick([1, 2, 3, 4, 8, 16, 32]);
    testcase.keySize = prng.pick(KEY_LENGTHS.filter((len) => len <= Math.min(1024, maxLength)));
  }
  return testcase;
}

function statefulHashCase(prng, maxLength, algorithm = prng.pick(STATEFUL_ALGORITHMS)) {
  const testcase = {
    version: 1,
    operation: 'StatefulHash',
    algorithm,
    ...layoutFields(prng),
  };
  let remaining = maxLength;
  if (algorithm.startsWith('kmac')) {
    const kLen = boundedLength(prng, Math.min(64, Math.floor(remaining / 4)));
    testcase.key = adversarialBytes(prng, kLen);
    remaining -= kLen;
  } else if (algorithm === 'BLAKE3' && prng.bool(1, 3) && remaining >= 32) {
    testcase.key = adversarialBytes(prng, 32);
    remaining -= 32;
  }
  if ((algorithm.startsWith('cshake') || algorithm.startsWith('kt') || algorithm.startsWith('kmac') || algorithm.startsWith('tuplehash') || algorithm.startsWith('parallelhash')) && prng.bool(1, 2)) {
    const pLen = boundedLength(prng, Math.min(32, Math.floor(remaining / 4)));
    testcase.personalization = adversarialBytes(prng, pLen);
    remaining -= pLen;
  }
  if (isXofDigest(algorithm) || isXofAddon(algorithm) || algorithm.startsWith('kmac') || algorithm.startsWith('tuplehash') || algorithm.startsWith('parallelhash')) {
    if (prng.bool(1, 2)) testcase.dkLen = prng.pick([16, 20, 32, 48, 64]);
  }

  const stepCount = 3 + prng.int(10); // 3..12 steps
  const steps = [];
  for (let i = 0; i < stepCount; i++) {
    const op = i === 0 ? 'update' : prng.pick(STATEFUL_OPS);
    const step = { op, slot: prng.int(6) };
    if (op === 'update' || op === 'interleaveOneShot') {
      const cap = Math.min(remaining, Math.max(0, Math.floor(maxLength / 4)));
      const len = boundedLength(prng, Math.min(cap, 512));
      step.data = adversarialBytes(prng, len);
      remaining -= len;
    } else if (op === 'xof' || op === 'xofInto') {
      step.len = prng.pick([0, 1, 7, 16, 32, 64, 136, 168]);
    }
    steps.push(step);
  }
  testcase.steps = steps;
  return testcase;
}

function negativeHashCase(prng, maxLength, kind = prng.pick(NEGATIVE_KINDS)) {
  return {
    version: 1,
    operation: 'NegativeHash',
    kind,
    targetIndex: prng.int(32),
    message: adversarialBytes(prng, boundedLength(prng, Math.min(256, maxLength))),
    offset: prng.int(8),
    asBuffer: prng.bool(1, 3),
  };
}

export function chooseOperation(phase, prng) {
  if (phase === 'addons') return prng.pick(ADDONS_OPERATION_BAG);
  if (phase === 'kdfs') return prng.pick(KDF_OPERATION_BAG);
  if (phase === 'stateful') return prng.pick(STATEFUL_OPERATION_BAG);
  return PHASE_OPERATIONS[phase]?.[0];
}

export function generateCase(phase, prng, algorithms, maxLength, forcedOperation) {
  const operation = forcedOperation ?? chooseOperation(phase, prng);
  if (operation === undefined) throw new Error(`unknown phase ${phase}`);
  if (operation === 'Digest') return digestCase(prng, algorithms, maxLength);
  if (operation === 'HMAC') return hmacCase(prng, algorithms, maxLength);
  if (operation === 'HKDF') return hkdfCase(prng, algorithms, maxLength);
  if (operation === 'PBKDF2') return pbkdf2Case(prng, algorithms, maxLength);
  if (operation === 'Scrypt') return scryptCase(prng, maxLength);
  if (operation === 'Argon2') return argon2Case(prng, maxLength);
  if (operation === 'SHA3Addons') return sha3AddonsCase(prng, maxLength);
  if (operation === 'BLAKE1') return blake1Case(prng, maxLength);
  if (operation === 'Utils') return utilsCase(prng, maxLength);
  if (operation === 'ESKDF') return eskdfCase(prng);
  if (operation === 'WebCrypto') return webcryptoCase(prng, maxLength);
  if (operation === 'StatefulHash') return statefulHashCase(prng, maxLength);
  if (operation === 'NegativeHash') return negativeHashCase(prng, maxLength);
  throw new Error(`unknown operation ${operation}`);
}

function mutateBytes(bytes, prng, maxLength, minimum = 0) {
  let result = Uint8Array.from(bytes);
  const action = prng.int(7);
  if (action <= 2 && result.length > 0) {
    const index = prng.int(result.length);
    result[index] ^= 1 << prng.int(8);
  } else if (action === 3 && result.length > 0) {
    result[prng.int(result.length)] = prng.next() & 0xff;
  } else if (action === 4 && result.length > minimum) {
    const index = prng.int(result.length);
    result = Uint8Array.from([...result.subarray(0, index), ...result.subarray(index + 1)]);
  } else if (action === 5 && result.length < maxLength) {
    const index = prng.int(result.length + 1);
    result = Uint8Array.from([...result.subarray(0, index), prng.next() & 0xff, ...result.subarray(index)]);
  } else {
    result = adversarialBytes(prng, boundedLength(prng, maxLength, minimum));
  }
  if (result.length < minimum) result = adversarialBytes(prng, minimum);
  if (result.length > maxLength) result = result.subarray(0, maxLength);
  return result;
}

function deepClone(value) {
  if (value instanceof Uint8Array) return Uint8Array.from(value);
  if (Array.isArray(value)) return value.map(deepClone);
  if (value !== null && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, deepClone(v)]));
  }
  return value;
}

function totalCaseBytes(testcase) {
  let total = 0;
  for (const field of ['message', 'key', 'password', 'salt', 'info', 'personalization', 'context', 'NISTfn']) {
    if (testcase[field] instanceof Uint8Array) total += testcase[field].length;
  }
  if (Array.isArray(testcase.elements)) {
    for (const el of testcase.elements) {
      if (el instanceof Uint8Array) total += el.length;
    }
  }
  if (Array.isArray(testcase.steps)) {
    for (const step of testcase.steps) {
      if (step?.data instanceof Uint8Array) total += step.data.length;
    }
  }
  return total;
}

function mutateLayout(testcase, prng) {
  const which = prng.int(3);
  if (which === 0) testcase.offset = prng.int(8);
  else if (which === 1) testcase.asBuffer = !testcase.asBuffer;
  else if ('extraTail' in testcase || ['Digest', 'HMAC', 'SHA3Addons', 'BLAKE1', 'StatefulHash'].includes(testcase.operation)) {
    testcase.extraTail = prng.pick(EXTRA_TAILS);
  } else {
    testcase.offset = prng.int(8);
  }
}

export function mutateCase(base, phase, prng, algorithms, maxLength) {
  if (base === undefined || prng.bool(1, 5)) return generateCase(phase, prng, algorithms, maxLength);
  const testcase = deepClone(base);
  const op = testcase.operation;

  if (op === 'Digest') {
    const action = prng.int(7);
    if (action === 0) {
      const nextDigest = prng.pick(algorithms);
      if (nextDigest !== testcase.digest) {
        return digestCase(prng, algorithms, maxLength, nextDigest);
      }
      mutateLayout(testcase, prng);
    } else if (action === 1) {
      const otherBytes = totalCaseBytes(testcase) - testcase.message.length;
      testcase.message = mutateBytes(testcase.message, prng, Math.max(0, maxLength - otherBytes));
      testcase.chunks = chunksFor(prng, testcase.message.length);
    } else if (action === 2) {
      testcase.chunks = chunksFor(prng, testcase.message.length);
    } else if (action === 3) {
      mutateLayout(testcase, prng);
    } else if (action === 4 && (isBlake2s(testcase.digest) || isBlake2b(testcase.digest) || isXofDigest(testcase.digest))) {
      if (isBlake2s(testcase.digest)) testcase.dkLen = 1 + prng.int(32);
      else if (isBlake2b(testcase.digest)) testcase.dkLen = 1 + prng.int(64);
      else testcase.dkLen = prng.pick(KEY_LENGTHS.filter((len) => len <= 1024));
    } else if (action === 5 && isXofDigest(testcase.digest)) {
      testcase.xofSplits = xofSplitsFor(prng, 512);
    } else {
      // Mutate an existing optional byte field or fallback to message
      const optFields = ['key', 'salt', 'personalization', 'context'].filter((f) => testcase[f] instanceof Uint8Array);
      if (optFields.length > 0) {
        const field = prng.pick(optFields);
        if (field === 'salt' || field === 'personalization' || (field === 'key' && testcase.digest === 'BLAKE3')) {
          // Fixed-length field: flip a byte in place
          const copy = Uint8Array.from(testcase[field]);
          copy[prng.int(copy.length)] ^= 1 << prng.int(8);
          testcase[field] = copy;
        } else {
          const otherBytes = totalCaseBytes(testcase) - testcase[field].length;
          const cap = field === 'key'
            ? (isBlake2s(testcase.digest) ? 32 : 64)
            : 128;
          const min = field === 'key' ? 1 : 0;
          testcase[field] = mutateBytes(testcase[field], prng, Math.min(cap, Math.max(min, maxLength - otherBytes)), min);
        }
      } else {
        const otherBytes = totalCaseBytes(testcase) - testcase.message.length;
        testcase.message = mutateBytes(testcase.message, prng, Math.max(0, maxLength - otherBytes));
        testcase.chunks = chunksFor(prng, testcase.message.length);
      }
    }
    validateCase(testcase, maxLength, phase);
    return testcase;
  }

  if (op === 'HMAC') {
    const action = prng.int(5);
    if (action === 0) {
      testcase.digest = prng.pick(algorithms);
    } else if (action === 1) {
      testcase.message = mutateBytes(testcase.message, prng, Math.max(0, maxLength - testcase.key.length));
      testcase.chunks = chunksFor(prng, testcase.message.length);
    } else if (action === 2) {
      testcase.key = mutateBytes(testcase.key, prng, Math.max(1, maxLength - testcase.message.length), 1);
    } else if (action === 3) {
      testcase.chunks = chunksFor(prng, testcase.message.length);
    } else {
      mutateLayout(testcase, prng);
    }
    validateCase(testcase, maxLength, phase);
    return testcase;
  }

  if (op === 'HKDF') {
    const action = prng.int(7);
    if (action === 0) testcase.digest = prng.pick(algorithms);
    else if (action === 1) {
      const other = totalCaseBytes(testcase) - testcase.password.length;
      testcase.password = mutateBytes(testcase.password, prng, Math.max(0, maxLength - other));
    } else if (action === 2) {
      testcase.omitSalt = !testcase.omitSalt;
      if (testcase.omitSalt) testcase.salt = new Uint8Array(0);
      else if (testcase.salt.length === 0) {
        const other = totalCaseBytes(testcase);
        testcase.salt = adversarialBytes(prng, boundedLength(prng, Math.min(64, Math.max(0, maxLength - other))));
      }
    } else if (action === 3) {
      testcase.omitInfo = !testcase.omitInfo;
      if (testcase.omitInfo) testcase.info = new Uint8Array(0);
      else if (testcase.info.length === 0) {
        const other = totalCaseBytes(testcase);
        testcase.info = adversarialBytes(prng, boundedLength(prng, Math.min(64, Math.max(0, maxLength - other))));
      }
    } else if (action === 4) {
      const field = prng.pick(['salt', 'info']);
      const other = totalCaseBytes(testcase) - testcase[field].length;
      testcase[field] = mutateBytes(testcase[field], prng, Math.max(0, maxLength - other));
      if (field === 'salt' && testcase.salt.length > 0) testcase.omitSalt = false;
      if (field === 'info' && testcase.info.length > 0) testcase.omitInfo = false;
    } else if (action === 5) {
      testcase.keySize = prng.pick(KEY_LENGTHS.filter((len) => len <= Math.min(1024, maxLength)));
    } else {
      mutateLayout(testcase, prng);
    }
    validateCase(testcase, maxLength, phase);
    return testcase;
  }

  if (op === 'PBKDF2') {
    // Mutate ONE field/parameter per call.
    const action = prng.int(7);
    if (action === 0) testcase.digest = prng.pick(algorithms);
    else if (action === 1) {
      testcase.password = mutateBytes(testcase.password, prng, Math.max(0, maxLength - testcase.salt.length));
    } else if (action === 2) {
      testcase.salt = mutateBytes(testcase.salt, prng, Math.max(0, maxLength - testcase.password.length));
    } else if (action === 3) {
      testcase.iterations = prng.pick([1, 2, 3, 4, 8, 16, 32]);
    } else if (action === 4) {
      testcase.keySize = prng.pick(KEY_LENGTHS.filter((len) => len <= Math.min(1024, maxLength)));
    } else if (action === 5) {
      testcase.async = !testcase.async;
    } else {
      mutateLayout(testcase, prng);
    }
    validateCase(testcase, maxLength, phase);
    return testcase;
  }

  if (op === 'Scrypt') {
    // Mutate ONE field/parameter per call.
    const action = prng.int(8);
    if (action === 0) {
      testcase.password = mutateBytes(testcase.password, prng, Math.max(0, maxLength - testcase.salt.length));
    } else if (action === 1) {
      testcase.salt = mutateBytes(testcase.salt, prng, Math.max(0, maxLength - testcase.password.length));
    } else if (action === 2) {
      const maximumN = Math.min(16384, 2 ** Math.max(1, Math.floor(Math.log2(262144 / testcase.r))));
      const nValues = [2, 16, 256, 1024, 4096, 16384].filter((value) => value <= maximumN);
      testcase.N = prng.pick(nValues);
    } else if (action === 3) {
      testcase.r = prng.pick([1, 2, 4, 8]);
      const maximumN = Math.min(16384, 2 ** Math.max(1, Math.floor(Math.log2(262144 / testcase.r))));
      if (testcase.N > maximumN) testcase.N = maximumN;
    } else if (action === 4) {
      testcase.p = 1 + prng.int(4);
    } else if (action === 5) {
      testcase.keySize = prng.pick(KEY_LENGTHS.filter((len) => len <= Math.min(1024, maxLength)));
    } else if (action === 6) {
      testcase.async = !testcase.async;
    } else {
      mutateLayout(testcase, prng);
    }
    validateCase(testcase, maxLength, phase);
    return testcase;
  }

  if (op === 'Argon2') {
    // Mutate ONE field/parameter per call.
    const action = prng.int(11);
    if (action === 0) {
      const other = totalCaseBytes(testcase) - testcase.password.length;
      testcase.password = mutateBytes(testcase.password, prng, Math.max(0, maxLength - other));
    } else if (action === 1) {
      const other = totalCaseBytes(testcase) - testcase.salt.length;
      testcase.salt = mutateBytes(testcase.salt, prng, Math.max(8, maxLength - other), 8);
    } else if (action === 2) {
      testcase.type = prng.int(3);
    } else if (action === 3) {
      testcase.p = 1 + prng.int(4);
      if (testcase.memory < 8 * testcase.p) testcase.memory = 8 * testcase.p;
    } else if (action === 4) {
      testcase.iterations = 1 + prng.int(3);
    } else if (action === 5) {
      const valid = [8 * testcase.p, 32, 64, 256, 1024, 4096, 16384, 65536].filter((v) => v >= 8 * testcase.p);
      testcase.memory = prng.pick(valid);
    } else if (action === 6) {
      testcase.keySize = prng.pick(KEY_LENGTHS.filter((len) => len >= 4 && len <= Math.min(1024, maxLength)));
    } else if (action === 7) {
      testcase.argon2Version = (testcase.argon2Version ?? 0x13) === 0x13 ? 0x10 : 0x13;
    } else if (action === 8) {
      const field = prng.bool() ? 'key' : 'personalization';
      if (testcase[field] === undefined) {
        const avail = Math.max(0, maxLength - totalCaseBytes(testcase));
        testcase[field] = adversarialBytes(prng, boundedLength(prng, Math.min(64, avail)));
      } else if (prng.bool(1, 3)) {
        delete testcase[field];
      } else {
        const other = totalCaseBytes(testcase) - testcase[field].length;
        testcase[field] = mutateBytes(testcase[field], prng, Math.min(64, Math.max(0, maxLength - other)));
      }
    } else if (action === 9) {
      testcase.async = !testcase.async;
    } else {
      mutateLayout(testcase, prng);
    }
    validateCase(testcase, maxLength, phase);
    return testcase;
  }

  if (op === 'SHA3Addons') {
    const action = prng.int(6);
    if (action === 0) return sha3AddonsCase(prng, maxLength);
    if (action === 1) {
      mutateLayout(testcase, prng);
    } else if (testcase.variant === 'keccakP') {
      if (action === 2) testcase.rounds = 1 + prng.int(24);
      else testcase.message = mutateBytes(testcase.message, prng, Math.min(200, maxLength));
    } else if (testcase.variant === 'keccakprg') {
      if (action === 2) testcase.capacity = prng.pick(KECCAK_PRG_CAPACITIES);
      else if (action === 3) testcase.xofSplits = xofSplitsFor(prng, 256);
      else testcase.message = mutateBytes(testcase.message, prng, Math.min(512, maxLength), 1);
    } else if (testcase.variant.startsWith('tuplehash')) {
      if (action === 2 && testcase.elements.length > 0) {
        const idx = prng.int(testcase.elements.length);
        const other = totalCaseBytes(testcase) - testcase.elements[idx].length;
        testcase.elements[idx] = mutateBytes(testcase.elements[idx], prng, Math.max(0, maxLength - other));
      } else if (action === 3) {
        testcase.dkLen = prng.pick(KEY_LENGTHS.filter((len) => len <= 512));
      } else if (action === 4 && testcase.variant.endsWith('xof')) {
        testcase.xofSplits = xofSplitsFor(prng, 256);
      } else {
        const avail = Math.max(0, maxLength - totalCaseBytes(testcase));
        if (testcase.elements.length < 5 && prng.bool()) {
          testcase.elements.push(adversarialBytes(prng, boundedLength(prng, Math.min(128, avail))));
        } else if (testcase.elements.length > 0) {
          testcase.elements.pop();
        }
      }
    } else {
      if (action === 2) {
        const other = totalCaseBytes(testcase) - testcase.message.length;
        testcase.message = mutateBytes(testcase.message, prng, Math.max(0, maxLength - other));
        if (Array.isArray(testcase.chunks)) testcase.chunks = chunksFor(prng, testcase.message.length);
      } else if (action === 3 && Array.isArray(testcase.chunks)) {
        testcase.chunks = chunksFor(prng, testcase.message.length);
      } else if (action === 4) {
        if (testcase.variant.startsWith('turboshake')) testcase.D = 1 + prng.int(0x7f);
        else if (testcase.variant.startsWith('parallelhash')) testcase.blockLen = prng.pick(PARALLEL_BLOCK_LENS);
        else testcase.dkLen = prng.pick(KEY_LENGTHS.filter((len) => len <= 512));
      } else if (isXofAddon(testcase.variant)) {
        testcase.xofSplits = xofSplitsFor(prng, 256);
      } else {
        testcase.dkLen = prng.pick(KEY_LENGTHS.filter((len) => len <= 512));
      }
    }
    validateCase(testcase, maxLength, phase);
    return testcase;
  }

  if (op === 'BLAKE1') {
    const action = prng.int(5);
    if (action === 0) return blake1Case(prng, maxLength);
    if (action === 1) {
      const other = totalCaseBytes(testcase) - testcase.message.length;
      testcase.message = mutateBytes(testcase.message, prng, Math.max(0, maxLength - other));
      testcase.chunks = chunksFor(prng, testcase.message.length);
    } else if (action === 2) {
      testcase.chunks = chunksFor(prng, testcase.message.length);
    } else if (action === 3) {
      const saltSize = testcase.variant === 'blake224' || testcase.variant === 'blake256' ? 16 : 32;
      if (testcase.salt !== undefined) {
        if (prng.bool(1, 2)) delete testcase.salt;
        else {
          const copy = Uint8Array.from(testcase.salt);
          copy[prng.int(copy.length)] ^= 1 << prng.int(8);
          testcase.salt = copy;
        }
      } else if (totalCaseBytes(testcase) + saltSize <= maxLength) {
        testcase.salt = adversarialBytes(prng, saltSize);
      }
    } else {
      mutateLayout(testcase, prng);
    }
    validateCase(testcase, maxLength, phase);
    return testcase;
  }

  if (op === 'Utils') {
    const action = prng.int(4);
    if (action === 0) return utilsCase(prng, maxLength);
    if (action === 1) {
      const limit = testcase.mode === 'utf8' ? Math.min(2048, maxLength) : maxLength;
      testcase.message = mutateBytes(testcase.message, prng, limit);
      if (testcase.mode === 'concat') testcase.chunks = chunksFor(prng, testcase.message.length);
    } else if (action === 2) {
      if (testcase.mode === 'hex') testcase.uppercase = !testcase.uppercase;
      else if (testcase.mode === 'concat') testcase.chunks = chunksFor(prng, testcase.message.length);
      else mutateLayout(testcase, prng);
    } else {
      mutateLayout(testcase, prng);
    }
    validateCase(testcase, maxLength, phase);
    return testcase;
  }

  if (op === 'ESKDF') {
    const action = prng.int(4);
    if (action === 0) return eskdfCase(prng);
    if (action === 1) {
      testcase.protocol = prng.pick(ESKDF_PROTOCOLS);
      if (typeof testcase.accountId === 'string' && !ESKDF_STRING_ID_RE.test(testcase.protocol)) {
        testcase.accountId = prng.next() >>> 0;
      }
    } else if (action === 2) {
      const allowsStr = ESKDF_STRING_ID_RE.test(testcase.protocol);
      testcase.accountId = allowsStr && prng.bool() ? asciiString(prng, 1, 24) : (prng.next() >>> 0);
    } else {
      testcase.optMode = prng.pick(['default', 'keyLength', 'modulus']);
      delete testcase.keyLength;
      delete testcase.modulusHex;
      if (testcase.optMode === 'keyLength') testcase.keyLength = prng.pick([16, 20, 32, 48, 64, 128, 256]);
      if (testcase.optMode === 'modulus') testcase.modulusHex = prng.pick(ESKDF_MODULI);
    }
    validateCase(testcase, maxLength, phase);
    return testcase;
  }

  if (op === 'WebCrypto') {
    const action = prng.int(4);
    if (action === 0) return webcryptoCase(prng, maxLength);
    if (action === 1) {
      testcase.digest = prng.pick(WEBCRYPTO_DIGESTS);
    } else if (action === 2) {
      mutateLayout(testcase, prng);
    } else {
      const byteFields = ['message', 'key', 'password', 'salt', 'info'].filter((f) => testcase[f] instanceof Uint8Array);
      if (byteFields.length > 0) {
        const field = prng.pick(byteFields);
        const other = totalCaseBytes(testcase) - testcase[field].length;
        const min = field === 'key' && testcase.mode === 'hmac' ? 1 : 0;
        const maxField = field === 'info' && testcase.mode === 'hkdf' ? Math.min(1024, maxLength - other) : maxLength - other;
        testcase[field] = mutateBytes(testcase[field], prng, Math.max(min, maxField), min);
        if (field === 'salt' && testcase.salt.length > 0) testcase.omitSalt = false;
        if (field === 'info' && testcase.info.length > 0) testcase.omitInfo = false;
      }
    }
    validateCase(testcase, maxLength, phase);
    return testcase;
  }

  if (op === 'StatefulHash') {
    const action = prng.int(5);
    if (action === 0) return statefulHashCase(prng, maxLength);
    if (action === 1) {
      mutateLayout(testcase, prng);
    } else if (action === 2 && testcase.steps.length > 0) {
      const idx = prng.int(testcase.steps.length);
      const step = testcase.steps[idx];
      if (step.data instanceof Uint8Array) {
        const other = totalCaseBytes(testcase) - step.data.length;
        step.data = mutateBytes(step.data, prng, Math.min(512, Math.max(0, maxLength - other)));
      } else {
        step.slot = prng.int(6);
      }
    } else if (action === 3 && testcase.steps.length < 12) {
      const avail = Math.max(0, maxLength - totalCaseBytes(testcase));
      const newOp = prng.pick(STATEFUL_OPS);
      const step = { op: newOp, slot: prng.int(6) };
      if (newOp === 'update' || newOp === 'interleaveOneShot') {
        step.data = adversarialBytes(prng, boundedLength(prng, Math.min(256, avail)));
      } else if (newOp === 'xof' || newOp === 'xofInto') {
        step.len = prng.pick([0, 1, 7, 16, 32, 64, 136]);
      }
      testcase.steps.splice(prng.int(testcase.steps.length + 1), 0, step);
    } else if (testcase.steps.length > 3) {
      testcase.steps.splice(prng.int(testcase.steps.length), 1);
    } else {
      mutateLayout(testcase, prng);
    }
    validateCase(testcase, maxLength, phase);
    return testcase;
  }

  if (op === 'NegativeHash') {
    const action = prng.int(4);
    if (action === 0) testcase.kind = prng.pick(NEGATIVE_KINDS);
    else if (action === 1) testcase.targetIndex = prng.int(32);
    else if (action === 2) testcase.message = mutateBytes(testcase.message, prng, Math.min(256, maxLength));
    else mutateLayout(testcase, prng);
    validateCase(testcase, maxLength, phase);
    return testcase;
  }

  return generateCase(phase, prng, algorithms, maxLength);
}

function encodeValue(value) {
  if (value instanceof Uint8Array) return { $bytes: Buffer.from(value).toString('base64') };
  if (Array.isArray(value)) return value.map(encodeValue);
  if (value !== null && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([key, child]) => [key, encodeValue(child)]));
  }
  return value;
}

function decodeValue(value) {
  if (value !== null && typeof value === 'object' && Object.keys(value).length === 1 && typeof value.$bytes === 'string') {
    return Uint8Array.from(Buffer.from(value.$bytes, 'base64'));
  }
  if (Array.isArray(value)) return value.map(decodeValue);
  if (value !== null && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([key, child]) => [key, decodeValue(child)]));
  }
  return value;
}

export function encodeCase(testcase) {
  return `${JSON.stringify(encodeValue(testcase))}\n`;
}

export function decodeCase(serialized) {
  return decodeValue(JSON.parse(serialized));
}

function positiveInteger(value, name) {
  if (!Number.isSafeInteger(value) || value < 1) throw new Error(`${name} must be a positive integer`);
}

function nonNegativeInteger(value, name) {
  if (!Number.isSafeInteger(value) || value < 0) throw new Error(`${name} must be a non-negative integer`);
}

function validateLayoutFields(testcase) {
  if (testcase.offset !== undefined) {
    if (!Number.isSafeInteger(testcase.offset) || testcase.offset < 0 || testcase.offset > 7) {
      throw new Error('offset must be an integer in 0..7');
    }
  }
  if (testcase.asBuffer !== undefined && typeof testcase.asBuffer !== 'boolean') {
    throw new Error('asBuffer must be a boolean');
  }
  if (testcase.extraTail !== undefined) {
    if (!Number.isSafeInteger(testcase.extraTail) || testcase.extraTail < 0 || testcase.extraTail > 64) {
      throw new Error('extraTail must be an integer in 0..64');
    }
  }
}

function validateXofSplits(splits) {
  if (!Array.isArray(splits) || splits.length === 0 || splits.length > 16) {
    throw new Error('invalid xofSplits');
  }
  let sum = 0;
  for (const len of splits) {
    nonNegativeInteger(len, 'xofSplit');
    sum += len;
  }
  if (sum > 1024) throw new Error('xofSplits total exceeds limit');
}

export function validateCase(testcase, maxLength = 16384, phase) {
  if (testcase?.version !== 1 || typeof testcase.operation !== 'string') throw new Error('invalid testcase envelope');
  if (phase !== undefined && !PHASE_OPERATIONS[phase]?.includes(testcase.operation)) {
    throw new Error(`${testcase.operation} does not belong to ${phase}`);
  }
  validateLayoutFields(testcase);

  const byteFieldNames = testcase.operation === 'ESKDF'
    ? []
    : ['message', 'key', 'password', 'salt', 'info', 'personalization', 'context', 'NISTfn'];
  for (const field of byteFieldNames) {
    if (testcase[field] !== undefined && !(testcase[field] instanceof Uint8Array)) {
      throw new Error(`${field} must be bytes`);
    }
  }
  if (totalCaseBytes(testcase) > maxLength) {
    throw new Error(`testcase exceeds max length ${maxLength}`);
  }

  const op = testcase.operation;

  if (op === 'Digest') {
    if (typeof testcase.digest !== 'string' || !Array.isArray(testcase.chunks) || !(testcase.message instanceof Uint8Array)) {
      throw new Error('invalid hash testcase');
    }
    if (testcase.chunks.some((length) => !Number.isSafeInteger(length) || length < 0)) throw new Error('invalid chunks');
    if (testcase.chunks.reduce((sum, length) => sum + length, 0) !== testcase.message.length) {
      throw new Error('chunks do not cover message');
    }
    if (testcase.dkLen !== undefined) {
      positiveInteger(testcase.dkLen, 'dkLen');
      if (isBlake2s(testcase.digest) && testcase.dkLen > 32) throw new Error('invalid BLAKE2s dkLen');
      if (isBlake2b(testcase.digest) && testcase.dkLen > 64) throw new Error('invalid BLAKE2b dkLen');
      if (testcase.dkLen > 1024) throw new Error('dkLen exceeds limit');
    }
    if (testcase.key !== undefined) {
      if (isBlake2s(testcase.digest) && (testcase.key.length < 1 || testcase.key.length > 32)) throw new Error('invalid BLAKE2s key');
      if (isBlake2b(testcase.digest) && (testcase.key.length < 1 || testcase.key.length > 64)) throw new Error('invalid BLAKE2b key');
      if (testcase.digest === 'BLAKE3' && testcase.key.length !== 32) throw new Error('invalid BLAKE3 key');
    }
    if (testcase.salt !== undefined) {
      if (isBlake2s(testcase.digest) && testcase.salt.length !== 8) throw new Error('invalid BLAKE2s salt');
      if (isBlake2b(testcase.digest) && testcase.salt.length !== 16) throw new Error('invalid BLAKE2b salt');
    }
    if (testcase.personalization !== undefined) {
      if (isBlake2s(testcase.digest) && testcase.personalization.length !== 8) throw new Error('invalid BLAKE2s personalization');
      if (isBlake2b(testcase.digest) && testcase.personalization.length !== 16) throw new Error('invalid BLAKE2b personalization');
    }
    if (testcase.context !== undefined && testcase.key !== undefined) {
      throw new Error('BLAKE3 key and context are mutually exclusive');
    }
    if (testcase.xofSplits !== undefined) validateXofSplits(testcase.xofSplits);
    return testcase;
  }

  if (op === 'HMAC') {
    if (typeof testcase.digest !== 'string' || !Array.isArray(testcase.chunks) || !(testcase.message instanceof Uint8Array) || !(testcase.key instanceof Uint8Array)) {
      throw new Error('invalid hash testcase');
    }
    if (testcase.chunks.some((length) => !Number.isSafeInteger(length) || length < 0)) throw new Error('invalid chunks');
    if (testcase.chunks.reduce((sum, length) => sum + length, 0) !== testcase.message.length) {
      throw new Error('chunks do not cover message');
    }
    return testcase;
  }

  if (op === 'HKDF') {
    if (typeof testcase.digest !== 'string') throw new Error('invalid KDF digest');
    if (!(testcase.password instanceof Uint8Array)) throw new Error('password must be bytes');
    if (!testcase.omitSalt && !(testcase.salt instanceof Uint8Array)) throw new Error('salt must be bytes');
    if (!testcase.omitInfo && !(testcase.info instanceof Uint8Array)) throw new Error('info must be bytes');
    if (testcase.omitSalt !== undefined && typeof testcase.omitSalt !== 'boolean') throw new Error('omitSalt must be boolean');
    if (testcase.omitInfo !== undefined && typeof testcase.omitInfo !== 'boolean') throw new Error('omitInfo must be boolean');
    positiveInteger(testcase.keySize, 'keySize');
    if (testcase.keySize > 1024) throw new Error('keySize exceeds the fuzzing limit');
    return testcase;
  }

  if (op === 'PBKDF2') {
    if (typeof testcase.digest !== 'string') throw new Error('invalid KDF digest');
    if (!(testcase.password instanceof Uint8Array) || !(testcase.salt instanceof Uint8Array)) throw new Error('invalid PBKDF2 bytes');
    positiveInteger(testcase.keySize, 'keySize');
    if (testcase.keySize > 1024) throw new Error('keySize exceeds the fuzzing limit');
    positiveInteger(testcase.iterations, 'iterations');
    if (testcase.iterations > 32) throw new Error('PBKDF2 iterations exceed the fuzzing limit');
    if (testcase.async !== undefined && typeof testcase.async !== 'boolean') throw new Error('async must be boolean');
    return testcase;
  }

  if (op === 'Scrypt') {
    if (!(testcase.password instanceof Uint8Array) || !(testcase.salt instanceof Uint8Array)) throw new Error('invalid scrypt bytes');
    positiveInteger(testcase.keySize, 'keySize');
    if (testcase.keySize > 1024) throw new Error('keySize exceeds the fuzzing limit');
    positiveInteger(testcase.N, 'N');
    positiveInteger(testcase.r, 'r');
    positiveInteger(testcase.p, 'p');
    if ((testcase.N & (testcase.N - 1)) !== 0 || testcase.N > 16384 || testcase.r > 8 || testcase.p > 4) {
      throw new Error('invalid scrypt parameters');
    }
    if (testcase.async !== undefined && typeof testcase.async !== 'boolean') throw new Error('async must be boolean');
    return testcase;
  }

  if (op === 'Argon2') {
    if (!(testcase.password instanceof Uint8Array) || !(testcase.salt instanceof Uint8Array)) throw new Error('invalid Argon2 bytes');
    if (![0, 1, 2].includes(testcase.type)) throw new Error('invalid Argon2 type');
    positiveInteger(testcase.keySize, 'keySize');
    if (testcase.keySize > 1024) throw new Error('keySize exceeds the fuzzing limit');
    positiveInteger(testcase.p, 'p');
    positiveInteger(testcase.memory, 'memory');
    positiveInteger(testcase.iterations, 'iterations');
    if (testcase.keySize < 4) throw new Error('Argon2 keySize must be at least 4');
    if (
      testcase.p > 4 || testcase.memory < 8 * testcase.p || testcase.memory > 65536 ||
      testcase.iterations > 3 || testcase.salt.length < 8
    ) {
      throw new Error('invalid Argon2 parameters');
    }
    if (testcase.argon2Version !== undefined && ![0x10, 0x13].includes(testcase.argon2Version)) {
      throw new Error('invalid Argon2 version');
    }
    if (testcase.async !== undefined && typeof testcase.async !== 'boolean') throw new Error('async must be boolean');
    return testcase;
  }

  if (op === 'SHA3Addons') {
    if (!SHA3_ADDON_VARIANTS.includes(testcase.variant)) throw new Error(`invalid SHA3Addons variant ${testcase.variant}`);
    if (testcase.variant === 'keccakP') {
      if (!(testcase.message instanceof Uint8Array)) throw new Error('keccakP message must be bytes');
      if (!Number.isSafeInteger(testcase.rounds) || testcase.rounds < 1 || testcase.rounds > 24) throw new Error('invalid keccakP rounds');
      return testcase;
    }
    if (testcase.variant === 'keccakprg') {
      if (!(testcase.message instanceof Uint8Array) || testcase.message.length < 1) throw new Error('keccakprg entropy must be non-empty');
      if (!KECCAK_PRG_CAPACITIES.includes(testcase.capacity)) throw new Error('invalid keccakprg capacity');
      if (testcase.xofSplits !== undefined) validateXofSplits(testcase.xofSplits);
      return testcase;
    }
    if (testcase.variant.startsWith('tuplehash')) {
      if (!Array.isArray(testcase.elements) || testcase.elements.some((el) => !(el instanceof Uint8Array))) {
        throw new Error('invalid tuplehash elements');
      }
    } else {
      if (!(testcase.message instanceof Uint8Array)) throw new Error('SHA3Addons message must be bytes');
      if (!testcase.variant.startsWith('HopMAC')) {
        if (!Array.isArray(testcase.chunks) || testcase.chunks.some((l) => !Number.isSafeInteger(l) || l < 0)) {
          throw new Error('invalid SHA3Addons chunks');
        }
        if (testcase.chunks.reduce((s, l) => s + l, 0) !== testcase.message.length) {
          throw new Error('SHA3Addons chunks do not cover message');
        }
      }
    }
    if (testcase.dkLen !== undefined) {
      positiveInteger(testcase.dkLen, 'dkLen');
      if (testcase.dkLen > 1024) throw new Error('dkLen exceeds limit');
    }
    if (testcase.D !== undefined) {
      if (!Number.isSafeInteger(testcase.D) || testcase.D < 1 || testcase.D > 0x7f) throw new Error('invalid TurboSHAKE D');
    }
    if (testcase.blockLen !== undefined) {
      positiveInteger(testcase.blockLen, 'blockLen');
      if (testcase.blockLen > 1024) throw new Error('blockLen exceeds limit');
    }
    if (testcase.xofSplits !== undefined) validateXofSplits(testcase.xofSplits);
    return testcase;
  }

  if (op === 'BLAKE1') {
    if (!BLAKE1_VARIANTS.includes(testcase.variant)) throw new Error(`invalid BLAKE1 variant ${testcase.variant}`);
    if (!(testcase.message instanceof Uint8Array) || !Array.isArray(testcase.chunks)) throw new Error('invalid BLAKE1 testcase');
    if (testcase.chunks.some((l) => !Number.isSafeInteger(l) || l < 0)) throw new Error('invalid BLAKE1 chunks');
    if (testcase.chunks.reduce((s, l) => s + l, 0) !== testcase.message.length) throw new Error('BLAKE1 chunks do not cover message');
    if (testcase.salt !== undefined) {
      const expectedSalt = testcase.variant === 'blake224' || testcase.variant === 'blake256' ? 16 : 32;
      if (testcase.salt.length !== expectedSalt) throw new Error('invalid BLAKE1 salt length');
    }
    return testcase;
  }

  if (op === 'Utils') {
    if (!UTILS_MODES.includes(testcase.mode)) throw new Error(`invalid Utils mode ${testcase.mode}`);
    if (!(testcase.message instanceof Uint8Array)) throw new Error('Utils message must be bytes');
    if (testcase.mode === 'concat') {
      if (!Array.isArray(testcase.chunks) || testcase.chunks.some((l) => !Number.isSafeInteger(l) || l < 0)) {
        throw new Error('invalid Utils concat chunks');
      }
      if (testcase.chunks.reduce((s, l) => s + l, 0) !== testcase.message.length) {
        throw new Error('Utils concat chunks do not cover message');
      }
    }
    return testcase;
  }

  if (op === 'ESKDF') {
    if (typeof testcase.username !== 'string' || testcase.username.length < 8 || testcase.username.length > 255) {
      throw new Error('invalid ESKDF username');
    }
    if (typeof testcase.password !== 'string' || testcase.password.length < 8 || testcase.password.length > 255) {
      throw new Error('invalid ESKDF password');
    }
    if (typeof testcase.protocol !== 'string' || !/^[a-z0-9]{3,15}$/.test(testcase.protocol)) {
      throw new Error('invalid ESKDF protocol');
    }
    if (typeof testcase.accountId === 'string') {
      if (!ESKDF_STRING_ID_RE.test(testcase.protocol) || testcase.accountId.length < 1 || testcase.accountId.length > 255) {
        throw new Error('invalid ESKDF string accountId');
      }
    } else if (!Number.isSafeInteger(testcase.accountId) || testcase.accountId < 0 || testcase.accountId > 0xffffffff) {
      throw new Error('invalid ESKDF numeric accountId');
    }
    if (!['default', 'keyLength', 'modulus'].includes(testcase.optMode)) throw new Error('invalid ESKDF optMode');
    if (testcase.optMode === 'keyLength') {
      positiveInteger(testcase.keyLength, 'keyLength');
      if (testcase.keyLength < 16 || testcase.keyLength > 1024) throw new Error('invalid ESKDF keyLength');
    }
    if (testcase.optMode === 'modulus') {
      if (typeof testcase.modulusHex !== 'string' || !/^[0-9a-f]{16,128}$/i.test(testcase.modulusHex)) {
        throw new Error('invalid ESKDF modulusHex');
      }
    }
    return testcase;
  }

  if (op === 'WebCrypto') {
    if (!WEBCRYPTO_MODES.includes(testcase.mode)) throw new Error(`invalid WebCrypto mode ${testcase.mode}`);
    if (!WEBCRYPTO_DIGESTS.includes(testcase.digest)) throw new Error(`invalid WebCrypto digest ${testcase.digest}`);
    if (testcase.mode === 'digest' && !(testcase.message instanceof Uint8Array)) throw new Error('invalid WebCrypto digest');
    if (testcase.mode === 'hmac') {
      if (!(testcase.message instanceof Uint8Array) || !(testcase.key instanceof Uint8Array) || testcase.key.length < 1) {
        throw new Error('invalid WebCrypto hmac');
      }
    }
    if (testcase.mode === 'hkdf') {
      if (!(testcase.password instanceof Uint8Array)) throw new Error('invalid WebCrypto hkdf');
      if (testcase.info instanceof Uint8Array && testcase.info.length > 1024) throw new Error('WebCrypto HKDF info exceeds 1024 bytes');
      positiveInteger(testcase.keySize, 'keySize');
      if (testcase.keySize > 1024) throw new Error('keySize exceeds limit');
    }
    if (testcase.mode === 'pbkdf2') {
      if (!(testcase.password instanceof Uint8Array) || !(testcase.salt instanceof Uint8Array)) throw new Error('invalid WebCrypto pbkdf2');
      positiveInteger(testcase.iterations, 'iterations');
      if (testcase.iterations > 32) throw new Error('iterations exceed limit');
      positiveInteger(testcase.keySize, 'keySize');
      if (testcase.keySize > 1024) throw new Error('keySize exceeds limit');
    }
    return testcase;
  }

  if (op === 'StatefulHash') {
    if (!STATEFUL_ALGORITHMS.includes(testcase.algorithm)) throw new Error(`invalid StatefulHash algorithm ${testcase.algorithm}`);
    if (!Array.isArray(testcase.steps) || testcase.steps.length < 1 || testcase.steps.length > 16) {
      throw new Error('invalid StatefulHash steps');
    }
    for (const step of testcase.steps) {
      if (!STATEFUL_OPS.includes(step?.op)) throw new Error(`invalid StatefulHash step op ${step?.op}`);
      nonNegativeInteger(step.slot, 'step.slot');
      if (step.data !== undefined && !(step.data instanceof Uint8Array)) throw new Error('step.data must be bytes');
      if (step.len !== undefined) {
        nonNegativeInteger(step.len, 'step.len');
        if (step.len > 512) throw new Error('step.len exceeds limit');
      }
    }
    if (testcase.dkLen !== undefined) {
      positiveInteger(testcase.dkLen, 'dkLen');
      if (testcase.dkLen > 512) throw new Error('dkLen exceeds limit');
    }
    return testcase;
  }

  if (op === 'NegativeHash') {
    if (!NEGATIVE_KINDS.includes(testcase.kind)) throw new Error(`invalid NegativeHash kind ${testcase.kind}`);
    nonNegativeInteger(testcase.targetIndex, 'targetIndex');
    if (!(testcase.message instanceof Uint8Array)) throw new Error('NegativeHash message must be bytes');
    return testcase;
  }

  throw new Error(`unknown operation ${op}`);
}

export function seedCases(phase, prng, algorithms, maxLength) {
  if (phase === 'digest') {
    const cases = algorithms.map((digest, index) => {
      const testcase = digestCase(prng, algorithms, maxLength, digest);
      const boundaryLength = LENGTHS[index % LENGTHS.length];
      const otherBytes = totalCaseBytes(testcase) - testcase.message.length;
      const msgLen = Math.min(Math.max(0, maxLength - otherBytes), boundaryLength);
      testcase.message = adversarialBytes(prng, msgLen);
      testcase.chunks = chunksFor(prng, msgLen);
      return testcase;
    });
    // Seed large BLAKE3 tree-hash cases (multi-level Merkle merges past 4096/8192/16384B)
    for (const targetLen of [4097, 8193, 16384]) {
      const len = Math.min(maxLength, targetLen);
      const msg = adversarialBytes(prng, len);
      cases.push({
        version: 1,
        operation: 'Digest',
        digest: 'BLAKE3',
        message: msg,
        chunks: chunksFor(prng, len),
        dkLen: 64,
        xofSplits: [0, 17, 64, 136],
        offset: targetLen & 7,
        asBuffer: targetLen === 8193,
        extraTail: 7,
      });
    }
    return cases;
  }
  if (phase === 'addons') {
    const cases = [];
    for (const variant of SHA3_ADDON_VARIANTS) {
      cases.push(sha3AddonsCase(prng, maxLength, variant));
    }
    // Ensure KangarooTwelve multi-chunk (>8192B when maxLength allows) is seeded
    for (const kt of ['kt128', 'kt256']) {
      const len = Math.min(maxLength, 8200);
      const msg = adversarialBytes(prng, len);
      cases.push({
        version: 1,
        operation: 'SHA3Addons',
        variant: kt,
        message: msg,
        chunks: chunksFor(prng, len),
        dkLen: 64,
        xofSplits: [0, 32, 64],
        offset: 3,
        asBuffer: false,
        extraTail: 7,
      });
    }
    for (const variant of BLAKE1_VARIANTS) {
      cases.push(blake1Case(prng, maxLength, variant));
    }
    for (const mode of UTILS_MODES) {
      cases.push(utilsCase(prng, maxLength, mode));
    }
    // Seed hex batch boundary lengths 4095/4096/4097 clamped to maxLength
    for (const boundary of [4095, 4096, 4097]) {
      const len = Math.min(maxLength, boundary);
      cases.push({
        version: 1,
        operation: 'Utils',
        mode: 'hex',
        message: adversarialBytes(prng, len),
        uppercase: true,
        offset: boundary & 7,
        asBuffer: boundary === 4096,
      });
    }
    // Single ESKDF seed to keep bootstrap fast (~1.3s) while guaranteeing ESKDF coverage
    cases.push({
      version: 1,
      operation: 'ESKDF',
      username: 'example-university',
      password: 'beginning-new-example',
      protocol: 'aes',
      accountId: 0,
      optMode: 'default',
    });
    for (const mode of WEBCRYPTO_MODES) {
      cases.push(webcryptoCase(prng, maxLength, mode, 'SHA256'));
    }
    return cases;
  }
  if (phase === 'kdfs') {
    const cases = [];
    for (const digest of algorithms) {
      cases.push(hmacCase(prng, algorithms, maxLength, digest));
      cases.push(hkdfCase(prng, algorithms, maxLength, digest));
      cases.push(pbkdf2Case(prng, algorithms, maxLength, digest));
    }
    // Explicit HKDF omitted salt & info seed + async PBKDF2 seed
    cases.push({ ...hkdfCase(prng, algorithms, maxLength, 'SHA256'), omitSalt: true, salt: new Uint8Array(0), omitInfo: true, info: new Uint8Array(0) });
    cases.push({ ...pbkdf2Case(prng, algorithms, maxLength, 'SHA256'), async: true });
    for (let p = 1; p <= 4; p++) {
      cases.push({ ...scryptCase(prng, maxLength), p, async: p === 1 });
    }
    return cases;
  }
  if (phase === 'argon2') {
    const cases = [];
    for (let type = 0; type < 3; type++) {
      for (let p = 1; p <= 4; p++) {
        const testcase = argon2Case(prng, maxLength);
        testcase.type = type;
        testcase.p = p;
        testcase.memory = Math.max(testcase.memory, 8 * p);
        testcase.argon2Version = p === 2 ? 0x10 : 0x13;
        testcase.async = p === 1;
        cases.push(testcase);
      }
    }
    return cases;
  }
  if (phase === 'stateful') {
    const cases = [];
    for (const algorithm of ['SHA256', 'SHA3-256', 'SHAKE128', 'BLAKE2B512', 'BLAKE3', 'blake256', 'cshake128', 'kt128', 'kmac128xof', 'tuplehash128', 'parallelhash128']) {
      cases.push(statefulHashCase(prng, maxLength, algorithm));
    }
    // Deterministic ResettableKeccak reuse seed: absorb -> reset -> absorb -> xof -> reset -> digest.
    cases.push({
      version: 1,
      operation: 'StatefulHash',
      algorithm: 'SHAKE128',
      offset: 1,
      asBuffer: false,
      extraTail: 0,
      steps: [
        { op: 'update', slot: 0, data: Uint8Array.from({ length: 65 }, (_, i) => (i * 13 + 7) & 0xff) },
        { op: 'reset', slot: 0 },
        { op: 'update', slot: 0, data: Uint8Array.from({ length: 34 }, (_, i) => (i * 29 + 3) & 0xff) },
        { op: 'xof', slot: 0, len: 64 },
        { op: 'reset', slot: 0 },
        { op: 'update', slot: 0, data: Uint8Array.from({ length: 19 }, (_, i) => (i * 5 + 1) & 0xff) },
        { op: 'digest', slot: 0 },
      ],
    });
    for (const kind of NEGATIVE_KINDS) {
      cases.push(negativeHashCase(prng, maxLength, kind));
    }
    return cases;
  }
  throw new Error(`unknown phase ${phase}`);
}

function lengthBucket(length) {
  if (length === 0) return '0';
  return `${2 ** Math.floor(Math.log2(length))}-${2 ** (Math.floor(Math.log2(length)) + 1) - 1}`;
}

export function caseFeatures(testcase, target) {
  const features = [`op:${testcase.operation}`];
  const sub = testcase.digest ?? testcase.variant ?? testcase.mode ?? testcase.algorithm ?? testcase.kind ?? testcase.protocol;
  if (testcase.digest !== undefined) features.push(`digest:${testcase.operation}:${testcase.digest}`);
  const scope = sub === undefined ? testcase.operation : `${testcase.operation}:${sub}`;
  if (sub !== undefined && testcase.digest === undefined) features.push(`sub:${scope}`);

  for (const field of ['message', 'key', 'password', 'salt', 'info', 'personalization', 'context']) {
    const bytes = testcase[field];
    if (!(bytes instanceof Uint8Array)) continue;
    features.push(`${scope}:${field}:len:${lengthBucket(bytes.length)}`);
    if (bytes.length > 0 && bytes.every((byte) => byte === 0)) features.push(`${scope}:${field}:all-zero`);
    if (bytes.length > 0 && bytes.every((byte) => byte === 0xff)) features.push(`${scope}:${field}:all-ff`);
  }
  if (testcase.offset !== undefined) features.push(`${scope}:offset:${testcase.offset & 3}`);
  if (testcase.asBuffer) features.push(`${scope}:asBuffer`);
  if (testcase.extraTail) features.push(`${scope}:extraTail:${testcase.extraTail}`);
  if (testcase.dkLen !== undefined) features.push(`${scope}:dkLen:${lengthBucket(testcase.dkLen)}`);
  if (testcase.xofSplits !== undefined) features.push(`${scope}:xof:${testcase.xofSplits.length}`);
  if (testcase.omitSalt) features.push(`${scope}:omitSalt`);
  if (testcase.omitInfo) features.push(`${scope}:omitInfo`);
  if (testcase.async) features.push(`${scope}:async`);
  if (testcase.argon2Version !== undefined) features.push(`${scope}:v:${testcase.argon2Version.toString(16)}`);
  if (testcase.D !== undefined) features.push(`${scope}:D:${testcase.D === 0x1f ? 'default' : 'custom'}`);
  if (testcase.blockLen !== undefined) features.push(`${scope}:blockLen:${testcase.blockLen}`);
  if (testcase.rounds !== undefined) features.push(`${scope}:rounds:${testcase.rounds}`);
  if (testcase.capacity !== undefined) features.push(`${scope}:cap:${testcase.capacity}`);

  if (testcase.chunks !== undefined && (testcase.operation === 'Digest' || testcase.operation === 'HMAC')) {
    features.push(`${scope}:chunks:${lengthBucket(testcase.chunks.length)}`);
    if (testcase.chunks.includes(0)) features.push(`${scope}:empty-chunk`);
    const { blockLen } = target.hashInfo(testcase.digest, testcase.operation === 'HMAC');
    if (testcase.message.length % blockLen === 0) features.push(`${scope}:block:exact`);
    if (testcase.message.length % blockLen === 1) features.push(`${scope}:block:plus-one`);
    if (testcase.message.length % blockLen === blockLen - 1) features.push(`${scope}:block:minus-one`);
  }
  for (const field of ['keySize', 'iterations', 'N', 'r', 'p', 'memory', 'type', 'optMode']) {
    if (testcase[field] !== undefined) features.push(`${scope}:${field}:${testcase[field]}`);
  }
  if (testcase.operation === 'Scrypt') features.push(`Scrypt:params:${testcase.N}:${testcase.r}:${testcase.p}`);
  if (testcase.operation === 'Argon2') {
    features.push(`Argon2:params:${testcase.type}:${testcase.p}:${lengthBucket(testcase.memory)}:${testcase.iterations}`);
  }
  if (testcase.operation === 'StatefulHash' && Array.isArray(testcase.steps)) {
    for (const step of testcase.steps) features.push(`StatefulHash:${testcase.algorithm}:step:${step.op}`);
  }
  return features;
}
