import {
  argon2Sync,
  createHash,
  createHmac,
  hkdfSync,
  pbkdf2Sync,
  scryptSync,
} from 'node:crypto';
import sodium from 'libsodium-wrappers-sumo';

const nodeHashes = new Map([
  ['MD5', 'md5'],
  ['SHA1', 'sha1'],
  ['SHA224', 'sha224'],
  ['SHA256', 'sha256'],
  ['SHA384', 'sha384'],
  ['SHA512', 'sha512'],
  ['SHA512-224', 'sha512-224'],
  ['SHA512-256', 'sha512-256'],
  ['RIPEMD160', 'ripemd160'],
  ['BLAKE2S256', 'blake2s256'],
  ['BLAKE2B512', 'blake2b512'],
  ['SHA3-224', 'sha3-224'],
  ['SHA3-256', 'sha3-256'],
  ['SHA3-384', 'sha3-384'],
  ['SHA3-512', 'sha3-512'],
  ['KECCAK-224', 'keccak-224'],
  ['KECCAK-256', 'keccak-256'],
  ['KECCAK-384', 'keccak-384'],
  ['KECCAK-512', 'keccak-512'],
  ['SHAKE128', 'shake128'],
  ['SHAKE256', 'shake256'],
  ['SHAKE128-32', 'shake128'],
  ['SHAKE256-64', 'shake256'],
  ['SHAKE256-114', 'shake256'],
]);

let sodiumReady = false;
let keccakDigestSupported;
let keccakHmacSupported;

function supportsNodeDigest(name) {
  try {
    createHash(name).update(Buffer.alloc(0)).digest();
    return true;
  } catch {
    return false;
  }
}

function supportsNodeHmac(name) {
  try {
    createHmac(name, Buffer.alloc(1)).update(Buffer.alloc(0)).digest();
    return true;
  } catch {
    return false;
  }
}

export async function initHashOracles() {
  if (!sodiumReady) {
    await sodium.ready;
    const fn = sodium.libsodium?._crypto_generichash_blake2b_salt_personal;
    if (typeof fn !== 'function' || !Function.prototype.toString.call(fn).includes('[native code]')) {
      throw new Error('libsodium WebAssembly BLAKE2b backend is unavailable');
    }
    sodiumReady = true;
  }
  if (keccakDigestSupported === undefined) keccakDigestSupported = supportsNodeDigest('keccak-256');
  if (keccakHmacSupported === undefined) keccakHmacSupported = supportsNodeHmac('keccak-256');
}

export function blake2bOracle(message, { dkLen = 64, key, salt, personalization } = {}) {
  if (!sodiumReady) return undefined;
  if (dkLen < 1 || dkLen > 64) return undefined;
  const raw = sodium.libsodium;
  const outPtr = raw._malloc(dkLen);
  const inPtr = raw._malloc(Math.max(1, message.length));
  const keyLen = key ? key.length : 0;
  const keyPtr = keyLen > 0 ? raw._malloc(keyLen) : 0;
  const saltPtr = salt !== undefined ? raw._malloc(16) : 0;
  const persPtr = personalization !== undefined ? raw._malloc(16) : 0;
  if (!outPtr || !inPtr || (keyLen > 0 && !keyPtr) || (salt !== undefined && !saltPtr) || (personalization !== undefined && !persPtr)) {
    if (outPtr) raw._free(outPtr);
    if (inPtr) raw._free(inPtr);
    if (keyPtr) raw._free(keyPtr);
    if (saltPtr) raw._free(saltPtr);
    if (persPtr) raw._free(persPtr);
    throw new Error('libsodium BLAKE2b allocation failed');
  }
  try {
    if (message.length > 0) raw.HEAPU8.set(message, inPtr);
    if (keyPtr) raw.HEAPU8.set(key, keyPtr);
    if (saltPtr) {
      raw.HEAPU8.fill(0, saltPtr, saltPtr + 16);
      raw.HEAPU8.set(salt, saltPtr);
    }
    if (persPtr) {
      raw.HEAPU8.fill(0, persPtr, persPtr + 16);
      raw.HEAPU8.set(personalization, persPtr);
    }
    const status = raw._crypto_generichash_blake2b_salt_personal(
      outPtr, dkLen, inPtr, message.length, 0, keyPtr, keyLen, saltPtr, persPtr,
    );
    if (status !== 0) throw new Error(`libsodium BLAKE2b failed (${status})`);
    return Uint8Array.from(raw.HEAPU8.subarray(outPtr, outPtr + dkLen));
  } finally {
    raw.HEAPU8.fill(0, outPtr, outPtr + dkLen);
    raw._free(outPtr);
    raw._free(inPtr);
    if (keyPtr) {
      raw.HEAPU8.fill(0, keyPtr, keyPtr + keyLen);
      raw._free(keyPtr);
    }
    if (saltPtr) raw._free(saltPtr);
    if (persPtr) raw._free(persPtr);
  }
}

function defaultShakeLength(digest) {
  if (digest === 'SHAKE128') return 16;
  if (digest === 'SHAKE128-32' || digest === 'SHAKE256') return 32;
  if (digest === 'SHAKE256-64') return 64;
  if (digest === 'SHAKE256-114') return 114;
  return undefined;
}

function blake2bDefaultLength(digest) {
  if (digest === 'BLAKE2B128') return 16;
  if (digest === 'BLAKE2B160') return 20;
  if (digest === 'BLAKE2B256') return 32;
  if (digest === 'BLAKE2B384') return 48;
  if (digest === 'BLAKE2B512') return 64;
  return undefined;
}

export function digestOracle(testcase) {
  const b2bLen = blake2bDefaultLength(testcase.digest);
  if (b2bLen !== undefined) {
    const dkLen = testcase.dkLen ?? b2bLen;
    if (testcase.key || testcase.salt || testcase.personalization || dkLen !== 64) {
      return blake2bOracle(testcase.message, {
        dkLen,
        key: testcase.key,
        salt: testcase.salt,
        personalization: testcase.personalization,
      });
    }
    return createHash('blake2b512').update(testcase.message).digest();
  }
  if (testcase.digest.startsWith('BLAKE2S')) {
    if (testcase.digest !== 'BLAKE2S256' || testcase.dkLen !== undefined || testcase.key || testcase.salt || testcase.personalization) {
      return undefined;
    }
    return createHash('blake2s256').update(testcase.message).digest();
  }
  const name = nodeHashes.get(testcase.digest);
  if (name === undefined) return undefined;
  if (name.startsWith('keccak-') && !keccakDigestSupported) return undefined;
  const outputLength = testcase.dkLen ?? defaultShakeLength(testcase.digest);
  const options = outputLength === undefined ? undefined : { outputLength };
  return createHash(name, options).update(testcase.message).digest();
}

export function hmacOracle(testcase) {
  const name = nodeHashes.get(testcase.digest);
  if (name === undefined || testcase.digest.startsWith('SHAKE')) return undefined;
  if (name.startsWith('keccak-') && !keccakHmacSupported) return undefined;
  return createHmac(name, testcase.key).update(testcase.message).digest();
}

export function hkdfOracle(testcase) {
  const name = nodeHashes.get(testcase.digest);
  if (name === undefined || testcase.digest.startsWith('SHAKE') || testcase.info.length > 1024) return undefined;
  if (name.startsWith('keccak-') && !keccakHmacSupported) return undefined;
  return Buffer.from(hkdfSync(name, testcase.password, testcase.salt, testcase.info, testcase.keySize));
}

export function pbkdf2Oracle(testcase) {
  const name = nodeHashes.get(testcase.digest);
  if (name === undefined || testcase.digest.startsWith('SHAKE')) return undefined;
  if (name.startsWith('keccak-') && !keccakHmacSupported) return undefined;
  return pbkdf2Sync(testcase.password, testcase.salt, testcase.iterations, testcase.keySize, name);
}

export function scryptOracle(testcase) {
  return scryptSync(testcase.password, testcase.salt, testcase.keySize, {
    N: testcase.N,
    r: testcase.r,
    p: testcase.p,
    maxmem: 512 * 1024 * 1024,
  });
}

export function argon2Oracle(testcase) {
  const argon2Version = testcase.argon2Version ?? (testcase.version === 0x10 || testcase.version === 0x13 ? testcase.version : 0x13);
  if (argon2Version !== 0x13) return undefined;
  const options = {
    message: testcase.password,
    nonce: testcase.salt,
    parallelism: testcase.p,
    tagLength: testcase.keySize,
    memory: testcase.memory,
    passes: testcase.iterations,
  };
  if (testcase.key !== undefined && testcase.key.length > 0) options.secret = testcase.key;
  if (testcase.personalization !== undefined && testcase.personalization.length > 0) {
    options.associatedData = testcase.personalization;
  }
  return argon2Sync(['argon2d', 'argon2i', 'argon2id'][testcase.type], options);
}
