import { hkdfSync, pbkdf2Sync, scryptSync } from 'node:crypto';
import {
  argon2Oracle,
  digestOracle,
  hkdfOracle,
  hmacOracle,
  pbkdf2Oracle,
  scryptOracle,
} from './oracle.mjs';

function asBuffer(value) {
  return Buffer.from(value.buffer, value.byteOffset, value.byteLength);
}

function assertEqual(actual, expected, label, testcase) {
  if (expected === undefined) return;
  if (!asBuffer(actual).equals(asBuffer(expected))) {
    const error = new Error(`${label} mismatch for ${testcase.operation}${testcase.digest ? `/${testcase.digest}` : ''}`);
    error.actual = asBuffer(actual).toString('hex');
    error.expected = asBuffer(expected).toString('hex');
    throw error;
  }
}

function targetHmac(target, digest, key, message) {
  return target.hmac({
    operation: 'HMAC',
    digest,
    key,
    message,
    chunks: [message.length],
  }).direct;
}

function manualHkdf(target, testcase) {
  const outputLength = target.hashInfo(testcase.digest, true).outputLen;
  const effectiveSalt = testcase.omitSalt ? new Uint8Array(outputLength) : testcase.salt;
  const effectiveInfo = testcase.omitInfo ? new Uint8Array(0) : testcase.info;
  const extracted = targetHmac(target, testcase.digest, effectiveSalt, testcase.password);
  const result = new Uint8Array(testcase.keySize);
  let previous = new Uint8Array();
  let offset = 0;
  for (let counter = 1; offset < result.length; counter++) {
    const input = new Uint8Array(previous.length + effectiveInfo.length + 1);
    input.set(previous);
    input.set(effectiveInfo, previous.length);
    input[input.length - 1] = counter;
    previous = targetHmac(target, testcase.digest, extracted, input);
    const length = Math.min(outputLength, result.length - offset);
    result.set(previous.subarray(0, length), offset);
    offset += length;
  }
  return result;
}

function manualPbkdf2(target, testcase) {
  const hmacLength = target.hashInfo(testcase.digest, true).outputLen;
  const result = new Uint8Array(testcase.keySize);
  const blockInput = new Uint8Array(testcase.salt.length + 4);
  blockInput.set(testcase.salt);
  let offset = 0;
  for (let block = 1; offset < result.length; block++) {
    new DataView(blockInput.buffer).setUint32(testcase.salt.length, block, false);
    let u = targetHmac(target, testcase.digest, testcase.password, blockInput);
    const accumulator = Uint8Array.from(u);
    for (let iteration = 1; iteration < testcase.iterations; iteration++) {
      u = targetHmac(target, testcase.digest, testcase.password, u);
      for (let index = 0; index < accumulator.length; index++) accumulator[index] ^= u[index];
    }
    const length = Math.min(hmacLength, result.length - offset);
    result.set(accumulator.subarray(0, length), offset);
    offset += length;
  }
  return result;
}

function eskdfOracle(testcase) {
  const scr = scryptSync(`${testcase.password}\x01`, `${testcase.username}\x01`, 32, {
    N: 2 ** 19,
    r: 8,
    p: 1,
    maxmem: 1024 * 1024 * 1024,
  });
  const pbk = pbkdf2Sync(`${testcase.password}\x02`, `${testcase.username}\x02`, 2 ** 17, 32, 'sha256');
  const seed = Uint8Array.from(scr, (byte, index) => byte ^ pbk[index]);
  let salt;
  if (typeof testcase.accountId === 'string') {
    salt = Buffer.from(testcase.accountId, 'utf8');
  } else {
    salt = Buffer.alloc(4);
    salt.writeUInt32BE(testcase.accountId, 0);
  }
  const info = Buffer.from(testcase.protocol, 'utf8');
  if (testcase.optMode === 'modulus') {
    const modulus = BigInt(`0x${testcase.modulusHex}`);
    const byteLen = Math.ceil(modulus.toString(2).length / 8);
    const key = Buffer.from(hkdfSync('sha256', seed, salt, info, byteLen + 8));
    const num = BigInt(`0x${key.toString('hex')}`);
    const reduced = (num % (modulus - 1n)) + 1n;
    return Buffer.from(reduced.toString(16).padStart(byteLen * 2, '0'), 'hex');
  }
  const keyLength = testcase.optMode === 'keyLength' ? testcase.keyLength : 32;
  return Buffer.from(hkdfSync('sha256', seed, salt, info, keyLength));
}

function webcryptoOracle(testcase) {
  if (testcase.mode === 'digest') return digestOracle({ digest: testcase.digest, message: testcase.message });
  if (testcase.mode === 'hmac') return hmacOracle({ digest: testcase.digest, key: testcase.key, message: testcase.message });
  if (testcase.mode === 'hkdf') {
    return hkdfOracle({
      digest: testcase.digest,
      password: testcase.password,
      salt: testcase.omitSalt ? new Uint8Array(0) : testcase.salt,
      info: testcase.omitInfo ? new Uint8Array(0) : testcase.info,
      keySize: testcase.keySize,
    });
  }
  if (testcase.mode === 'pbkdf2') {
    return pbkdf2Oracle({
      digest: testcase.digest,
      password: testcase.password,
      salt: testcase.salt,
      iterations: testcase.iterations,
      keySize: testcase.keySize,
    });
  }
  return undefined;
}

function finishMaybeAsync(result, verify) {
  if (result !== null && (typeof result === 'object' || typeof result === 'function') && typeof result.then === 'function') {
    return result.then((resolved) => {
      verify(resolved);
      return resolved;
    });
  }
  verify(result);
  return result;
}

export function executeCase(target, testcase) {
  if (testcase.operation === 'Digest') {
    const { direct, streaming } = target.digest(testcase);
    assertEqual(direct, streaming, 'one-shot/streaming digest', testcase);
    assertEqual(direct, digestOracle(testcase), 'Node digest oracle', testcase);
    return direct;
  }
  if (testcase.operation === 'HMAC') {
    const { direct, streaming } = target.hmac(testcase);
    assertEqual(direct, streaming, 'one-shot/streaming HMAC', testcase);
    assertEqual(direct, hmacOracle(testcase), 'Node HMAC oracle', testcase);
    return direct;
  }
  if (testcase.operation === 'HKDF') {
    const result = target.hkdf(testcase);
    const effective = {
      ...testcase,
      salt: testcase.omitSalt ? new Uint8Array(0) : testcase.salt,
      info: testcase.omitInfo ? new Uint8Array(0) : testcase.info,
    };
    const oracle = hkdfOracle(effective) ?? manualHkdf(target, testcase);
    assertEqual(result, oracle, 'HKDF oracle', testcase);
    return result;
  }
  if (testcase.operation === 'PBKDF2') {
    const result = target.pbkdf2(testcase);
    return finishMaybeAsync(result, (resolved) => {
      const oracle = pbkdf2Oracle(testcase) ?? manualPbkdf2(target, testcase);
      assertEqual(resolved, oracle, 'PBKDF2 oracle', testcase);
    });
  }
  if (testcase.operation === 'Scrypt') {
    const result = target.scrypt(testcase);
    return finishMaybeAsync(result, (resolved) => {
      assertEqual(resolved, scryptOracle(testcase), 'Node scrypt oracle', testcase);
    });
  }
  if (testcase.operation === 'Argon2') {
    const result = target.argon2(testcase);
    return finishMaybeAsync(result, (resolved) => {
      // testcase.version is the envelope version (1); pass Argon2 algorithm version explicitly.
      const oracle = argon2Oracle({ ...testcase, version: testcase.argon2Version ?? 0x13 });
      assertEqual(resolved, oracle, 'Node Argon2 oracle', testcase);
    });
  }
  if (testcase.operation === 'SHA3Addons') {
    return target.sha3Addons(testcase);
  }
  if (testcase.operation === 'BLAKE1') {
    return target.blake1(testcase);
  }
  if (testcase.operation === 'Utils') {
    return target.utils(testcase);
  }
  if (testcase.operation === 'ESKDF') {
    return target.eskdf(testcase).then((resolved) => {
      assertEqual(resolved, eskdfOracle(testcase), 'Node ESKDF oracle', testcase);
      return resolved;
    });
  }
  if (testcase.operation === 'WebCrypto') {
    return target.webcrypto(testcase).then((resolved) => {
      assertEqual(resolved, webcryptoOracle(testcase), 'Node WebCrypto oracle', testcase);
      return resolved;
    });
  }
  if (testcase.operation === 'StatefulHash') {
    return target.statefulHash(testcase);
  }
  if (testcase.operation === 'NegativeHash') {
    return target.negativeHash(testcase);
  }
  throw new Error(`unknown operation ${testcase.operation}`);
}
