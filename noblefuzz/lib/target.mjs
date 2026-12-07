import {
  allocGuardedOutput,
  assertGuardedOutputIntact,
  assertOwnedOutput,
  assertUnmodified,
  wrapBytes,
} from './layout.mjs';
import { initHashOracles } from './oracle.mjs';
import { packageImporter } from './package-importer.mjs';

function configuredHash(hash, options) {
  const configured = (message, extraOpts) => hash(message, extraOpts ? { ...options, ...extraOpts } : options);
  const instance = hash.create(options);
  configured.outputLen = instance.outputLen;
  configured.blockLen = instance.blockLen;
  configured.canXOF = Boolean(instance.canXOF);
  configured.create = (extraOpts) => hash.create(extraOpts ? { ...options, ...extraOpts } : options);
  return configured;
}

function asBuffer(value) {
  return Buffer.from(value.buffer, value.byteOffset, value.byteLength);
}

function assertBytesEqual(actual, expected, label) {
  if (!asBuffer(actual).equals(asBuffer(expected))) {
    const error = new Error(`${label} mismatch`);
    error.actual = asBuffer(actual).toString('hex');
    error.expected = asBuffer(expected).toString('hex');
    throw error;
  }
}

function assertThrows(fn, label, ErrorClass) {
  let threw = false;
  try {
    fn();
  } catch (error) {
    threw = true;
    if (ErrorClass !== undefined && !(error instanceof ErrorClass)) {
      throw new Error(`${label} threw ${error?.name ?? typeof error}, expected ${ErrorClass.name}`);
    }
  }
  if (!threw) throw new Error(`${label} did not throw`);
}

function joinParts(message, cuts) {
  const parts = [];
  let offset = 0;
  for (const length of cuts) {
    parts.push(message.subarray(offset, offset + length));
    offset += length;
  }
  if (offset !== message.length) throw new Error('chunk lengths do not cover the message');
  return parts;
}

function concatUint8(arrays) {
  let total = 0;
  for (const arr of arrays) total += arr.length;
  const out = new Uint8Array(total);
  let pos = 0;
  for (const arr of arrays) {
    out.set(arr, pos);
    pos += arr.length;
  }
  return out;
}

function knownAnswer(actual, expectedHex, label) {
  const expected = Buffer.from(expectedHex, 'hex');
  if (!asBuffer(actual).equals(expected)) throw new Error(`${label} known-answer mismatch`);
}

function buildUtf8FromBytes(bytes) {
  const palette = ['a', 'Z', '0', ' ', '-', '_', 'é', 'ñ', 'ü', 'Ω', 'Ж', '€', '中', '日', '😀', '🔑'];
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if (b < 0x60) out += String.fromCharCode(0x20 + b);
    else out += palette[b & 0x0f];
  }
  return out;
}

function verifyHashLifecycle({
  createInstance,
  oneShot,
  oneShotXof,
  parts,
  msgView,
  expected,
  inputViews,
  offset,
  asBufferFlag,
  extraTail,
  requireAlignedOut,
  xofSplits,
  isTuple = false,
  label,
}) {
  // 1. Streaming + mid-absorb clone / _cloneInto + interleaved one-shot
  const streaming = createInstance();
  const mid = Math.floor(parts.length / 2);
  let cloned;
  let clonedInto;
  for (let i = 0; i < parts.length; i++) {
    if (i === mid) {
      cloned = streaming.clone();
      if (typeof streaming._cloneInto === 'function') {
        clonedInto = streaming._cloneInto(createInstance());
      }
      // Interleave a one-shot call mid-stream to detect shared module scratch corruption.
      const interleaved = oneShot();
      assertBytesEqual(interleaved, expected, `${label} interleaved one-shot`);
    }
    streaming.update(parts[i]);
    if (cloned !== undefined) cloned.update(parts[i]);
    if (clonedInto !== undefined) clonedInto.update(parts[i]);
  }
  if (cloned === undefined) {
    cloned = streaming.clone();
    if (typeof streaming._cloneInto === 'function') {
      clonedInto = streaming._cloneInto(createInstance());
    }
  }
  const streamingOut = streaming.digest();
  assertOwnedOutput(streamingOut, inputViews, `${label} streaming digest`);
  assertBytesEqual(streamingOut, expected, `${label} streaming`);
  const clonedOut = cloned.digest();
  assertBytesEqual(clonedOut, expected, `${label} mid-absorb clone`);
  if (clonedInto !== undefined) {
    const clonedIntoOut = clonedInto.digest();
    assertBytesEqual(clonedIntoOut, expected, `${label} mid-absorb _cloneInto`);
  }
  // Post-digest throws
  assertThrows(() => streaming.update(new Uint8Array(1)), `${label} update after digest`);
  assertThrows(() => streaming.digest(), `${label} double digest`);

  // 2. digestInto with guarded output (and BLAKE2 alignment check)
  const intoInst = createInstance();
  if (isTuple) {
    for (const part of parts) intoInst.update(part);
  } else {
    intoInst.update(msgView);
  }
  const guarded = allocGuardedOutput(expected.length, offset, extraTail, asBufferFlag);
  if (requireAlignedOut && (offset & 3) !== 0) {
    assertThrows(() => intoInst.digestInto(guarded.view), `${label} unaligned digestInto`, RangeError);
    assertGuardedOutputIntact(guarded, `${label} failed unaligned digestInto`);
    const alignedInst = createInstance();
    if (isTuple) {
      for (const part of parts) alignedInst.update(part);
    } else {
      alignedInst.update(msgView);
    }
    const aligned = allocGuardedOutput(expected.length, 0, extraTail, asBufferFlag);
    alignedInst.digestInto(aligned.view);
    assertBytesEqual(aligned.view.subarray(0, expected.length), expected, `${label} aligned digestInto`);
    assertGuardedOutputIntact(aligned, `${label} aligned digestInto`);
  } else {
    intoInst.digestInto(guarded.view);
    assertBytesEqual(guarded.view.subarray(0, expected.length), expected, `${label} digestInto`);
    assertGuardedOutputIntact(guarded, `${label} digestInto`);
  }

  // 3. destroy() + post-destroy throws
  const dead = createInstance();
  if (parts.length > 0) dead.update(parts[0]);
  dead.destroy();
  assertThrows(() => dead.update(new Uint8Array(1)), `${label} update after destroy`);
  assertThrows(() => dead.digest(), `${label} digest after destroy`);

  // 4. XOF lifecycle + mid-squeeze clone + ResettableKeccak.reset()
  if (xofSplits !== undefined && oneShotXof !== undefined) {
    const xofInst = createInstance();
    for (const part of parts) xofInst.update(part);
    const totalLen = xofSplits.reduce((a, b) => a + b, 0);
    const squeezed = [];
    const midSplit = Math.floor(xofSplits.length / 2);
    let midClone;
    const cloneSqueezed = [];
    for (let i = 0; i < xofSplits.length; i++) {
      const len = xofSplits[i];
      if (i === midSplit) {
        midClone = xofInst.clone();
      }
      let chunk;
      if ((i & 1) === 0) {
        chunk = xofInst.xof(len);
        assertOwnedOutput(chunk, inputViews, `${label} xof(${len})`);
      } else {
        const xofOut = allocGuardedOutput(len, offset, 0, asBufferFlag);
        const returned = xofInst.xofInto(xofOut.view);
        assertGuardedOutputIntact(xofOut, `${label} xofInto(${len})`);
        if (returned !== xofOut.view) throw new Error(`${label} xofInto did not return destination buffer`);
        chunk = Uint8Array.from(xofOut.view);
      }
      squeezed.push(chunk);
      if (midClone !== undefined) {
        cloneSqueezed.push(midClone.xof(len));
      }
    }
    if (midClone !== undefined) {
      assertBytesEqual(
        concatUint8(cloneSqueezed),
        concatUint8(squeezed.slice(midSplit)),
        `${label} mid-squeeze clone`,
      );
      midClone.destroy();
    }
    const combinedXof = concatUint8(squeezed);
    const expectedXof = totalLen === 0 ? new Uint8Array(0) : oneShotXof(totalLen);
    assertBytesEqual(combinedXof, expectedXof, `${label} XOF streaming vs one-shot`);

    if (typeof xofInst.reset === 'function') {
      xofInst.reset();
      if (isTuple) {
        for (const part of parts) xofInst.update(part);
      } else {
        xofInst.update(msgView);
      }
      const afterReset = xofInst.xof(expected.length);
      assertBytesEqual(afterReset, expected, `${label} ResettableKeccak.reset()`);
    }
    xofInst.destroy();
    assertThrows(() => xofInst.xof(1), `${label} xof after destroy`);
  }

  return streamingOut;
}

export async function createTarget(sourceDirectory = process.env.NOBLE_SOURCE_DIR) {
  await initHashOracles();
  const load = await packageImporter('@noble/hashes', sourceDirectory);
  const [
    blake1Module,
    blake2,
    blake3Module,
    argon2,
    eskdfModule,
    hkdfModule,
    hmacModule,
    legacy,
    pbkdf2Module,
    scryptModule,
    sha2,
    sha3,
    sha3AddonsModule,
    utilsModule,
    webcryptoModule,
  ] = await Promise.all([
    load('blake1.js'),
    load('blake2.js'),
    load('blake3.js'),
    load('argon2.js'),
    load('eskdf.js'),
    load('hkdf.js'),
    load('hmac.js'),
    load('legacy.js'),
    load('pbkdf2.js'),
    load('scrypt.js'),
    load('sha2.js'),
    load('sha3.js'),
    load('sha3-addons.js'),
    load('utils.js'),
    load('webcrypto.js'),
  ]);

  // Startup KATs for primitives without an independent runtime oracle in Node/OpenSSL.
  const utf8 = (text) => new TextEncoder().encode(text);
  knownAnswer(blake3Module.blake3(new Uint8Array()),
    'af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262', 'BLAKE3 empty input');
  knownAnswer(blake3Module.blake3(Uint8Array.from(
    { length: 3072 }, (_, index) => (index * 131 + 17) & 0xff,
  )), '645f772ee640ef092692f024cd5cf8042db80d4d0f56a50f4276db1493d59bb9',
  'BLAKE3 multi-chunk tree input');
  knownAnswer(blake3Module.blake3(Uint8Array.of(0, 1, 2), { key: utf8('whats the Elvish word for friend') }),
    '39e67b76b5a007d4921969779fe666da67b5213b096084ab674742f0d5ec62b9', 'BLAKE3 keyed mode');
  knownAnswer(blake3Module.blake3(Uint8Array.of(0, 1, 2), { context: utf8('BLAKE3 2019-12-27 16:29:52 test vectors context') }),
    '440aba35cb006b61fc17c0529255de438efc06a8c9ebf3f2ddac3b5a86705797', 'BLAKE3 derive-key mode');
  knownAnswer(blake3Module.blake3(Uint8Array.of(0, 1, 2), { dkLen: 128 }),
    'e1be4d7a8ab5560aa4199eea339849ba8e293d55ca0a81006726d184519e647f' +
    '5b49b82f805a538c68915c1ae8035c900fd1d4b13902920fd05e1450822f36de' +
    '9454b7e9996de4900c8e723512883f93f4345f8a58bfe64ee38d3ad71ab02776' +
    '5d25cdd0e448328a8e7a683b9a6af8b0af94fa09010d9186890b096a08471e42',
    'BLAKE3 XOF 128B');

  // BLAKE1 KATs
  knownAnswer(blake1Module.blake256(new Uint8Array()),
    '716f6e863f744b9ac22c97ec7b76ea5f5908bc5b2f67c61510bfc4751384ea7a', 'BLAKE1-256 empty');
  knownAnswer(blake1Module.blake256(utf8('abc')),
    '1833a9fa7cf4086bd5fda73da32e5a1d75b4c3f89d5c436369f9d78bb2da5c28', 'BLAKE1-256 abc');
  knownAnswer(blake1Module.blake256(utf8('abc'), { salt: new Uint8Array(16).fill(3) }),
    'ac139bf2dc9f28c2aa19ab0da2c95c19509dc3fae20dfe7fd3a76e9cb2333ddb', 'BLAKE1-256 salted');
  knownAnswer(blake1Module.blake512(new Uint8Array()),
    'a8cfbbd73726062df0c6864dda65defe58ef0cc52a5625090fa17601e1eecd1b628e94f396ae402a00acc9eab77b4d4c2e852aaaa25a636d80af3fc7913ef5b8',
    'BLAKE1-512 empty');
  knownAnswer(blake1Module.blake512(utf8('abc')),
    '14266c7c704a3b58fb421ee69fd005fcc6eeff742136be67435df995b7c986e7cbde4dbde135e7689c354d2bc5b8d260536c554b4f84c118e61efc576fed7cd3',
    'BLAKE1-512 abc');

  // SHA3-addons NIST SP 800-185 / RFC 9861 KATs
  const spMsg = Uint8Array.of(0x00, 0x01, 0x02, 0x03);
  knownAnswer(sha3AddonsModule.cshake128(spMsg, { dkLen: 32, personalization: utf8('Email Signature') }),
    'c1c36925b6409a04f1b504fcbca9d82b4017277cb5ed2b2065fc1d3814d5aaf5', 'cSHAKE128 SP 800-185');
  knownAnswer(sha3AddonsModule.kmac128(
    Uint8Array.from({ length: 32 }, (_, i) => 0x40 + i),
    spMsg,
    { dkLen: 32, personalization: utf8('My Tagged Application') },
  ), '3b1fba963cd8b0b59e8c1a6d71888b7143651af8ba0a7070c0979e2811324aa5', 'KMAC128 SP 800-185');
  knownAnswer(sha3AddonsModule.turboshake128(new Uint8Array(), { dkLen: 32 }),
    '1e415f1c5983aff2169217277d17bb538cd945a397ddec541f1ce41af2c1b74c', 'TurboSHAKE128 RFC 9861');
  knownAnswer(sha3AddonsModule.turboshake128(new Uint8Array(), { D: 0x07, dkLen: 32 }),
    '5a223ad30b3b8c66a243048cfced430f54e7529287d15150b973133adfac6a2f', 'TurboSHAKE128 custom D=0x07');
  knownAnswer(sha3AddonsModule.kt128(new Uint8Array(), { dkLen: 32 }),
    '1ac2d450fc3b4205d19da7bfca1b37513c0803577ac7167f06fe2ce1f0ef39e5', 'KangarooTwelve-128 RFC 9861');
  knownAnswer(sha3AddonsModule.tuplehash128([Uint8Array.of(0, 1, 2), Uint8Array.of(0x10, 0x11, 0x12, 0x13, 0x14, 0x15)], { dkLen: 32 }),
    'c5d8786c1afb9b82111ab34b65b2c0048fa64e6d48e263264ce1707d3ffc8ed1', 'TupleHash128 SP 800-185');
  knownAnswer(sha3AddonsModule.parallelhash128(Uint8Array.from({ length: 24 }, (_, i) => i), { blockLen: 8, dkLen: 32 }),
    'f188ecfc905fe6b3462f22d94d4568b2c0dbae9c3de2581ba39aa35c6fbd5f98', 'ParallelHash128 SP 800-185');
  knownAnswer(sha3AddonsModule.HopMAC128(Uint8Array.of(1, 2, 3), Uint8Array.of(4, 5, 6), Uint8Array.of(7, 8, 9), 32),
    '43c42ba013649c7d768ebfc207690d85eda351e929f97e1981463e1a474faada', 'HopMAC128');

  // Argon2 version 0x10 KAT (Node argon2Sync only supports v0x13)
  knownAnswer(argon2.argon2id(
    new Uint8Array(32).fill(1),
    new Uint8Array(16).fill(2),
    {
      t: 3,
      m: 32,
      p: 4,
      dkLen: 32,
      version: 0x10,
      key: new Uint8Array(8).fill(3),
      personalization: new Uint8Array(12).fill(4),
    },
  ), 'b64615f07789b66b645b67ee9ed3b377ae350b6bfcbb0fc95141ea8f322613c0', 'Argon2id version 0x10');

  const hashes = new Map([
    ['MD5', legacy.md5],
    ['SHA1', legacy.sha1],
    ['SHA224', sha2.sha224],
    ['SHA256', sha2.sha256],
    ['SHA384', sha2.sha384],
    ['SHA512', sha2.sha512],
    ['SHA512-224', sha2.sha512_224],
    ['SHA512-256', sha2.sha512_256],
    ['RIPEMD160', legacy.ripemd160],
    ['BLAKE2S128', configuredHash(blake2.blake2s, { dkLen: 16 })],
    ['BLAKE2S160', configuredHash(blake2.blake2s, { dkLen: 20 })],
    ['BLAKE2S224', configuredHash(blake2.blake2s, { dkLen: 28 })],
    ['BLAKE2S256', blake2.blake2s],
    ['BLAKE2B128', configuredHash(blake2.blake2b, { dkLen: 16 })],
    ['BLAKE2B160', configuredHash(blake2.blake2b, { dkLen: 20 })],
    ['BLAKE2B256', configuredHash(blake2.blake2b, { dkLen: 32 })],
    ['BLAKE2B384', configuredHash(blake2.blake2b, { dkLen: 48 })],
    ['BLAKE2B512', blake2.blake2b],
    ['BLAKE3', blake3Module.blake3],
    ['SHA3-224', sha3.sha3_224],
    ['SHA3-256', sha3.sha3_256],
    ['SHA3-384', sha3.sha3_384],
    ['SHA3-512', sha3.sha3_512],
    ['KECCAK-224', sha3.keccak_224],
    ['KECCAK-256', sha3.keccak_256],
    ['KECCAK-384', sha3.keccak_384],
    ['KECCAK-512', sha3.keccak_512],
    ['SHAKE128', configuredHash(sha3.shake128, { dkLen: 16 })],
    ['SHAKE256', configuredHash(sha3.shake256, { dkLen: 32 })],
    ['SHAKE256-114', configuredHash(sha3.shake256, { dkLen: 114 })],
  ]);
  if (typeof sha3.shake128_32 === 'function') hashes.set('SHAKE128-32', sha3.shake128_32);
  if (typeof sha3.shake256_64 === 'function') hashes.set('SHAKE256-64', sha3.shake256_64);

  const kdfHashes = new Map(hashes);
  kdfHashes.set('SHAKE128', configuredHash(sha3.shake128, { dkLen: 32 }));
  kdfHashes.set('SHAKE256', configuredHash(sha3.shake256, { dkLen: 64 }));

  const blake1Hashes = {
    blake224: blake1Module.blake224,
    blake256: blake1Module.blake256,
    blake384: blake1Module.blake384,
    blake512: blake1Module.blake512,
  };

  const webCryptoHashes = {
    SHA256: { web: webcryptoModule.sha256, sync: sha2.sha256 },
    SHA384: { web: webcryptoModule.sha384, sync: sha2.sha384 },
    SHA512: { web: webcryptoModule.sha512, sync: sha2.sha512 },
  };

  function getHash(name, kdf = false) {
    const hash = (kdf ? kdfHashes : hashes).get(name);
    if (hash === undefined) throw new Error(`unsupported digest ${name}`);
    return hash;
  }

  function isBlake2Name(name) {
    return name.startsWith('BLAKE2S') || name.startsWith('BLAKE2B');
  }

  function isXofName(name) {
    return name === 'BLAKE3' || name.startsWith('SHAKE');
  }

  function makeStatefulDescriptor(testcase) {
    const alg = testcase.algorithm;
    const offset = testcase.offset ?? 0;
    const asBufferFlag = Boolean(testcase.asBuffer);
    const wrappedInputs = [];
    const wrapOpt = (bytes) => {
      if (bytes === undefined) return undefined;
      const w = wrapBytes(bytes, offset, asBufferFlag);
      wrappedInputs.push(w);
      return w.view;
    };
    const keyView = wrapOpt(testcase.key);
    const persView = wrapOpt(testcase.personalization);

    if (hashes.has(alg)) {
      const hash = getHash(alg);
      const opts = {};
      if (testcase.dkLen !== undefined) opts.dkLen = testcase.dkLen;
      if (keyView !== undefined) opts.key = keyView;
      const hasOpts = Object.keys(opts).length > 0;
      return {
        canXOF: isXofName(alg),
        isTuple: false,
        requireAlignedOut: isBlake2Name(alg),
        create: () => (hasOpts ? hash.create(opts) : hash.create()),
        oneShot: (msg) => (hasOpts ? hash(msg, opts) : hash(msg)),
        wrappedInputs,
      };
    }
    if (blake1Hashes[alg] !== undefined) {
      const hash = blake1Hashes[alg];
      return {
        canXOF: false,
        isTuple: false,
        requireAlignedOut: false,
        create: () => hash.create(),
        oneShot: (msg) => hash(msg),
        wrappedInputs,
      };
    }
    if (alg === 'cshake128' || alg === 'cshake256') {
      const hash = sha3AddonsModule[alg];
      const opts = {};
      if (testcase.dkLen !== undefined) opts.dkLen = testcase.dkLen;
      if (persView !== undefined) opts.personalization = persView;
      return {
        canXOF: true,
        isTuple: false,
        requireAlignedOut: false,
        create: () => hash.create(opts),
        oneShot: (msg) => hash(msg, opts),
        wrappedInputs,
      };
    }
    if (alg === 'turboshake128' || alg === 'turboshake256') {
      const hash = sha3AddonsModule[alg];
      const opts = {};
      if (testcase.dkLen !== undefined) opts.dkLen = testcase.dkLen;
      return {
        canXOF: true,
        isTuple: false,
        requireAlignedOut: false,
        create: () => hash.create(opts),
        oneShot: (msg) => hash(msg, opts),
        wrappedInputs,
      };
    }
    if (alg === 'kt128' || alg === 'kt256') {
      const hash = sha3AddonsModule[alg];
      const opts = {};
      if (testcase.dkLen !== undefined) opts.dkLen = testcase.dkLen;
      if (persView !== undefined) opts.personalization = persView;
      return {
        canXOF: true,
        isTuple: false,
        requireAlignedOut: false,
        create: () => hash.create(opts),
        oneShot: (msg) => hash(msg, opts),
        wrappedInputs,
      };
    }
    if (alg === 'kmac128' || alg === 'kmac256' || alg === 'kmac128xof' || alg === 'kmac256xof') {
      const hash = sha3AddonsModule[alg];
      const key = keyView ?? new Uint8Array(0);
      const opts = {};
      if (testcase.dkLen !== undefined) opts.dkLen = testcase.dkLen;
      if (persView !== undefined) opts.personalization = persView;
      return {
        canXOF: alg.endsWith('xof'),
        isTuple: false,
        requireAlignedOut: false,
        create: () => hash.create(key, opts),
        oneShot: (msg) => hash(key, msg, opts),
        wrappedInputs,
      };
    }
    if (alg === 'tuplehash128' || alg === 'tuplehash256' || alg === 'tuplehash128xof' || alg === 'tuplehash256xof') {
      const hash = sha3AddonsModule[alg];
      const opts = {};
      if (testcase.dkLen !== undefined) opts.dkLen = testcase.dkLen;
      if (persView !== undefined) opts.personalization = persView;
      return {
        canXOF: alg.endsWith('xof'),
        isTuple: true,
        requireAlignedOut: false,
        create: () => hash.create(opts),
        oneShot: (msg) => hash([msg], opts),
        wrappedInputs,
      };
    }
    if (alg === 'parallelhash128' || alg === 'parallelhash256' || alg === 'parallelhash128xof' || alg === 'parallelhash256xof') {
      const hash = sha3AddonsModule[alg];
      const opts = { blockLen: 8 };
      if (testcase.dkLen !== undefined) opts.dkLen = testcase.dkLen;
      if (persView !== undefined) opts.personalization = persView;
      return {
        canXOF: alg.endsWith('xof'),
        isTuple: false,
        requireAlignedOut: false,
        create: () => hash.create(opts),
        oneShot: (msg) => hash(msg, opts),
        wrappedInputs,
      };
    }
    throw new Error(`unsupported stateful algorithm ${alg}`);
  }

  return {
    algorithms: [...hashes.keys()],
    hashInfo(name, kdf = false) {
      const hash = getHash(name, kdf);
      return { outputLen: hash.outputLen, blockLen: hash.blockLen };
    },
    digest(testcase) {
      const offset = testcase.offset ?? 0;
      const asBufferFlag = Boolean(testcase.asBuffer);
      const extraTail = testcase.extraTail ?? 0;
      const wrappedMsg = wrapBytes(testcase.message, offset, asBufferFlag);
      const wrappedInputs = [wrappedMsg];
      const wrapOpt = (bytes) => {
        if (bytes === undefined) return undefined;
        const w = wrapBytes(bytes, offset, asBufferFlag);
        wrappedInputs.push(w);
        return w.view;
      };
      const hash = getHash(testcase.digest);
      const opts = {};
      if (testcase.dkLen !== undefined) opts.dkLen = testcase.dkLen;
      if (testcase.key !== undefined) opts.key = wrapOpt(testcase.key);
      if (testcase.salt !== undefined) opts.salt = wrapOpt(testcase.salt);
      if (testcase.personalization !== undefined) opts.personalization = wrapOpt(testcase.personalization);
      if (testcase.context !== undefined) opts.context = wrapOpt(testcase.context);
      const hasOpts = Object.keys(opts).length > 0;
      const inputViews = wrappedInputs.map((w) => w.view);

      const oneShot = () => (hasOpts ? hash(wrappedMsg.view, opts) : hash(wrappedMsg.view));
      const direct = oneShot();
      assertOwnedOutput(direct, inputViews, `Digest/${testcase.digest} one-shot`);

      const parts = joinParts(wrappedMsg.view, testcase.chunks);
      const xofEnabled = isXofName(testcase.digest);
      const xofSplits = xofEnabled ? (testcase.xofSplits ?? [0, direct.length]) : undefined;
      const streaming = verifyHashLifecycle({
        createInstance: () => (hasOpts ? hash.create(opts) : hash.create()),
        oneShot,
        oneShotXof: xofEnabled ? (len) => hash(wrappedMsg.view, { ...opts, dkLen: len }) : undefined,
        parts,
        msgView: wrappedMsg.view,
        expected: direct,
        inputViews,
        offset,
        asBufferFlag,
        extraTail,
        requireAlignedOut: isBlake2Name(testcase.digest),
        xofSplits,
        label: `Digest/${testcase.digest}`,
      });

      for (const w of wrappedInputs) assertUnmodified(w, `Digest/${testcase.digest}`);
      return { direct, streaming };
    },
    hmac(testcase) {
      const offset = testcase.offset ?? 0;
      const asBufferFlag = Boolean(testcase.asBuffer);
      const extraTail = testcase.extraTail ?? 0;
      const wrappedKey = wrapBytes(testcase.key, offset, asBufferFlag);
      const wrappedMsg = wrapBytes(testcase.message, offset, asBufferFlag);
      const inputViews = [wrappedKey.view, wrappedMsg.view];
      const hash = getHash(testcase.digest, true);

      const oneShot = () => hmacModule.hmac(hash, wrappedKey.view, wrappedMsg.view);
      const direct = oneShot();
      assertOwnedOutput(direct, inputViews, `HMAC/${testcase.digest} one-shot`);

      const parts = joinParts(wrappedMsg.view, testcase.chunks);
      const streaming = verifyHashLifecycle({
        createInstance: () => hmacModule.hmac.create(hash, wrappedKey.view),
        oneShot,
        parts,
        msgView: wrappedMsg.view,
        expected: direct,
        inputViews,
        offset,
        asBufferFlag,
        extraTail,
        requireAlignedOut: isBlake2Name(testcase.digest),
        label: `HMAC/${testcase.digest}`,
      });

      assertUnmodified(wrappedKey, `HMAC/${testcase.digest} key`);
      assertUnmodified(wrappedMsg, `HMAC/${testcase.digest} message`);
      return { direct, streaming };
    },
    hkdf(testcase) {
      const offset = testcase.offset ?? 0;
      const asBufferFlag = Boolean(testcase.asBuffer);
      const hash = getHash(testcase.digest, true);
      const wrappedPw = wrapBytes(testcase.password, offset, asBufferFlag);
      const wrappedSalt = testcase.omitSalt ? undefined : wrapBytes(testcase.salt, offset, asBufferFlag);
      const wrappedInfo = testcase.omitInfo ? undefined : wrapBytes(testcase.info, offset, asBufferFlag);
      const saltView = wrappedSalt?.view;
      const infoView = wrappedInfo?.view;
      const inputViews = [wrappedPw.view, ...(saltView ? [saltView] : []), ...(infoView ? [infoView] : [])];

      const result = hkdfModule.hkdf(hash, wrappedPw.view, saltView, infoView, testcase.keySize);
      assertOwnedOutput(result, inputViews, `HKDF/${testcase.digest}`);

      const prk = hkdfModule.extract(hash, wrappedPw.view, saltView);
      assertOwnedOutput(prk, inputViews, `HKDF/${testcase.digest} extract`);
      const expanded = hkdfModule.expand(hash, prk, infoView, testcase.keySize);
      assertOwnedOutput(expanded, [...inputViews, prk], `HKDF/${testcase.digest} expand`);
      assertBytesEqual(expanded, result, `HKDF/${testcase.digest} extract+expand vs hkdf`);

      assertUnmodified(wrappedPw, `HKDF/${testcase.digest} password`);
      if (wrappedSalt) assertUnmodified(wrappedSalt, `HKDF/${testcase.digest} salt`);
      if (wrappedInfo) assertUnmodified(wrappedInfo, `HKDF/${testcase.digest} info`);
      return result;
    },
    pbkdf2(testcase) {
      const offset = testcase.offset ?? 0;
      const asBufferFlag = Boolean(testcase.asBuffer);
      const hash = getHash(testcase.digest, true);
      const wrappedPw = wrapBytes(testcase.password, offset, asBufferFlag);
      const wrappedSalt = wrapBytes(testcase.salt, offset, asBufferFlag);
      const inputViews = [wrappedPw.view, wrappedSalt.view];
      const opts = { c: testcase.iterations, dkLen: testcase.keySize };

      const syncResult = pbkdf2Module.pbkdf2(hash, wrappedPw.view, wrappedSalt.view, opts);
      assertOwnedOutput(syncResult, inputViews, `PBKDF2/${testcase.digest} sync`);
      assertUnmodified(wrappedPw, `PBKDF2/${testcase.digest} password`);
      assertUnmodified(wrappedSalt, `PBKDF2/${testcase.digest} salt`);

      if (!testcase.async) return syncResult;
      return pbkdf2Module.pbkdf2Async(hash, wrappedPw.view, wrappedSalt.view, { ...opts, asyncTick: 1 }).then((asyncResult) => {
        assertOwnedOutput(asyncResult, inputViews, `PBKDF2/${testcase.digest} async`);
        assertBytesEqual(asyncResult, syncResult, `PBKDF2/${testcase.digest} async vs sync`);
        assertUnmodified(wrappedPw, `PBKDF2/${testcase.digest} async password`);
        assertUnmodified(wrappedSalt, `PBKDF2/${testcase.digest} async salt`);
        return syncResult;
      });
    },
    scrypt(testcase) {
      const offset = testcase.offset ?? 0;
      const asBufferFlag = Boolean(testcase.asBuffer);
      const wrappedPw = wrapBytes(testcase.password, offset, asBufferFlag);
      const wrappedSalt = wrapBytes(testcase.salt, offset, asBufferFlag);
      const inputViews = [wrappedPw.view, wrappedSalt.view];
      const opts = {
        N: testcase.N,
        r: testcase.r,
        p: testcase.p,
        dkLen: testcase.keySize,
        maxmem: 512 * 1024 * 1024,
      };

      const syncResult = scryptModule.scrypt(wrappedPw.view, wrappedSalt.view, opts);
      assertOwnedOutput(syncResult, inputViews, 'Scrypt sync');
      assertUnmodified(wrappedPw, 'Scrypt password');
      assertUnmodified(wrappedSalt, 'Scrypt salt');

      if (!testcase.async) return syncResult;
      return scryptModule.scryptAsync(wrappedPw.view, wrappedSalt.view, { ...opts, asyncTick: 1 }).then((asyncResult) => {
        assertOwnedOutput(asyncResult, inputViews, 'Scrypt async');
        assertBytesEqual(asyncResult, syncResult, 'Scrypt async vs sync');
        assertUnmodified(wrappedPw, 'Scrypt async password');
        assertUnmodified(wrappedSalt, 'Scrypt async salt');
        return syncResult;
      });
    },
    argon2(testcase) {
      const syncFn = [argon2.argon2d, argon2.argon2i, argon2.argon2id][testcase.type];
      const asyncFn = [argon2.argon2dAsync, argon2.argon2iAsync, argon2.argon2idAsync][testcase.type];
      if (syncFn === undefined) throw new Error(`unsupported Argon2 type ${testcase.type}`);
      const offset = testcase.offset ?? 0;
      const asBufferFlag = Boolean(testcase.asBuffer);
      const wrappedPw = wrapBytes(testcase.password, offset, asBufferFlag);
      const wrappedSalt = wrapBytes(testcase.salt, offset, asBufferFlag);
      const wrappedKey = testcase.key !== undefined ? wrapBytes(testcase.key, offset, asBufferFlag) : undefined;
      const wrappedPers = testcase.personalization !== undefined
        ? wrapBytes(testcase.personalization, offset, asBufferFlag) : undefined;
      const inputViews = [
        wrappedPw.view,
        wrappedSalt.view,
        ...(wrappedKey ? [wrappedKey.view] : []),
        ...(wrappedPers ? [wrappedPers.view] : []),
      ];
      const opts = {
        t: testcase.iterations,
        m: testcase.memory,
        p: testcase.p,
        dkLen: testcase.keySize,
        version: testcase.argon2Version ?? 0x13,
        maxmem: 512 * 1024 * 1024,
      };
      if (wrappedKey !== undefined) opts.key = wrappedKey.view;
      if (wrappedPers !== undefined) opts.personalization = wrappedPers.view;

      const syncResult = syncFn(wrappedPw.view, wrappedSalt.view, opts);
      assertOwnedOutput(syncResult, inputViews, 'Argon2 sync');
      assertUnmodified(wrappedPw, 'Argon2 password');
      assertUnmodified(wrappedSalt, 'Argon2 salt');
      if (wrappedKey) assertUnmodified(wrappedKey, 'Argon2 key');
      if (wrappedPers) assertUnmodified(wrappedPers, 'Argon2 personalization');

      if (!testcase.async) return syncResult;
      return asyncFn(wrappedPw.view, wrappedSalt.view, { ...opts, asyncTick: 1 }).then((asyncResult) => {
        assertOwnedOutput(asyncResult, inputViews, 'Argon2 async');
        assertBytesEqual(asyncResult, syncResult, 'Argon2 async vs sync');
        assertUnmodified(wrappedPw, 'Argon2 async password');
        assertUnmodified(wrappedSalt, 'Argon2 async salt');
        if (wrappedKey) assertUnmodified(wrappedKey, 'Argon2 async key');
        if (wrappedPers) assertUnmodified(wrappedPers, 'Argon2 async personalization');
        return syncResult;
      });
    },
    sha3Addons(testcase) {
      const { variant } = testcase;
      const offset = testcase.offset ?? 0;
      const asBufferFlag = Boolean(testcase.asBuffer);
      const extraTail = testcase.extraTail ?? 0;

      if (variant === 'keccakP') {
        const rounds = testcase.rounds ?? 24;
        const rawBytes = new Uint8Array(200);
        rawBytes.set(testcase.message.subarray(0, 200));
        const s1 = new Uint32Array(rawBytes.buffer.slice(0));
        const s2 = new Uint32Array(rawBytes.buffer.slice(0));
        sha3.keccakP(s1, rounds);
        sha3.keccakP(s2, rounds);
        const b1 = new Uint8Array(s1.buffer);
        const b2 = new Uint8Array(s2.buffer);
        assertBytesEqual(b1, b2, `keccakP(${rounds}) determinism`);
        return b1;
      }

      if (variant === 'keccakprg') {
        const cap = testcase.capacity ?? 254;
        const wrappedEntropy = wrapBytes(testcase.message, offset, asBufferFlag);
        const prg1 = sha3AddonsModule.keccakprg(cap);
        const prg2 = sha3AddonsModule.keccakprg(cap);
        prg1.addEntropy(wrappedEntropy.view);
        prg2.addEntropy(wrappedEntropy.view);
        const cloned = prg1.clone();
        const splits = testcase.xofSplits ?? [16, 0, 33];
        const out1 = [];
        const out2 = [];
        const outClone = [];
        for (let i = 0; i < splits.length; i++) {
          const len = splits[i];
          const r1 = prg1.randomBytes(len);
          assertOwnedOutput(r1, [wrappedEntropy.view], `keccakprg(${cap}) randomBytes(${len})`);
          out1.push(r1);
          const guarded = allocGuardedOutput(len, offset, 0, asBufferFlag);
          prg2.xofInto(guarded.view);
          assertGuardedOutputIntact(guarded, `keccakprg(${cap}) xofInto(${len})`);
          out2.push(Uint8Array.from(guarded.view));
          outClone.push(cloned.randomBytes(len));
        }
        const combined1 = concatUint8(out1);
        assertBytesEqual(combined1, concatUint8(out2), `keccakprg(${cap}) randomBytes vs xofInto`);
        assertBytesEqual(combined1, concatUint8(outClone), `keccakprg(${cap}) clone`);
        prg1.clean();
        prg2.clean();
        cloned.clean();
        assertUnmodified(wrappedEntropy, `keccakprg(${cap}) entropy`);
        return combined1;
      }

      if (variant === 'HopMAC128' || variant === 'HopMAC256') {
        const fn = sha3AddonsModule[variant];
        const ktFn = variant === 'HopMAC128' ? sha3AddonsModule.kt128 : sha3AddonsModule.kt256;
        const innerLen = variant === 'HopMAC128' ? 32 : 64;
        const dkLen = testcase.dkLen ?? innerLen;
        const wKey = wrapBytes(testcase.key ?? new Uint8Array(0), offset, asBufferFlag);
        const wMsg = wrapBytes(testcase.message, offset, asBufferFlag);
        const wPers = wrapBytes(testcase.personalization ?? new Uint8Array(0), offset, asBufferFlag);
        const inputViews = [wKey.view, wMsg.view, wPers.view];
        const result = fn(wKey.view, wMsg.view, wPers.view, dkLen);
        assertOwnedOutput(result, inputViews, variant);
        // Verify algebraic definition: HopMAC(K, M, C, L) = KT(K, personalization=KT(M, personalization=C, dkLen=innerLen), dkLen=L)
        const inner = ktFn(wMsg.view, { personalization: wPers.view, dkLen: innerLen });
        const expected = ktFn(wKey.view, { personalization: inner, dkLen });
        assertBytesEqual(result, expected, `${variant} vs nested KT`);
        assertUnmodified(wKey, `${variant} key`);
        assertUnmodified(wMsg, `${variant} message`);
        assertUnmodified(wPers, `${variant} personalization`);
        return result;
      }

      if (variant.startsWith('tuplehash')) {
        const fn = sha3AddonsModule[variant];
        const wrappedEls = (testcase.elements ?? [testcase.message]).map((el, i) =>
          wrapBytes(el, (offset + i) & 7, asBufferFlag));
        const elViews = wrappedEls.map((w) => w.view);
        const wPers = testcase.personalization !== undefined
          ? wrapBytes(testcase.personalization, offset, asBufferFlag) : undefined;
        const opts = {};
        if (testcase.dkLen !== undefined) opts.dkLen = testcase.dkLen;
        if (wPers !== undefined) opts.personalization = wPers.view;
        const inputViews = [...elViews, ...(wPers ? [wPers.view] : [])];
        const oneShot = () => fn(elViews, opts);
        const direct = oneShot();
        assertOwnedOutput(direct, inputViews, variant);
        const isXof = variant.endsWith('xof');
        verifyHashLifecycle({
          createInstance: () => fn.create(opts),
          oneShot,
          oneShotXof: isXof ? (len) => fn(elViews, { ...opts, dkLen: len }) : undefined,
          parts: elViews,
          msgView: elViews[0] ?? new Uint8Array(0),
          expected: direct,
          inputViews,
          offset,
          asBufferFlag,
          extraTail,
          requireAlignedOut: false,
          xofSplits: isXof ? (testcase.xofSplits ?? [0, direct.length]) : undefined,
          isTuple: true,
          label: variant,
        });
        for (const w of wrappedEls) assertUnmodified(w, `${variant} element`);
        if (wPers) assertUnmodified(wPers, `${variant} personalization`);
        return direct;
      }

      // cshake128/256, turboshake128/256, kt128/256, kmac128/256(+xof), parallelhash128/256(+xof)
      const fn = sha3AddonsModule[variant];
      if (fn === undefined) throw new Error(`unsupported SHA3Addons variant ${variant}`);
      const wMsg = wrapBytes(testcase.message, offset, asBufferFlag);
      const wrappedInputs = [wMsg];
      const wrapOpt = (bytes) => {
        if (bytes === undefined) return undefined;
        const w = wrapBytes(bytes, offset, asBufferFlag);
        wrappedInputs.push(w);
        return w.view;
      };
      const opts = {};
      if (testcase.dkLen !== undefined) opts.dkLen = testcase.dkLen;
      if (testcase.personalization !== undefined) opts.personalization = wrapOpt(testcase.personalization);
      if (testcase.NISTfn !== undefined) opts.NISTfn = wrapOpt(testcase.NISTfn);
      if (testcase.D !== undefined) opts.D = testcase.D;
      if (testcase.blockLen !== undefined) opts.blockLen = testcase.blockLen;
      const isKmac = variant.startsWith('kmac');
      const keyView = isKmac ? wrapOpt(testcase.key ?? new Uint8Array(0)) : undefined;
      const inputViews = wrappedInputs.map((w) => w.view);

      const oneShot = () => (isKmac ? fn(keyView, wMsg.view, opts) : fn(wMsg.view, opts));
      const direct = oneShot();
      assertOwnedOutput(direct, inputViews, variant);

      // Algebraic cross-check: cSHAKE with empty personalization and empty NISTfn === SHAKE!
      if ((variant === 'cshake128' || variant === 'cshake256')
        && (testcase.personalization === undefined || testcase.personalization.length === 0)
        && (testcase.NISTfn === undefined || testcase.NISTfn.length === 0)) {
        const shakeFn = variant === 'cshake128' ? sha3.shake128 : sha3.shake256;
        const shakeOut = shakeFn(wMsg.view, { dkLen: direct.length });
        assertBytesEqual(direct, shakeOut, `${variant} empty domain vs SHAKE`);
      }

      const parts = joinParts(wMsg.view, testcase.chunks);
      const isXof = Boolean(fn.canXOF);
      verifyHashLifecycle({
        createInstance: () => (isKmac ? fn.create(keyView, opts) : fn.create(opts)),
        oneShot,
        oneShotXof: isXof
          ? (len) => (isKmac ? fn(keyView, wMsg.view, { ...opts, dkLen: len }) : fn(wMsg.view, { ...opts, dkLen: len }))
          : undefined,
        parts,
        msgView: wMsg.view,
        expected: direct,
        inputViews,
        offset,
        asBufferFlag,
        extraTail,
        requireAlignedOut: false,
        xofSplits: isXof ? (testcase.xofSplits ?? [0, direct.length]) : undefined,
        label: variant,
      });

      for (const w of wrappedInputs) assertUnmodified(w, variant);
      return direct;
    },
    blake1(testcase) {
      const fn = blake1Hashes[testcase.variant];
      if (fn === undefined) throw new Error(`unsupported BLAKE1 variant ${testcase.variant}`);
      const offset = testcase.offset ?? 0;
      const asBufferFlag = Boolean(testcase.asBuffer);
      const extraTail = testcase.extraTail ?? 0;
      const wMsg = wrapBytes(testcase.message, offset, asBufferFlag);
      const wSalt = testcase.salt !== undefined ? wrapBytes(testcase.salt, offset, asBufferFlag) : undefined;
      const opts = wSalt !== undefined ? { salt: wSalt.view } : undefined;
      const inputViews = [wMsg.view, ...(wSalt ? [wSalt.view] : [])];

      const oneShot = () => (opts ? fn(wMsg.view, opts) : fn(wMsg.view));
      const direct = oneShot();
      assertOwnedOutput(direct, inputViews, testcase.variant);

      const parts = joinParts(wMsg.view, testcase.chunks);
      verifyHashLifecycle({
        createInstance: () => (opts ? fn.create(opts) : fn.create()),
        oneShot,
        parts,
        msgView: wMsg.view,
        expected: direct,
        inputViews,
        offset,
        asBufferFlag,
        extraTail,
        requireAlignedOut: false,
        label: testcase.variant,
      });

      assertUnmodified(wMsg, `${testcase.variant} message`);
      if (wSalt) assertUnmodified(wSalt, `${testcase.variant} salt`);
      return direct;
    },
    utils(testcase) {
      const offset = testcase.offset ?? 0;
      const asBufferFlag = Boolean(testcase.asBuffer);
      const { mode } = testcase;
      if (mode === 'hex') {
        const wrapped = wrapBytes(testcase.message, offset, asBufferFlag);
        const hex = utilsModule.bytesToHex(wrapped.view);
        const expectedHex = Buffer.from(testcase.message).toString('hex');
        if (hex !== expectedHex) throw new Error(`bytesToHex mismatch (len=${testcase.message.length})`);
        const roundTrip = utilsModule.hexToBytes(hex);
        assertOwnedOutput(roundTrip, [wrapped.view], 'hexToBytes lowercase');
        assertBytesEqual(roundTrip, testcase.message, 'hexToBytes lowercase');
        if (testcase.uppercase) {
          const upper = utilsModule.hexToBytes(hex.toUpperCase());
          assertOwnedOutput(upper, [wrapped.view], 'hexToBytes uppercase');
          assertBytesEqual(upper, testcase.message, 'hexToBytes uppercase');
          const mixedHex = [...hex].map((ch, idx) => ((idx & 1) ? ch.toUpperCase() : ch)).join('');
          const mixed = utilsModule.hexToBytes(mixedHex);
          assertBytesEqual(mixed, testcase.message, 'hexToBytes mixed-case');
        }
        assertUnmodified(wrapped, 'Utils/hex');
        return roundTrip;
      }
      if (mode === 'concat') {
        const cuts = testcase.chunks ?? [testcase.message.length];
        const parts = joinParts(testcase.message, cuts);
        const wrappedParts = parts.map((part, i) => wrapBytes(part, (offset + i) & 7, (i & 1) ? !asBufferFlag : asBufferFlag));
        const views = wrappedParts.map((w) => w.view);
        const joined = utilsModule.concatBytes(...views);
        assertOwnedOutput(joined, views, 'concatBytes');
        assertBytesEqual(joined, testcase.message, 'concatBytes');
        for (const w of wrappedParts) assertUnmodified(w, 'Utils/concat');
        return joined;
      }
      if (mode === 'utf8') {
        const text = buildUtf8FromBytes(testcase.message);
        const actual = utilsModule.utf8ToBytes(text);
        const expected = new TextEncoder().encode(text);
        assertOwnedOutput(actual, [], 'utf8ToBytes');
        assertBytesEqual(actual, expected, 'utf8ToBytes vs TextEncoder');
        return actual;
      }
      if (mode === 'copy') {
        const wrapped = wrapBytes(testcase.message, offset, asBufferFlag);
        const copied = utilsModule.copyBytes(wrapped.view);
        assertOwnedOutput(copied, [wrapped.view], 'copyBytes');
        assertBytesEqual(copied, testcase.message, 'copyBytes');
        if (copied.length > 0) copied[0] ^= 0xff;
        assertUnmodified(wrapped, 'Utils/copy isolation');
        return copied;
      }
      if (mode === 'checkOpts') {
        const defaults = { alpha: 1, beta: 2, gamma: 'default' };
        const overrideVal = testcase.message.length > 0 ? testcase.message[0] : 99;
        const merged = utilsModule.checkOpts({ ...defaults }, { beta: overrideVal, delta: true });
        if (merged.alpha !== 1 || merged.beta !== overrideVal || merged.gamma !== 'default' || merged.delta !== true) {
          throw new Error('checkOpts merge mismatch');
        }
        const mergedEmpty = utilsModule.checkOpts({ ...defaults }, undefined);
        if (mergedEmpty.alpha !== 1 || mergedEmpty.beta !== 2 || mergedEmpty.gamma !== 'default') {
          throw new Error('checkOpts undefined override mismatch');
        }
        return Uint8Array.of(merged.alpha, merged.beta & 0xff);
      }
      throw new Error(`unsupported Utils mode ${mode}`);
    },
    async eskdf(testcase) {
      const kdf = await eskdfModule.eskdf(testcase.username, testcase.password);
      if (!/^[0-9A-F]{2}(:[0-9A-F]{2}){5}$/.test(kdf.fingerprint)) {
        throw new Error(`invalid ESKDF fingerprint: ${kdf.fingerprint}`);
      }
      const fpBytes = kdf.deriveChildKey('fingerprint', 0);
      const expectedFp = Array.from(fpBytes.subarray(0, 6))
        .map((b) => b.toString(16).padStart(2, '0').toUpperCase())
        .join(':');
      if (kdf.fingerprint !== expectedFp) throw new Error('ESKDF fingerprint mismatch');

      let opts;
      if (testcase.optMode === 'keyLength') opts = { keyLength: testcase.keyLength };
      else if (testcase.optMode === 'modulus') opts = { modulus: BigInt(`0x${testcase.modulusHex}`) };

      const k1 = kdf.deriveChildKey(testcase.protocol, testcase.accountId, opts);
      const k2 = kdf.deriveChildKey(testcase.protocol, testcase.accountId, opts);
      assertOwnedOutput(k1, [], 'ESKDF deriveChildKey');
      assertBytesEqual(k1, k2, 'ESKDF determinism');
      kdf.expire();
      assertThrows(() => kdf.deriveChildKey(testcase.protocol, testcase.accountId, opts), 'ESKDF use after expire');
      return k1;
    },
    async webcrypto(testcase) {
      const pair = webCryptoHashes[testcase.digest];
      if (pair === undefined) throw new Error(`unsupported WebCrypto digest ${testcase.digest}`);
      const offset = testcase.offset ?? 0;
      const asBufferFlag = Boolean(testcase.asBuffer);
      const { mode } = testcase;

      if (mode === 'digest') {
        const wMsg = wrapBytes(testcase.message, offset, asBufferFlag);
        const webOut = await pair.web(wMsg.view);
        assertOwnedOutput(webOut, [wMsg.view], `WebCrypto/digest/${testcase.digest}`);
        const syncOut = pair.sync(wMsg.view);
        assertBytesEqual(webOut, syncOut, `WebCrypto/digest/${testcase.digest} vs sync`);
        assertUnmodified(wMsg, `WebCrypto/digest/${testcase.digest}`);
        return webOut;
      }
      if (mode === 'hmac') {
        const wKey = wrapBytes(testcase.key, offset, asBufferFlag);
        const wMsg = wrapBytes(testcase.message, offset, asBufferFlag);
        const webOut = await webcryptoModule.hmac(pair.web, wKey.view, wMsg.view);
        assertOwnedOutput(webOut, [wKey.view, wMsg.view], `WebCrypto/hmac/${testcase.digest}`);
        const syncOut = hmacModule.hmac(pair.sync, wKey.view, wMsg.view);
        assertBytesEqual(webOut, syncOut, `WebCrypto/hmac/${testcase.digest} vs sync`);
        assertUnmodified(wKey, `WebCrypto/hmac/${testcase.digest} key`);
        assertUnmodified(wMsg, `WebCrypto/hmac/${testcase.digest} message`);
        return webOut;
      }
      if (mode === 'hkdf') {
        const wPw = wrapBytes(testcase.password, offset, asBufferFlag);
        const wSalt = testcase.omitSalt ? undefined : wrapBytes(testcase.salt, offset, asBufferFlag);
        const wInfo = testcase.omitInfo ? undefined : wrapBytes(testcase.info, offset, asBufferFlag);
        const inputViews = [wPw.view, ...(wSalt ? [wSalt.view] : []), ...(wInfo ? [wInfo.view] : [])];
        const webOut = await webcryptoModule.hkdf(pair.web, wPw.view, wSalt?.view, wInfo?.view, testcase.keySize);
        assertOwnedOutput(webOut, inputViews, `WebCrypto/hkdf/${testcase.digest}`);
        const syncOut = hkdfModule.hkdf(pair.sync, wPw.view, wSalt?.view, wInfo?.view, testcase.keySize);
        assertBytesEqual(webOut, syncOut, `WebCrypto/hkdf/${testcase.digest} vs sync`);
        assertUnmodified(wPw, `WebCrypto/hkdf/${testcase.digest} password`);
        if (wSalt) assertUnmodified(wSalt, `WebCrypto/hkdf/${testcase.digest} salt`);
        if (wInfo) assertUnmodified(wInfo, `WebCrypto/hkdf/${testcase.digest} info`);
        return webOut;
      }
      if (mode === 'pbkdf2') {
        const wPw = wrapBytes(testcase.password, offset, asBufferFlag);
        const wSalt = wrapBytes(testcase.salt, offset, asBufferFlag);
        const opts = { c: testcase.iterations, dkLen: testcase.keySize };
        const webOut = await webcryptoModule.pbkdf2(pair.web, wPw.view, wSalt.view, opts);
        assertOwnedOutput(webOut, [wPw.view, wSalt.view], `WebCrypto/pbkdf2/${testcase.digest}`);
        const syncOut = pbkdf2Module.pbkdf2(pair.sync, wPw.view, wSalt.view, opts);
        assertBytesEqual(webOut, syncOut, `WebCrypto/pbkdf2/${testcase.digest} vs sync`);
        assertUnmodified(wPw, `WebCrypto/pbkdf2/${testcase.digest} password`);
        assertUnmodified(wSalt, `WebCrypto/pbkdf2/${testcase.digest} salt`);
        return webOut;
      }
      throw new Error(`unsupported WebCrypto mode ${mode}`);
    },
    statefulHash(testcase) {
      const desc = makeStatefulDescriptor(testcase);
      const offset = testcase.offset ?? 0;
      const asBufferFlag = Boolean(testcase.asBuffer);
      const extraTail = testcase.extraTail ?? 0;
      const label = `StatefulHash/${testcase.algorithm}`;

      const freshOutput = (absorbed, totalXofLen) => {
        const ref = desc.create();
        for (const chunk of absorbed) ref.update(chunk);
        if (totalXofLen !== undefined) {
          const out = ref.xof(totalXofLen);
          ref.destroy();
          return out;
        }
        return ref.digest();
      };

      const slots = [{ inst: desc.create(), absorbed: [], squeezed: 0, finished: false, destroyed: false }];
      let lastOutput = new Uint8Array(0);

      for (const step of testcase.steps) {
        const slot = slots[step.slot % slots.length];
        if (step.op === 'update') {
          const w = wrapBytes(step.data ?? new Uint8Array(0), offset, asBufferFlag);
          if (slot.destroyed || slot.finished) {
            assertThrows(() => slot.inst.update(w.view), `${label} update on finished/destroyed`);
          } else {
            slot.inst.update(w.view);
            slot.absorbed.push(step.data ?? new Uint8Array(0));
          }
          assertUnmodified(w, `${label} update`);
        } else if (step.op === 'clone' || step.op === 'cloneInto') {
          if (slot.destroyed) continue;
          if (slot.finished && !desc.canXOF) continue;
          if (slots.length >= 6) continue;
          const cloned = step.op === 'clone' || typeof slot.inst._cloneInto !== 'function'
            ? slot.inst.clone()
            : slot.inst._cloneInto(desc.create());
          slots.push({
            inst: cloned,
            absorbed: slot.absorbed.slice(),
            squeezed: slot.squeezed,
            finished: slot.finished,
            destroyed: false,
          });
        } else if (step.op === 'interleaveOneShot') {
          const data = step.data ?? new Uint8Array(0);
          const w = wrapBytes(data, offset, asBufferFlag);
          const out = desc.oneShot(w.view);
          assertOwnedOutput(out, [w.view], `${label} interleaveOneShot`);
          assertBytesEqual(out, freshOutput([data]), `${label} interleaveOneShot vs fresh`);
          assertUnmodified(w, `${label} interleaveOneShot`);
          lastOutput = out;
        } else if (step.op === 'reset') {
          if (typeof slot.inst.reset !== 'function') continue;
          if (slot.destroyed) {
            assertThrows(() => slot.inst.reset(), `${label} reset after destroy`);
          } else {
            slot.inst.reset();
            slot.absorbed = [];
            slot.squeezed = 0;
            slot.finished = false;
          }
        } else if (step.op === 'xof' || step.op === 'xofInto') {
          if (!desc.canXOF) continue;
          const len = step.len ?? 16;
          if (slot.destroyed) {
            assertThrows(() => slot.inst.xof(len), `${label} xof after destroy`);
          } else {
            let actual;
            if (step.op === 'xof') {
              actual = slot.inst.xof(len);
              assertOwnedOutput(actual, [], `${label} xof(${len})`);
            } else {
              const guarded = allocGuardedOutput(len, offset, 0, asBufferFlag);
              slot.inst.xofInto(guarded.view);
              assertGuardedOutputIntact(guarded, `${label} xofInto(${len})`);
              actual = Uint8Array.from(guarded.view);
            }
            const expectedFull = freshOutput(slot.absorbed, slot.squeezed + len);
            const expectedSlice = expectedFull.subarray(slot.squeezed, slot.squeezed + len);
            assertBytesEqual(actual, expectedSlice, `${label} ${step.op}(${len})`);
            slot.squeezed += len;
            slot.finished = true;
            lastOutput = actual;
          }
        } else if (step.op === 'digest' || step.op === 'digestInto') {
          if (slot.destroyed || slot.finished) {
            assertThrows(() => slot.inst.digest(), `${label} digest on finished/destroyed`);
          } else {
            const expected = freshOutput(slot.absorbed);
            if (step.op === 'digest') {
              const actual = slot.inst.digest();
              assertOwnedOutput(actual, [], `${label} digest`);
              assertBytesEqual(actual, expected, `${label} digest`);
              lastOutput = actual;
              slot.finished = true;
              slot.destroyed = true;
            } else {
              const guarded = allocGuardedOutput(expected.length, offset, extraTail, asBufferFlag);
              if (desc.requireAlignedOut && (offset & 3) !== 0) {
                assertThrows(() => slot.inst.digestInto(guarded.view), `${label} unaligned digestInto`, RangeError);
                assertGuardedOutputIntact(guarded, `${label} failed unaligned digestInto`);
              } else {
                slot.inst.digestInto(guarded.view);
                assertBytesEqual(guarded.view.subarray(0, expected.length), expected, `${label} digestInto`);
                assertGuardedOutputIntact(guarded, `${label} digestInto`);
                lastOutput = Uint8Array.from(guarded.view.subarray(0, expected.length));
                slot.finished = true;
                slot.destroyed = true;
              }
            }
          }
        } else if (step.op === 'destroy') {
          slot.inst.destroy();
          slot.destroyed = true;
        }
      }

      // Finalize all live slots and verify against the clean reference model
      for (const slot of slots) {
        if (slot.destroyed) {
          assertThrows(() => slot.inst.update(new Uint8Array(1)), `${label} final update on destroyed`);
          assertThrows(() => slot.inst.digest(), `${label} final digest on destroyed`);
        } else if (!slot.finished) {
          const expected = freshOutput(slot.absorbed);
          const actual = slot.inst.digest();
          assertBytesEqual(actual, expected, `${label} final digest`);
          lastOutput = actual;
        } else if (desc.canXOF) {
          const tail = slot.inst.xof(16);
          const expected = freshOutput(slot.absorbed, slot.squeezed + 16).subarray(slot.squeezed);
          assertBytesEqual(tail, expected, `${label} final xof tail`);
          slot.inst.destroy();
          lastOutput = tail;
        }
      }
      for (const w of desc.wrappedInputs) assertUnmodified(w, label);
      return lastOutput;
    },
    negativeHash(testcase) {
      const { kind, targetIndex = 0, message } = testcase;
      const offset = testcase.offset ?? 0;
      const asBufferFlag = Boolean(testcase.asBuffer);
      const label = `NegativeHash/${kind}#${targetIndex}`;

      if (kind === 'wrongType') {
        const badValues = ['not-bytes', null, undefined, 42, {}, new Uint32Array(4), [1, 2, 3]];
        const bad = badValues[targetIndex % badValues.length];
        const calls = [
          () => sha2.sha256(bad),
          () => sha3.sha3_256(bad),
          () => blake2.blake2b(bad),
          () => blake2.blake2s(bad),
          () => blake3Module.blake3(bad),
          () => blake1Module.blake256(bad),
          () => sha3AddonsModule.cshake128(bad),
          () => sha3AddonsModule.kt128(bad),
          () => sha3AddonsModule.kmac128(bad, new Uint8Array(1)),
          () => hmacModule.hmac(sha2.sha256, bad, new Uint8Array(1)),
          () => hkdfModule.hkdf(sha2.sha256, bad, new Uint8Array(4), new Uint8Array(4), 16),
          () => utilsModule.bytesToHex(bad),
          () => utilsModule.copyBytes(bad),
          () => utilsModule.concatBytes(bad),
        ];
        assertThrows(calls[targetIndex % calls.length], `${label} primary`);
        assertThrows(calls[(targetIndex + 5) % calls.length], `${label} secondary`);
        if (typeof bad !== 'string') {
          assertThrows(() => utilsModule.hexToBytes(bad), `${label} hexToBytes`);
          assertThrows(() => utilsModule.utf8ToBytes(bad), `${label} utf8ToBytes`);
        }
        assertThrows(() => utilsModule.checkOpts({ a: 1 }, null), `${label} checkOpts(null)`);
        assertThrows(() => utilsModule.checkOpts({ a: 1 }, []), `${label} checkOpts([])`);
      } else if (kind === 'badLength') {
        const calls = [
          () => sha2.sha256.create().update(message).digestInto(new Uint8Array(31)),
          () => sha3.sha3_256.create().update(message).digestInto(new Uint8Array(31)),
          () => blake2.blake2s(message, { dkLen: 0 }),
          () => blake2.blake2s(message, { dkLen: 33 }),
          () => blake2.blake2s(message, { key: new Uint8Array(0) }),
          () => blake2.blake2s(message, { salt: new Uint8Array(7) }),
          () => blake2.blake2s(message, { personalization: new Uint8Array(9) }),
          () => blake2.blake2b(message, { dkLen: 0 }),
          () => blake2.blake2b(message, { dkLen: 65 }),
          () => blake2.blake2b(message, { key: new Uint8Array(0) }),
          () => blake2.blake2b(message, { salt: new Uint8Array(15) }),
          () => blake2.blake2b(message, { personalization: new Uint8Array(17) }),
          () => blake3Module.blake3(message, { key: new Uint8Array(31) }),
          () => blake1Module.blake256(message, { salt: new Uint8Array(15) }),
          () => blake1Module.blake512(message, { salt: new Uint8Array(31) }),
          () => sha3.keccakP(new Uint32Array(49), 24),
          () => argon2.argon2id(message, new Uint8Array(7), { t: 1, m: 8, p: 1, dkLen: 16 }),
          () => argon2.argon2id(message, new Uint8Array(8), { t: 1, m: 8, p: 1, dkLen: 3 }),
          () => utilsModule.hexToBytes('abc'),
          () => utilsModule.hexToBytes('zzzz'),
        ];
        assertThrows(calls[targetIndex % calls.length], `${label} primary`);
        assertThrows(calls[(targetIndex + 7) % calls.length], `${label} secondary`);
      } else if (kind === 'badParams') {
        const calls = [
          () => blake3Module.blake3(message, { key: new Uint8Array(32), context: new Uint8Array(4) }),
          () => sha3AddonsModule.turboshake128(message, { D: 0 }),
          () => sha3AddonsModule.turboshake256(message, { D: 0x80 }),
          () => sha3.keccakP(new Uint32Array(50), 0),
          () => sha3.keccakP(new Uint32Array(50), 25),
          () => sha3AddonsModule.keccakprg(256),
          () => sha3AddonsModule.keccakprg(0),
          () => sha3AddonsModule.parallelhash128(message, { blockLen: 0 }),
          () => scryptModule.scrypt(message, new Uint8Array(8), { N: 3, r: 1, p: 1, dkLen: 16 }),
          () => scryptModule.scrypt(message, new Uint8Array(8), { N: 2, r: 0, p: 1, dkLen: 16 }),
          () => pbkdf2Module.pbkdf2(sha2.sha256, message, new Uint8Array(8), { c: 0, dkLen: 16 }),
          () => pbkdf2Module.pbkdf2(sha2.sha256, message, new Uint8Array(8), { c: 1, dkLen: 0 }),
          () => argon2.argon2id(message, new Uint8Array(8), { t: 1, m: 8, p: 1, version: 0x11 }),
          () => argon2.argon2id(message, new Uint8Array(8), { t: 1, m: 4, p: 1 }),
          () => hkdfModule.hkdf(sha2.sha256, message, new Uint8Array(4), new Uint8Array(4), 255 * 32 + 1),
        ];
        assertThrows(calls[targetIndex % calls.length], `${label} primary`);
        assertThrows(calls[(targetIndex + 4) % calls.length], `${label} secondary`);
      } else if (kind === 'detachedBuffer') {
        const raw = new Uint8Array(Math.max(64, message.length));
        raw.set(message);
        structuredClone(raw.buffer, { transfer: [raw.buffer] });
        if (raw.byteLength !== 0) throw new Error('expected detached buffer to have zero byteLength');
        const candidates = [sha2.sha256, sha3.sha3_256, blake2.blake2b, blake3Module.blake3, sha3AddonsModule.cshake128];
        const fn = candidates[targetIndex % candidates.length];
        try {
          const out = fn(raw);
          assertBytesEqual(out, fn(new Uint8Array(0)), `${label} detached input`);
        } catch {
          // Throwing cleanly on a detached view is also valid.
        }
        assertThrows(() => fn.create().update(message).digestInto(raw), `${label} digestInto detached`);
      } else if (kind === 'protoPollution') {
        const baselineSha256 = sha2.sha256(message);
        const baselineBlake3 = blake3Module.blake3(message, { dkLen: 32 });
        const baselineCshake = sha3AddonsModule.cshake128(message, { dkLen: 32 });
        const pollutedOpts = JSON.parse('{"__proto__":{"polluted":true}}');
        Object.prototype.__noblefuzzPolluted = 12345;
        try {
          assertBytesEqual(sha2.sha256(message), baselineSha256, `${label} sha256`);
          assertBytesEqual(blake3Module.blake3(message, { dkLen: 32 }), baselineBlake3, `${label} blake3`);
          assertBytesEqual(sha3AddonsModule.cshake128(message, { dkLen: 32 }), baselineCshake, `${label} cshake128`);
          try {
            assertBytesEqual(blake3Module.blake3(message, pollutedOpts), blake3Module.blake3(message), `${label} json __proto__`);
          } catch (error) {
            if (!(error instanceof TypeError)) throw error;
          }
          try {
            const merged = utilsModule.checkOpts({ a: 1 }, pollutedOpts);
            if (merged.a !== 1) throw new Error(`${label} checkOpts corrupted`);
          } catch (error) {
            if (!(error instanceof TypeError)) throw error;
          }
        } finally {
          delete Object.prototype.__noblefuzzPolluted;
        }
      } else if (kind === 'useAfterDestroy') {
        const factories = [
          () => sha2.sha256.create(),
          () => sha2.sha512.create(),
          () => sha3.sha3_256.create(),
          () => sha3.shake128.create(),
          () => blake2.blake2s.create(),
          () => blake2.blake2b.create(),
          () => blake3Module.blake3.create(),
          () => blake1Module.blake256.create(),
          () => hmacModule.hmac.create(sha2.sha256, Uint8Array.of(1, 2, 3)),
          () => sha3AddonsModule.cshake128.create(),
          () => sha3AddonsModule.kt128.create(),
          () => sha3AddonsModule.kmac128.create(Uint8Array.of(1, 2, 3)),
          () => sha3AddonsModule.tuplehash128.create(),
          () => sha3AddonsModule.parallelhash128.create(),
        ];
        const inst = factories[targetIndex % factories.length]();
        inst.update(message);
        inst.destroy();
        assertThrows(() => inst.update(Uint8Array.of(1)), `${label} update`);
        assertThrows(() => inst.digest(), `${label} digest`);
        assertThrows(() => inst.digestInto(new Uint8Array(inst.outputLen)), `${label} digestInto`);
        if (inst.canXOF && typeof inst.xof === 'function') {
          assertThrows(() => inst.xof(1), `${label} xof`);
          assertThrows(() => inst.xofInto(new Uint8Array(1)), `${label} xofInto`);
        }
        if (typeof inst.reset === 'function') {
          assertThrows(() => inst.reset(), `${label} reset`);
        }
      } else if (kind === 'aliasedOutput') {
        const candidates = [
          { fn: sha2.sha256, aligned: false },
          { fn: sha2.sha512, aligned: false },
          { fn: sha3.sha3_256, aligned: false },
          { fn: sha3.shake128, aligned: false, xof: true },
          { fn: blake2.blake2s, aligned: true },
          { fn: blake2.blake2b, aligned: true },
          { fn: blake3Module.blake3, aligned: false, xof: true },
          { fn: blake1Module.blake256, aligned: false },
          { fn: sha3AddonsModule.cshake128, aligned: false, xof: true },
        ];
        const entry = candidates[targetIndex % candidates.length];
        const outLen = entry.fn.outputLen;
        const size = Math.max(message.length, outLen);
        const bufOffset = entry.aligned ? 0 : offset;
        const backing = new Uint8Array(8 + bufOffset + size + 8);
        backing.fill(0xa5);
        const shared = asBufferFlag
          ? Buffer.from(backing.buffer, 8 + bufOffset, size)
          : backing.subarray(8 + bufOffset, 8 + bufOffset + size);
        shared.fill(0);
        shared.set(message);
        const expected = entry.fn(Uint8Array.from(shared));
        const h = entry.fn.create();
        h.update(shared);
        h.digestInto(shared.subarray(0, outLen));
        assertBytesEqual(shared.subarray(0, outLen), expected, `${label} aliased digestInto`);
        if (entry.xof) {
          shared.fill(0);
          shared.set(message);
          const xofLen = Math.min(size, 48);
          const expectedXof = entry.fn(Uint8Array.from(shared), { dkLen: xofLen });
          const hx = entry.fn.create();
          hx.update(shared);
          hx.xofInto(shared.subarray(0, xofLen));
          assertBytesEqual(shared.subarray(0, xofLen), expectedXof, `${label} aliased xofInto`);
          hx.destroy();
        }
      } else if (kind === 'unknownOpt') {
        const extra = { bogusNobleOpt: 42 };
        const pairs = [
          [() => blake2.blake2s(message, { dkLen: 24, ...extra }), () => blake2.blake2s(message, { dkLen: 24 })],
          [() => blake2.blake2b(message, { dkLen: 32, ...extra }), () => blake2.blake2b(message, { dkLen: 32 })],
          [() => blake3Module.blake3(message, { dkLen: 40, ...extra }), () => blake3Module.blake3(message, { dkLen: 40 })],
          [() => sha3.shake128(message, { dkLen: 32, ...extra }), () => sha3.shake128(message, { dkLen: 32 })],
          [() => sha3AddonsModule.cshake128(message, { dkLen: 24, ...extra }), () => sha3AddonsModule.cshake128(message, { dkLen: 24 })],
          [() => sha3AddonsModule.turboshake128(message, { dkLen: 24, ...extra }), () => sha3AddonsModule.turboshake128(message, { dkLen: 24 })],
          [() => sha3AddonsModule.kt128(message, { dkLen: 24, ...extra }), () => sha3AddonsModule.kt128(message, { dkLen: 24 })],
          [() => pbkdf2Module.pbkdf2(sha2.sha256, message, Uint8Array.of(1, 2, 3, 4), { c: 1, dkLen: 16, ...extra }),
            () => pbkdf2Module.pbkdf2(sha2.sha256, message, Uint8Array.of(1, 2, 3, 4), { c: 1, dkLen: 16 })],
          [() => scryptModule.scrypt(message, Uint8Array.of(1, 2, 3, 4), { N: 2, r: 1, p: 1, dkLen: 16, ...extra }),
            () => scryptModule.scrypt(message, Uint8Array.of(1, 2, 3, 4), { N: 2, r: 1, p: 1, dkLen: 16 })],
          [() => argon2.argon2id(message, new Uint8Array(8).fill(7), { t: 1, m: 8, p: 1, dkLen: 16, ...extra }),
            () => argon2.argon2id(message, new Uint8Array(8).fill(7), { t: 1, m: 8, p: 1, dkLen: 16 })],
        ];
        const [withExtra, cleanFn] = pairs[targetIndex % pairs.length];
        const expected = cleanFn();
        try {
          const actual = withExtra();
          assertBytesEqual(actual, expected, `${label} unknownOpt`);
        } catch {
          // Strict rejection of unknown options is also valid.
        }
        assertThrows(() => blake2.blake2b(message, 42), `${label} non-object opts`);
      } else {
        throw new Error(`unsupported NegativeHash kind ${kind}`);
      }

      // Poisoning sentinel check: verify normal calls remain clean after negative inputs.
      const sentinel = sha2.sha256(message);
      assertOwnedOutput(sentinel, [message], `${label} post-check sha256`);
      assertBytesEqual(sentinel, sha2.sha256.create().update(message).digest(), `${label} post-check sha256`);
      assertBytesEqual(sha3.sha3_256(message), sha3.sha3_256.create().update(message).digest(), `${label} post-check sha3_256`);
      assertBytesEqual(blake3Module.blake3(message), blake3Module.blake3.create().update(message).digest(), `${label} post-check blake3`);
      return sentinel;
    },
  };
}
