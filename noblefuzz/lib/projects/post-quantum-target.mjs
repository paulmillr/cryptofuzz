import {
  createHash,
  createPrivateKey,
  createPublicKey,
  decapsulate,
  encapsulate,
  sign as nativeSign,
  verify as nativeVerify,
} from 'node:crypto';
import { ed25519 } from '@noble/curves/ed25519.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { shake128_32, shake256, shake256_64 } from '@noble/hashes/sha3.js';
import {
  createFalcon1024,
  createFalcon512,
  createFalconPadded1024,
  createFalconPadded512,
} from '@oqs/liboqs-js';
import { assertOwnedOutput, assertUnmodified, wrapBytes } from '../layout.mjs';
import { packageImporter } from '../package-importer.mjs';

const PREHASH_MAP = new Map([
  ['sha256', sha256],
  ['sha512', sha512],
  ['shake128_32', shake128_32],
  ['shake256_64', shake256_64],
]);

const ALGORAND_DET_MAGIC = new TextEncoder().encode('FALCON_DET');

function equalBytes(actual, expected, label, testcase) {
  if (!Buffer.from(actual).equals(Buffer.from(expected))) {
    const error = new Error(`${label} mismatch for ${testcase.operation}/${testcase.algorithm}`);
    error.actual = Buffer.from(actual).toString('hex');
    error.expected = Buffer.from(expected).toString('hex');
    throw error;
  }
}

function assert(value, label, testcase) {
  if (!value) throw new Error(`${label} failed for ${testcase.operation}/${testcase.algorithm}`);
}

function attempt(call) {
  try {
    return { accepted: true, value: call() };
  } catch (error) {
    return { accepted: false, error };
  }
}

function rawOutcome(accepted, value) {
  return { outcome: accepted ? 'accept' : 'reject', value };
}

function b64(bytes) {
  return Buffer.from(bytes).toString('base64url');
}

function nativePrivate(info, keys, seed) {
  if (info.nativeAlg === undefined) return;
  const privateBytes = info.kind === 'kem' || info.family === 'ML-DSA' ? seed : keys.secretKey;
  return createPrivateKey({
    format: 'jwk',
    key: { kty: 'AKP', alg: info.nativeAlg, pub: b64(keys.publicKey), priv: b64(privateBytes) },
  });
}

function nativePublic(nativeAlg, publicKey) {
  return createPublicKey({
    format: 'jwk',
    key: { kty: 'AKP', alg: nativeAlg, pub: b64(publicKey) },
  });
}

function fixedRandom(entropy) {
  return (length) => {
    const result = new Uint8Array(length);
    if (entropy.length === 0) return result;
    for (let index = 0; index < length; index++) result[index] = entropy[index % entropy.length];
    return result;
  };
}

function signatureOptions(info, testcase, signing, views = {}) {
  const context = views.context ?? testcase.context;
  const entropy = views.entropy ?? testcase.entropy;
  if (info.family === 'Hybrid') return {};
  if (info.family === 'Falcon') {
    if (!signing) return {};
    const mode = testcase.entropyMode ?? 'random';
    if (mode === 'deterministic') return { extraEntropy: false };
    if (mode === 'hedged') return { extraEntropy: entropy };
    return { random: fixedRandom(entropy) };
  }
  if (!signing) return { context };
  const mode = testcase.entropyMode ?? 'hedged';
  return { context, extraEntropy: mode === 'deterministic' ? false : entropy };
}

function layoutParams(testcase) {
  return {
    offset: testcase.offset ?? 0,
    asBuffer: testcase.asBuffer ?? false,
  };
}

function algorandDetSalt(logn) {
  const salt = new Uint8Array(40);
  salt[0] = 0;
  salt[1] = logn;
  salt.set(ALGORAND_DET_MAGIC, 2);
  return salt;
}

function isAlgorandDetSalt(signature, logn) {
  if (signature.length < 41) return false;
  return Buffer.from(signature.subarray(1, 41)).equals(Buffer.from(algorandDetSalt(logn)));
}

function computeExternalMu(publicKey, message, context) {
  const tr = createHash('shake256', { outputLength: 64 }).update(publicKey).digest();
  return Uint8Array.from(
    createHash('shake256', { outputLength: 64 })
      .update(tr)
      .update(Uint8Array.of(0, context.length))
      .update(context)
      .update(message)
      .digest(),
  );
}

function verifyCombinedNative(info, message, publicKey, signature) {
  const { dsaPkLen, dsaSigLen } = info.combined;
  const dsaPk = publicKey.subarray(0, dsaPkLen);
  const edPk = publicKey.subarray(dsaPkLen);
  const dsaSig = signature.subarray(0, dsaSigLen);
  const edSig = signature.subarray(dsaSigLen);
  const nodeDsaPub = nativePublic('ML-DSA-44', dsaPk);
  const nodeEdPub = createPublicKey({
    format: 'jwk',
    key: { kty: 'OKP', crv: 'Ed25519', x: b64(edPk) },
  });
  return nativeVerify(null, message, nodeDsaPub, dsaSig) && nativeVerify(null, message, nodeEdPub, edSig);
}

function checkMlKemSecretKeyHash(info, secretKey, testcase) {
  const pkLen = info.implementation.lengths.publicKey;
  const ekStart = secretKey.length - 64 - pkLen;
  if (ekStart < 0) return;
  const ek = secretKey.subarray(ekStart, secretKey.length - 64);
  const storedHash = secretKey.subarray(secretKey.length - 64, secretKey.length - 32);
  const expectedHash = createHash('sha3-256').update(ek).digest();
  equalBytes(storedHash, expectedHash, 'ML-KEM decapsulate accepted damaged H(ek)', testcase);
}

function executeKemWebCrypto(info, testcase, keys, result, damaged, rejectedSecret) {
  return (async () => {
    const wc = info.webcrypto;
    const wcKeys = await wc.keygen(testcase.seed);
    equalBytes(wcKeys.publicKey, keys.publicKey, 'WebCrypto KEM keygen public key', testcase);
    const wcPub = await wc.getPublicKey(wcKeys.secretKey);
    equalBytes(wcPub, keys.publicKey, 'WebCrypto KEM getPublicKey', testcase);
    if (result !== undefined) {
      const wcDec = await wc.decapsulate(result.cipherText, wcKeys.secretKey);
      equalBytes(wcDec, result.sharedSecret, 'WebCrypto KEM decapsulate pure-JS ciphertext', testcase);
      const wcEnc = await wc.encapsulate(keys.publicKey);
      const jsDec = info.implementation.decapsulate(wcEnc.cipherText, keys.secretKey);
      equalBytes(jsDec, wcEnc.sharedSecret, 'pure-JS KEM decapsulate WebCrypto ciphertext', testcase);
      const wcRej = await wc.decapsulate(damaged, wcKeys.secretKey);
      equalBytes(wcRej, rejectedSecret, 'WebCrypto KEM implicit rejection interop', testcase);
      return result.cipherText;
    }
    return keys.publicKey;
  })();
}

function executeKem(info, testcase, capabilities) {
  const kem = info.implementation;
  const { offset, asBuffer } = layoutParams(testcase);
  const ownSharedSecret = capabilities.ownsMlKemSharedSecret || info.family !== 'ML-KEM';
  const seedW = wrapBytes(testcase.seed, offset, asBuffer);
  const keys = kem.keygen(seedW.view);
  assertUnmodified(seedW, `${testcase.algorithm} keygen seed`);
  assertOwnedOutput(keys.publicKey, [seedW.view], `${testcase.algorithm} keygen publicKey`);
  assertOwnedOutput(keys.secretKey, [seedW.view], `${testcase.algorithm} keygen secretKey`);

  const skW = wrapBytes(keys.secretKey, offset, asBuffer);
  const derivedPk = kem.getPublicKey(skW.view);
  assertUnmodified(skW, `${testcase.algorithm} getPublicKey secretKey`);
  assertOwnedOutput(derivedPk, [skW.view], `${testcase.algorithm} getPublicKey`);
  equalBytes(derivedPk, keys.publicKey, 'KEM secret/public derivation', testcase);

  const nativeKey = nativePrivate(info, keys, testcase.seed);
  if (testcase.operation === 'KEM_KeyGen') {
    if (nativeKey !== undefined) {
      const exported = nativeKey.export({ format: 'jwk' });
      equalBytes(Buffer.from(exported.pub, 'base64url'), keys.publicKey, 'Node native KEM public key', testcase);
    }
    if (info.webcrypto !== undefined && testcase.webcrypto === true) {
      return executeKemWebCrypto(info, testcase, keys);
    }
    return keys.publicKey;
  }

  const pkW = wrapBytes(keys.publicKey, offset, asBuffer);
  const coinsW = wrapBytes(testcase.coins, offset, asBuffer);
  const result = kem.encapsulate(pkW.view, coinsW.view);
  assertUnmodified(pkW, `${testcase.algorithm} encapsulate publicKey`);
  assertUnmodified(coinsW, `${testcase.algorithm} encapsulate coins`);
  assertOwnedOutput(result.cipherText, [pkW.view, coinsW.view], `${testcase.algorithm} encapsulate cipherText`);
  if (ownSharedSecret) {
    assertOwnedOutput(result.sharedSecret, [pkW.view, coinsW.view], `${testcase.algorithm} encapsulate sharedSecret`);
  }

  const ctW = wrapBytes(result.cipherText, offset, asBuffer);
  const recovered = kem.decapsulate(ctW.view, skW.view);
  assertUnmodified(ctW, `${testcase.algorithm} decapsulate cipherText`);
  assertUnmodified(skW, `${testcase.algorithm} decapsulate secretKey`);
  if (ownSharedSecret) {
    assertOwnedOutput(recovered, [ctW.view, skW.view], `${testcase.algorithm} decapsulate sharedSecret`);
  }
  equalBytes(recovered, result.sharedSecret, 'KEM round-trip', testcase);

  const damaged = Uint8Array.from(result.cipherText);
  damaged[0] ^= 1;
  const damagedW = wrapBytes(damaged, offset, asBuffer);
  const rejectedSecret = kem.decapsulate(damagedW.view, skW.view);
  assertUnmodified(damagedW, `${testcase.algorithm} decapsulate damaged cipherText`);
  assertUnmodified(skW, `${testcase.algorithm} decapsulate damaged secretKey`);
  if (ownSharedSecret) {
    assertOwnedOutput(rejectedSecret, [damagedW.view, skW.view], `${testcase.algorithm} implicit reject sharedSecret`);
  }
  assert(!Buffer.from(rejectedSecret).equals(Buffer.from(result.sharedSecret)),
    'modified-ciphertext implicit rejection', testcase);

  if (typeof kem.prepare === 'function') {
    const prep = kem.prepare(pkW.view);
    assertUnmodified(pkW, `${testcase.algorithm} prepare publicKey`);
    equalBytes(prep.publicKey, keys.publicKey, 'ML-KEM prepare publicKey', testcase);
    assertOwnedOutput(prep.publicKey, [pkW.view], `${testcase.algorithm} prepare publicKey`);

    const prepEnc = prep.encapsulate(coinsW.view);
    assertUnmodified(coinsW, `${testcase.algorithm} prepare encapsulate coins`);
    equalBytes(prepEnc.cipherText, result.cipherText, 'ML-KEM prepare encapsulate cipherText', testcase);
    equalBytes(prepEnc.sharedSecret, result.sharedSecret, 'ML-KEM prepare encapsulate sharedSecret', testcase);
    if (ownSharedSecret) {
      assertOwnedOutput(prepEnc.sharedSecret, [coinsW.view], `${testcase.algorithm} prepare encapsulate sharedSecret`);
    }

    const prepDec = prep.decapsulate(ctW.view, skW.view);
    assertUnmodified(ctW, `${testcase.algorithm} prepare decapsulate cipherText`);
    assertUnmodified(skW, `${testcase.algorithm} prepare decapsulate secretKey`);
    equalBytes(prepDec, result.sharedSecret, 'ML-KEM prepare decapsulate', testcase);
    if (ownSharedSecret) {
      assertOwnedOutput(prepDec, [ctW.view, skW.view], `${testcase.algorithm} prepare decapsulate sharedSecret`);
    }

    const prepRej = prep.decapsulate(damagedW.view, skW.view);
    equalBytes(prepRej, rejectedSecret, 'ML-KEM prepare implicit rejection', testcase);

    prep.clean();
    if (capabilities.prepareCleanThrows) {
      assert(!attempt(() => prep.encapsulate(coinsW.view)).accepted,
        'ML-KEM prepared encapsulate after clean() must throw', testcase);
      assert(!attempt(() => prep.decapsulate(ctW.view, skW.view)).accepted,
        'ML-KEM prepared decapsulate after clean() must throw', testcase);
    }
  }

  if (nativeKey !== undefined) {
    equalBytes(decapsulate(nativeKey, result.cipherText), result.sharedSecret,
      'Node native KEM decapsulation oracle', testcase);
    equalBytes(decapsulate(nativeKey, damaged), rejectedSecret,
      'Node native KEM implicit-rejection oracle', testcase);
    const nativeResult = encapsulate(nativeKey);
    equalBytes(kem.decapsulate(nativeResult.ciphertext, keys.secretKey), nativeResult.sharedKey,
      'Node native KEM encapsulation oracle', testcase);
  }

  if (info.webcrypto !== undefined && testcase.webcrypto === true) {
    return executeKemWebCrypto(info, testcase, keys, result, damaged, rejectedSecret);
  }
  return result.cipherText;
}

function executeSignature(info, testcase, capabilities) {
  const signer = info.implementation;
  const { offset, asBuffer } = layoutParams(testcase);
  const seedW = wrapBytes(testcase.seed, offset, asBuffer);
  const keys = signer.keygen(seedW.view);
  assertUnmodified(seedW, `${testcase.algorithm} keygen seed`);
  assertOwnedOutput(keys.publicKey, [seedW.view], `${testcase.algorithm} keygen publicKey`);
  assertOwnedOutput(keys.secretKey, [seedW.view], `${testcase.algorithm} keygen secretKey`);

  const skW = wrapBytes(keys.secretKey, offset, asBuffer);
  const derivedPk = signer.getPublicKey(skW.view);
  assertUnmodified(skW, `${testcase.algorithm} getPublicKey secretKey`);
  assertOwnedOutput(derivedPk, [skW.view], `${testcase.algorithm} getPublicKey`);
  equalBytes(derivedPk, keys.publicKey, 'signature secret/public derivation', testcase);

  const nativeKey = nativePrivate(info, keys, testcase.seed);
  if (testcase.operation === 'PQSIG_KeyGen') {
    if (nativeKey !== undefined) {
      const exported = nativeKey.export({ format: 'jwk' });
      equalBytes(Buffer.from(exported.pub, 'base64url'), keys.publicKey, 'Node native signature public key', testcase);
    }
    return keys.publicKey;
  }

  const msgW = wrapBytes(testcase.message, offset, asBuffer);
  const ctxW = wrapBytes(testcase.context, offset, asBuffer);
  const entW = wrapBytes(testcase.entropy, offset, asBuffer);
  const pkW = wrapBytes(keys.publicKey, offset, asBuffer);
  const checkEntropyUnmodified = capabilities.preservesFalconExtraEntropy
    || info.family !== 'Falcon'
    || testcase.entropyMode !== 'hedged';
  const signOpts = signatureOptions(info, testcase, true, {
    context: ctxW.view,
    entropy: checkEntropyUnmodified ? entW.view : Uint8Array.from(testcase.entropy),
  });
  const verOpts = signatureOptions(info, testcase, false, { context: ctxW.view });

  const signature = signer.sign(msgW.view, skW.view, signOpts);
  assertUnmodified(msgW, `${testcase.algorithm} sign message`);
  assertUnmodified(skW, `${testcase.algorithm} sign secretKey`);
  assertUnmodified(ctxW, `${testcase.algorithm} sign context`);
  if (checkEntropyUnmodified) assertUnmodified(entW, `${testcase.algorithm} sign entropy`);
  assertOwnedOutput(signature, [msgW.view, skW.view, ctxW.view, entW.view], `${testcase.algorithm} sign`);

  const sigW = wrapBytes(signature, offset, asBuffer);
  assert(signer.verify(sigW.view, msgW.view, pkW.view, verOpts), 'signature round-trip', testcase);
  assertUnmodified(sigW, `${testcase.algorithm} verify signature`);
  assertUnmodified(msgW, `${testcase.algorithm} verify message`);
  assertUnmodified(pkW, `${testcase.algorithm} verify publicKey`);
  assertUnmodified(ctxW, `${testcase.algorithm} verify context`);

  if (testcase.entropyMode === 'deterministic' && info.family !== 'Hybrid') {
    const repeat = signer.sign(msgW.view, skW.view, signOpts);
    equalBytes(repeat, signature, 'deterministic signature reproducibility', testcase);
    if (info.family === 'Falcon' && !info.padded && capabilities.hasAlgorandDetFalcon) {
      assert(isAlgorandDetSalt(signature, info.logn), 'Algorand deterministic Falcon salt header', testcase);
    }
  } else if (info.family === 'Falcon' && testcase.entropyMode === 'hedged') {
    const repeatOpts = signatureOptions(info, testcase, true, {
      context: ctxW.view,
      entropy: checkEntropyUnmodified ? entW.view : Uint8Array.from(testcase.entropy),
    });
    const repeat = signer.sign(msgW.view, skW.view, repeatOpts);
    equalBytes(repeat, signature, 'hedged Falcon signature reproducibility', testcase);
  }

  const damagedMsg = testcase.message.length === 0 ? Uint8Array.of(1) : Uint8Array.from(testcase.message);
  if (testcase.message.length > 0) damagedMsg[0] ^= 1;
  assert(!signer.verify(sigW.view, damagedMsg, pkW.view, verOpts), 'modified-message rejection', testcase);

  const damagedSignature = Uint8Array.from(signature);
  damagedSignature[bytesIndex(testcase.entropy, damagedSignature.length)] ^= 1;
  const damagedCheck = attempt(() => signer.verify(damagedSignature, msgW.view, pkW.view, verOpts));
  assert(!(damagedCheck.accepted && damagedCheck.value === true), 'modified-signature rejection', testcase);

  if (info.family === 'Hybrid' && info.combined !== undefined) {
    // Also mutate the classical Ed25519 signature tail independently to guarantee both halves are checked.
    const damagedTail = Uint8Array.from(signature);
    damagedTail[damagedTail.length - 1] ^= 1;
    const tailCheck = attempt(() => signer.verify(damagedTail, msgW.view, pkW.view, verOpts));
    assert(!(tailCheck.accepted && tailCheck.value === true), 'combined signature tail rejection', testcase);
    assert(verifyCombinedNative(info, testcase.message, keys.publicKey, signature),
      'Node native combined signature oracle', testcase);
  }

  if (nativeKey !== undefined) {
    assert(nativeVerify(null, testcase.message, { key: nativeKey, context: testcase.context }, signature),
      'Node native signature verification oracle', testcase);
    const nativeSignature = nativeSign(null, testcase.message, { key: nativeKey, context: testcase.context });
    assert(signer.verify(nativeSignature, testcase.message, keys.publicKey, { context: testcase.context }),
      'Node native signature generation oracle', testcase);
  }

  if (info.oqs !== undefined) {
    assert(info.oqs.verify(testcase.message, signature, keys.publicKey),
      'liboqs WASM Falcon verification oracle', testcase);
    const oqsKeys = info.oqs.generateKeyPair();
    const oqsSignature = info.oqs.sign(testcase.message, oqsKeys.secretKey);
    assert(signer.verify(oqsSignature, testcase.message, oqsKeys.publicKey),
      'liboqs WASM Falcon signing oracle', testcase);
  }

  if (info.family === 'Falcon' && signer.attached !== undefined) {
    const attachedOpts = signatureOptions(info, testcase, true, {
      context: ctxW.view,
      entropy: checkEntropyUnmodified ? entW.view : Uint8Array.from(testcase.entropy),
    });
    const sealed = signer.attached.seal(msgW.view, skW.view, attachedOpts);
    assertUnmodified(msgW, `${testcase.algorithm} attached.seal message`);
    assertUnmodified(skW, `${testcase.algorithm} attached.seal secretKey`);
    if (checkEntropyUnmodified) assertUnmodified(entW, `${testcase.algorithm} attached.seal entropy`);
    assertOwnedOutput(sealed, [msgW.view, skW.view], `${testcase.algorithm} attached.seal`);
    if (testcase.entropyMode === 'deterministic') {
      const sealedRepeat = signer.attached.seal(msgW.view, skW.view, attachedOpts);
      equalBytes(sealedRepeat, sealed, 'deterministic Falcon attached.seal reproducibility', testcase);
    }
    const sealedW = wrapBytes(sealed, offset, asBuffer);
    const opened = signer.attached.open(sealedW.view, pkW.view);
    assertUnmodified(sealedW, `${testcase.algorithm} attached.open signature`);
    assertUnmodified(pkW, `${testcase.algorithm} attached.open publicKey`);
    if (capabilities.ownsFalconAttachedOpen) {
      assertOwnedOutput(opened, [sealedW.view, pkW.view], `${testcase.algorithm} attached.open`);
    } else {
      assert(opened instanceof Uint8Array, `${testcase.algorithm} attached.open output type`, testcase);
    }
    equalBytes(opened, testcase.message, 'Falcon attached seal/open round-trip', testcase);

    // Tamper length prefix, nonce, message (if any), header, and s2 tail: every copy must throw.
    const tamperPositions = new Set([0, 2, 42, 42 + testcase.message.length, sealed.length - 1]);
    for (const pos of tamperPositions) {
      if (pos < 0 || pos >= sealed.length) continue;
      const tampered = Uint8Array.from(sealed);
      tampered[pos] ^= 1;
      const openAttempt = attempt(() => signer.attached.open(tampered, pkW.view));
      assert(!openAttempt.accepted, `Falcon attached.open accepted tampered byte at ${pos}`, testcase);
    }
  }

  if (info.family === 'ML-DSA' && typeof signer.internal?.sign === 'function' && typeof signer.internal?.verify === 'function') {
    const mu = computeExternalMu(keys.publicKey, testcase.message, testcase.context);
    const muW = wrapBytes(mu, offset, asBuffer);
    const muSignOpts = {
      externalMu: true,
      extraEntropy: (testcase.entropyMode ?? 'hedged') === 'deterministic' ? false : entW.view,
    };
    const muSig = signer.internal.sign(muW.view, skW.view, muSignOpts);
    assertUnmodified(muW, `${testcase.algorithm} internal.sign externalMu`);
    assertUnmodified(skW, `${testcase.algorithm} internal.sign secretKey`);
    assertOwnedOutput(muSig, [muW.view, skW.view], `${testcase.algorithm} internal.sign externalMu`);
    equalBytes(muSig, signature, 'ML-DSA externalMu signature equivalence', testcase);
    assert(signer.internal.verify(muSig, muW.view, pkW.view, { externalMu: true }),
      'ML-DSA externalMu verification', testcase);
    const badMu = Uint8Array.from(mu);
    badMu[0] ^= 1;
    assert(!signer.internal.verify(muSig, badMu, pkW.view, { externalMu: true }),
      'ML-DSA externalMu modified-mu rejection', testcase);
  }

  if (testcase.prehash !== undefined && typeof signer.prehash === 'function' && info.prehashes.includes(testcase.prehash)) {
    const hashFn = PREHASH_MAP.get(testcase.prehash);
    const ph = signer.prehash(hashFn);
    const phSig = ph.sign(msgW.view, skW.view, signOpts);
    assertUnmodified(msgW, `${testcase.algorithm} prehash(${testcase.prehash}) sign message`);
    assertOwnedOutput(phSig, [msgW.view, skW.view], `${testcase.algorithm} prehash(${testcase.prehash}) sign`);
    assert(ph.verify(phSig, msgW.view, pkW.view, verOpts),
      `prehash(${testcase.prehash}) round-trip`, testcase);
    assert(!ph.verify(phSig, damagedMsg, pkW.view, verOpts),
      `prehash(${testcase.prehash}) modified-message rejection`, testcase);
    const damagedPhSig = Uint8Array.from(phSig);
    damagedPhSig[bytesIndex(testcase.entropy, damagedPhSig.length)] ^= 1;
    const phCheck = attempt(() => ph.verify(damagedPhSig, msgW.view, pkW.view, verOpts));
    assert(!(phCheck.accepted && phCheck.value === true),
      `prehash(${testcase.prehash}) modified-signature rejection`, testcase);
    // Domain separation: a prehash signature must not validate as a pure signature.
    assert(!signer.verify(phSig, msgW.view, pkW.view, verOpts),
      `prehash(${testcase.prehash}) domain separation against pure verify`, testcase);
  }

  return signature;
}

function materializeRawKem(info, testcase) {
  const kem = info.implementation;
  const raw = { ...testcase, mode: 'raw', matched: true };
  if (testcase.operation === 'KEM_KeyGen') return raw;
  const keys = kem.keygen(testcase.seed);
  if (testcase.operation === 'KEM_Encapsulate') raw.publicKey = Uint8Array.from(keys.publicKey);
  if (testcase.operation === 'KEM_Decapsulate') {
    const result = kem.encapsulate(keys.publicKey, testcase.coins);
    raw.secretKey = Uint8Array.from(keys.secretKey);
    raw.cipherText = Uint8Array.from(result.cipherText);
    raw.keyMutated = false;
  }
  return raw;
}

function materializeRawSignature(info, testcase) {
  const signer = info.implementation;
  const raw = { ...testcase, mode: 'raw', matched: true };
  if (testcase.operation === 'PQSIG_KeyGen') return raw;
  const keys = signer.keygen(testcase.seed);
  if (testcase.operation === 'PQSIG_Sign') raw.secretKey = Uint8Array.from(keys.secretKey);
  if (testcase.operation === 'PQSIG_Verify') {
    raw.publicKey = Uint8Array.from(keys.publicKey);
    raw.signature = Uint8Array.from(signer.sign(
      testcase.message, keys.secretKey, signatureOptions(info, testcase, true),
    ));
  }
  return raw;
}

function executeRawKem(info, testcase, capabilities) {
  const kem = info.implementation;
  const lengths = kem.lengths;
  const { offset, asBuffer } = layoutParams(testcase);
  const ownSharedSecret = capabilities.ownsMlKemSharedSecret || info.family !== 'ML-KEM';

  if (testcase.operation === 'KEM_KeyGen') {
    const seedW = wrapBytes(testcase.seed, offset, asBuffer);
    const keys = attempt(() => kem.keygen(seedW.view));
    assertUnmodified(seedW, `raw ${testcase.algorithm} keygen seed`);
    if (info.nativeAlg !== undefined && testcase.seed.length === lengths.seed) {
      assert(keys.accepted, 'raw ML-KEM keygen rejected valid-length seed', testcase);
    }
    if (!keys.accepted) return rawOutcome(false);
    assert(keys.value?.publicKey instanceof Uint8Array && keys.value?.secretKey instanceof Uint8Array,
      'raw KEM keygen output shape', testcase);
    assertOwnedOutput(keys.value.publicKey, [seedW.view], `raw ${testcase.algorithm} keygen publicKey`);
    assertOwnedOutput(keys.value.secretKey, [seedW.view], `raw ${testcase.algorithm} keygen secretKey`);
    equalBytes(kem.getPublicKey(keys.value.secretKey), keys.value.publicKey,
      'raw KEM secret/public derivation', testcase);
    if (info.nativeAlg !== undefined) {
      const nativeKey = nativePrivate(info, keys.value, testcase.seed);
      const exported = nativeKey.export({ format: 'jwk' });
      equalBytes(Buffer.from(exported.pub, 'base64url'), keys.value.publicKey,
        'raw Node native KEM public key', testcase);
    }
    return rawOutcome(true, keys.value.publicKey);
  }

  if (testcase.operation === 'KEM_Encapsulate') {
    const pkW = wrapBytes(testcase.publicKey, offset, asBuffer);
    const coinsW = wrapBytes(testcase.coins, offset, asBuffer);
    const first = attempt(() => kem.encapsulate(pkW.view, coinsW.view));
    assertUnmodified(pkW, `raw ${testcase.algorithm} encapsulate publicKey`);
    assertUnmodified(coinsW, `raw ${testcase.algorithm} encapsulate coins`);

    const coinsLen = lengths.msgRand ?? lengths.msg;
    if (info.nativeAlg !== undefined && testcase.coins.length === coinsLen) {
      const nodeAttempt = attempt(() => encapsulate(nativePublic(info.nativeAlg, testcase.publicKey)));
      assert(first.accepted === nodeAttempt.accepted,
        `raw ML-KEM encapsulate publicKey oracle mismatch (noble=${first.accepted}, node=${nodeAttempt.accepted})`,
        testcase);
    }

    if (!first.accepted) return rawOutcome(false);
    assert(first.value?.cipherText instanceof Uint8Array && first.value?.sharedSecret instanceof Uint8Array,
      'raw KEM encapsulation output shape', testcase);
    assertOwnedOutput(first.value.cipherText, [pkW.view, coinsW.view], `raw ${testcase.algorithm} encapsulate cipherText`);
    if (ownSharedSecret) {
      assertOwnedOutput(first.value.sharedSecret, [pkW.view, coinsW.view],
        `raw ${testcase.algorithm} encapsulate sharedSecret`);
    }
    const second = kem.encapsulate(pkW.view, coinsW.view);
    equalBytes(second.cipherText, first.value.cipherText, 'raw KEM deterministic ciphertext', testcase);
    equalBytes(second.sharedSecret, first.value.sharedSecret, 'raw KEM deterministic shared secret', testcase);
    if (typeof kem.prepare === 'function') {
      const prep = kem.prepare(pkW.view);
      const prepEnc = prep.encapsulate(coinsW.view);
      equalBytes(prepEnc.cipherText, first.value.cipherText, 'raw ML-KEM prepare cipherText', testcase);
      equalBytes(prepEnc.sharedSecret, first.value.sharedSecret, 'raw ML-KEM prepare sharedSecret', testcase);
      prep.clean();
    }
    return rawOutcome(true, first.value.cipherText);
  }

  const ctW = wrapBytes(testcase.cipherText, offset, asBuffer);
  const skW = wrapBytes(testcase.secretKey, offset, asBuffer);
  const first = attempt(() => kem.decapsulate(ctW.view, skW.view));
  assertUnmodified(ctW, `raw ${testcase.algorithm} decapsulate cipherText`);
  assertUnmodified(skW, `raw ${testcase.algorithm} decapsulate secretKey`);

  if (info.nativeAlg !== undefined) {
    if (testcase.keyMutated !== true && testcase.seed.length === lengths.seed && testcase.secretKey.length === lengths.secretKey) {
      const derived = kem.keygen(testcase.seed);
      if (Buffer.from(derived.secretKey).equals(Buffer.from(testcase.secretKey))) {
        const nativeKey = nativePrivate(info, derived, testcase.seed);
        if (testcase.cipherText.length === lengths.cipherText) {
          assert(first.accepted, 'raw ML-KEM decapsulate rejected valid secretKey and ciphertext length', testcase);
          const nodeSecret = decapsulate(nativeKey, testcase.cipherText);
          equalBytes(first.value, nodeSecret, 'raw ML-KEM decapsulation/implicit-rejection oracle', testcase);
        } else {
          assert(!first.accepted, 'raw ML-KEM decapsulate accepted wrong ciphertext length', testcase);
        }
      }
    }
    if (first.accepted && testcase.secretKey.length === lengths.secretKey) {
      checkMlKemSecretKeyHash(info, testcase.secretKey, testcase);
    }
  }

  if (!first.accepted) return rawOutcome(false);
  assert(first.value instanceof Uint8Array, 'raw KEM decapsulation output shape', testcase);
  if (ownSharedSecret) {
    assertOwnedOutput(first.value, [ctW.view, skW.view], `raw ${testcase.algorithm} decapsulate sharedSecret`);
  }
  equalBytes(kem.decapsulate(ctW.view, skW.view), first.value,
    'raw KEM deterministic decapsulation', testcase);
  return rawOutcome(true, first.value);
}

function executeRawSignature(info, testcase, capabilities) {
  const signer = info.implementation;
  const lengths = signer.lengths;
  const { offset, asBuffer } = layoutParams(testcase);

  if (testcase.operation === 'PQSIG_KeyGen') {
    const seedW = wrapBytes(testcase.seed, offset, asBuffer);
    const keys = attempt(() => signer.keygen(seedW.view));
    assertUnmodified(seedW, `raw ${testcase.algorithm} keygen seed`);
    if (!keys.accepted) return rawOutcome(false);
    assert(keys.value?.publicKey instanceof Uint8Array && keys.value?.secretKey instanceof Uint8Array,
      'raw signature keygen output shape', testcase);
    assertOwnedOutput(keys.value.publicKey, [seedW.view], `raw ${testcase.algorithm} keygen publicKey`);
    assertOwnedOutput(keys.value.secretKey, [seedW.view], `raw ${testcase.algorithm} keygen secretKey`);
    equalBytes(signer.getPublicKey(keys.value.secretKey), keys.value.publicKey,
      'raw signature secret/public derivation', testcase);
    if (info.nativeAlg !== undefined) {
      const nativeKey = nativePrivate(info, keys.value, testcase.seed);
      const exported = nativeKey.export({ format: 'jwk' });
      equalBytes(Buffer.from(exported.pub, 'base64url'), keys.value.publicKey,
        'raw Node native signature public key', testcase);
    }
    return rawOutcome(true, keys.value.publicKey);
  }

  if (testcase.operation === 'PQSIG_Sign') {
    const msgW = wrapBytes(testcase.message, offset, asBuffer);
    const skW = wrapBytes(testcase.secretKey, offset, asBuffer);
    const ctxW = wrapBytes(testcase.context, offset, asBuffer);
    const entW = wrapBytes(testcase.entropy, offset, asBuffer);
    const checkEntropyUnmodified = capabilities.preservesFalconExtraEntropy
      || info.family !== 'Falcon'
      || testcase.entropyMode !== 'hedged';
    const signOpts = signatureOptions(info, testcase, true, {
      context: ctxW.view,
      entropy: checkEntropyUnmodified ? entW.view : Uint8Array.from(testcase.entropy),
    });
    const signed = attempt(() => signer.sign(msgW.view, skW.view, signOpts));
    assertUnmodified(msgW, `raw ${testcase.algorithm} sign message`);
    assertUnmodified(skW, `raw ${testcase.algorithm} sign secretKey`);
    assertUnmodified(ctxW, `raw ${testcase.algorithm} sign context`);
    if (checkEntropyUnmodified) assertUnmodified(entW, `raw ${testcase.algorithm} sign entropy`);
    if (!signed.accepted) return rawOutcome(false);
    assert(signed.value instanceof Uint8Array, 'raw signature output shape', testcase);
    assertOwnedOutput(signed.value, [msgW.view, skW.view, ctxW.view, entW.view], `raw ${testcase.algorithm} sign`);
    if (testcase.matched === true) {
      const publicKey = signer.getPublicKey(skW.view);
      assert(signer.verify(signed.value, msgW.view, publicKey,
        signatureOptions(info, testcase, false, { context: ctxW.view })),
      'raw secret-key signature verification', testcase);
      if (info.nativeAlg !== undefined) {
        const nodePub = nativePublic(info.nativeAlg, publicKey);
        assert(nativeVerify(null, testcase.message, { key: nodePub, context: testcase.context }, signed.value),
          'raw Node native signature verification oracle', testcase);
      }
      if (info.oqs !== undefined) {
        assert(info.oqs.verify(testcase.message, signed.value, publicKey),
          'raw liboqs Falcon signature verification oracle', testcase);
      }
    }
    return rawOutcome(true, signed.value);
  }

  const sigW = wrapBytes(testcase.signature, offset, asBuffer);
  const msgW = wrapBytes(testcase.message, offset, asBuffer);
  const pkW = wrapBytes(testcase.publicKey, offset, asBuffer);
  const ctxW = wrapBytes(testcase.context, offset, asBuffer);
  const verified = attempt(() => signer.verify(
    sigW.view, msgW.view, pkW.view, signatureOptions(info, testcase, false, { context: ctxW.view }),
  ));
  assertUnmodified(sigW, `raw ${testcase.algorithm} verify signature`);
  assertUnmodified(msgW, `raw ${testcase.algorithm} verify message`);
  assertUnmodified(pkW, `raw ${testcase.algorithm} verify publicKey`);
  assertUnmodified(ctxW, `raw ${testcase.algorithm} verify context`);
  if (verified.accepted) {
    assert(typeof verified.value === 'boolean', 'raw signature verification result type', testcase);
  }
  const nobleValid = verified.accepted && verified.value === true;

  if (
    info.nativeAlg !== undefined
    && testcase.publicKey.length === lengths.publicKey
    && testcase.signature.length === lengths.signature
    && testcase.context.length <= 255
  ) {
    const nodeAttempt = attempt(() => nativeVerify(
      null,
      testcase.message,
      { key: nativePublic(info.nativeAlg, testcase.publicKey), context: testcase.context },
      testcase.signature,
    ));
    const nodeValid = nodeAttempt.accepted && nodeAttempt.value === true;
    assert(nobleValid === nodeValid,
      `raw ${info.family} verify oracle mismatch (noble=${nobleValid}, node=${nodeValid})`, testcase);
  }

  if (info.oqs !== undefined && testcase.publicKey.length === lengths.publicKey) {
    const oqsAttempt = attempt(() => info.oqs.verify(testcase.message, testcase.signature, testcase.publicKey));
    const oqsValid = oqsAttempt.accepted && oqsAttempt.value === true;
    assert(nobleValid === oqsValid,
      `raw Falcon verify oracle mismatch (noble=${nobleValid}, oqs=${oqsValid})`, testcase);
  }

  if (
    info.family === 'Hybrid'
    && info.combined !== undefined
    && testcase.publicKey.length === lengths.publicKey
    && testcase.signature.length === lengths.signature
  ) {
    const nodeAttempt = attempt(() => verifyCombinedNative(
      info, testcase.message, testcase.publicKey, testcase.signature,
    ));
    const nodeValid = nodeAttempt.accepted && nodeAttempt.value === true;
    if (nobleValid) {
      assert(nodeValid, 'raw combined signer accepted signature rejected by Node native oracle', testcase);
    }
    if (testcase.matched === true) {
      assert(nobleValid && nodeValid, 'raw matched combined signer verification failed', testcase);
    }
  }

  return rawOutcome(nobleValid);
}

function bytesIndex(bytes, limit) {
  let value = 0;
  for (let index = 0; index < Math.min(4, bytes.length); index++) value = (value * 256 + bytes[index]) >>> 0;
  return value % limit;
}

function prehashesFor(signer) {
  if (typeof signer.prehash !== 'function') return [];
  const supported = [];
  for (const [name, hashFn] of PREHASH_MAP) {
    if (attempt(() => signer.prehash(hashFn)).accepted) supported.push(name);
  }
  return supported;
}

export async function createPostQuantumTarget(sourceDirectory) {
  const load = await packageImporter('@noble/post-quantum', sourceDirectory);
  const [mlKem, hybrid, mlDsa, slhDsa, falcon, oqs512, oqs1024, oqsPadded512, oqsPadded1024] = await Promise.all([
    load('ml-kem.js'), load('hybrid.js'), load('ml-dsa.js'), load('slh-dsa.js'), load('falcon.js'),
    createFalcon512(), createFalcon1024(),
    typeof createFalconPadded512 === 'function' ? createFalconPadded512() : undefined,
    typeof createFalconPadded1024 === 'function' ? createFalconPadded1024() : undefined,
  ]);

  let webcrypto;
  try {
    webcrypto = await load('webcrypto.js');
  } catch {
    webcrypto = undefined;
  }

  const mlKemProbe = mlKem.ml_kem512;
  const invalidMlKemPublicKey = new Uint8Array(mlKemProbe.lengths.publicKey).fill(0xff);
  if (attempt(() => mlKemProbe.encapsulate(invalidMlKemPublicKey, new Uint8Array(mlKemProbe.lengths.msgRand))).accepted) {
    throw new Error('ML-KEM accepted a non-canonical public-key modulus');
  }
  const mlKemKeys = mlKemProbe.keygen(Uint8Array.from(
    { length: mlKemProbe.lengths.seed }, (_, index) => (index * 131 + 7) & 0xff,
  ));
  const mlKemSealed = mlKemProbe.encapsulate(mlKemKeys.publicKey, new Uint8Array(mlKemProbe.lengths.msgRand));
  const damagedMlKemSecret = Uint8Array.from(mlKemKeys.secretKey);
  damagedMlKemSecret[damagedMlKemSecret.length - 64] ^= 1;
  if (attempt(() => mlKemProbe.decapsulate(mlKemSealed.cipherText, damagedMlKemSecret)).accepted) {
    throw new Error('ML-KEM accepted a decapsulation key with a damaged public-key hash');
  }

  // Feature-detect post-0.7.0 capabilities so both pinned 0.7.0 and local v0.7.1+ work cleanly.
  const ownsMlKemSharedSecret = mlKemSealed.sharedSecret.byteOffset === 0
    && mlKemSealed.sharedSecret.buffer.byteLength === mlKemSealed.sharedSecret.byteLength;
  const prepareCleanThrows = ownsMlKemSharedSecret && typeof mlKemProbe.prepare === 'function';
  if (prepareCleanThrows) {
    const prep = mlKemProbe.prepare(mlKemKeys.publicKey);
    prep.clean();
    if (attempt(() => prep.encapsulate(new Uint8Array(mlKemProbe.lengths.msgRand))).accepted) {
      throw new Error('ML-KEM.prepare().encapsulate() succeeded after clean()');
    }
    if (attempt(() => prep.decapsulate(mlKemSealed.cipherText, mlKemKeys.secretKey)).accepted) {
      throw new Error('ML-KEM.prepare().decapsulate() succeeded after clean()');
    }
  }

  // Probe Algorand deterministic Falcon support (commit b55163e3+) and verify exact KATs when active.
  const detProbeSeed = new Uint8Array(falcon.falcon512.lengths.seed).fill(0x42);
  const detProbeMsg = Uint8Array.of(1, 2, 3, 4, 5);
  const detProbeKeys512 = falcon.falcon512.keygen(detProbeSeed);
  const detProbeSig512 = falcon.falcon512.sign(detProbeMsg, detProbeKeys512.secretKey, { extraEntropy: false });
  const hasAlgorandDetFalcon = typeof falcon.__tests?.falcon512?.keygenRaw === 'function' ||
    isAlgorandDetSalt(detProbeSig512, 9);
  if (hasAlgorandDetFalcon) {
    assert(isAlgorandDetSalt(detProbeSig512, 9), 'Algorand deterministic Falcon-512 salt header',
      { operation: 'startup', algorithm: 'Falcon_512' });
    const fp512 = createHash('sha256').update(detProbeKeys512.publicKey).update(detProbeSig512).digest();
    equalBytes(fp512, Buffer.from('25620059ecafe77d4a34d55734145f990e68912afda306b35b386363f588844f', 'hex'),
      'Algorand deterministic Falcon-512 regression fingerprint', { operation: 'startup', algorithm: 'Falcon_512' });
    const detProbeKeys1024 = falcon.falcon1024.keygen(detProbeSeed);
    const detProbeSig1024 = falcon.falcon1024.sign(detProbeMsg, detProbeKeys1024.secretKey, { extraEntropy: false });
    assert(isAlgorandDetSalt(detProbeSig1024, 10), 'Algorand deterministic Falcon-1024 salt header',
      { operation: 'startup', algorithm: 'Falcon_1024' });
    const fp1024 = createHash('sha256').update(detProbeKeys1024.publicKey).update(detProbeSig1024).digest();
    equalBytes(fp1024, Buffer.from('70ea5e419ff22e4cd8f08286f83d2ac7840f5857978ab1e9a58d4e23f2e3288f', 'hex'),
      'Algorand deterministic Falcon-1024 regression fingerprint', { operation: 'startup', algorithm: 'Falcon_1024' });

    // Also verify upstream algorand/falcon KAT vector #0 when internal keygenRaw test helper is exposed.
    const enc = new TextEncoder();
    const algorandKats = [
      ['Falcon_512', falcon.falcon512, falcon.__tests?.falcon512?.keygenRaw,
        'b57da8dc571fff5d8b77dc32ea4f5bfdaf2cb305c53e87482e23f6c4d3b009e9'],
      ['Falcon_1024', falcon.falcon1024, falcon.__tests?.falcon1024?.keygenRaw,
        'da6b3e9edf9697c1671e8ca9d4dc703b340d771d68b232c891efefa2796b8b10'],
    ];
    for (const [name, scheme, keygenRaw, expectedHash] of algorandKats) {
      if (typeof keygenRaw !== 'function') continue;
      const { secretKey, publicKey } = keygenRaw(enc.encode('key-0000'));
      const sig = scheme.sign(new Uint8Array(0), secretKey, { extraEntropy: false });
      assert(scheme.verify(sig, new Uint8Array(0), publicKey), `${name} Algorand KAT #0 verify`,
        { operation: 'startup', algorithm: name });
      const detWire = Uint8Array.from([sig[0] | 0x80, 0, ...sig.subarray(41)]);
      equalBytes(createHash('sha256').update(detWire).digest(), Buffer.from(expectedHash, 'hex'),
        `${name} Algorand deterministic KAT #0`, { operation: 'startup', algorithm: name });
    }
  }

  const detProbeSealed512 = falcon.falcon512.attached.seal(detProbeMsg, detProbeKeys512.secretKey, { extraEntropy: false });
  const detProbeOpened512 = falcon.falcon512.attached.open(detProbeSealed512, detProbeKeys512.publicKey);
  const ownsFalconAttachedOpen = detProbeOpened512.byteOffset === 0
    && detProbeOpened512.buffer.byteLength === detProbeOpened512.byteLength;
  const hedgeProbeEntropy = Buffer.alloc(falcon.falcon512.lengths.signRand, 0x5a);
  falcon.falcon512.sign(detProbeMsg, detProbeKeys512.secretKey, { extraEntropy: hedgeProbeEntropy });
  const preservesFalconExtraEntropy = hedgeProbeEntropy.every((byte) => byte === 0x5a);

  const capabilities = Object.freeze({
    ownsMlKemSharedSecret,
    ownsFalconAttachedOpen,
    preservesFalconExtraEntropy,
    prepareCleanThrows,
    hasAlgorandDetFalcon,
  });

  const webCryptoSupport = new Map();
  if (webcrypto !== undefined) {
    const wcCandidates = [
      ['ML_KEM_512', webcrypto.ml_kem512],
      ['ML_KEM_768', webcrypto.ml_kem768],
      ['ML_KEM_1024', webcrypto.ml_kem1024],
      ['ML_KEM_768_X25519', webcrypto.ml_kem768_x25519],
    ];
    await Promise.all(wcCandidates.map(async ([name, wcKem]) => {
      if (wcKem !== undefined && typeof wcKem.isSupported === 'function') {
        try {
          if (await wcKem.isSupported()) webCryptoSupport.set(name, wcKem);
        } catch {
          // Runtime does not support this WebCrypto KEM.
        }
      }
    }));
  }

  const kemDefinitions = [
    ['ML_KEM_512', mlKem.ml_kem512, 'ML-KEM-512'],
    ['ML_KEM_768', mlKem.ml_kem768, 'ML-KEM-768'],
    ['ML_KEM_1024', mlKem.ml_kem1024, 'ML-KEM-1024'],
    ['ML_KEM_768_X25519', hybrid.ml_kem768_x25519],
    ['ML_KEM_768_P256', hybrid.ml_kem768_p256],
    ['ML_KEM_1024_P384', hybrid.ml_kem1024_p384],
    ['KitchenSink_ML_KEM_768_X25519', hybrid.KitchenSink_ml_kem768_x25519],
    ['QSF_ML_KEM_768_P256', hybrid.QSF_ml_kem768_p256],
    ['QSF_ML_KEM_1024_P384', hybrid.QSF_ml_kem1024_p384],
    ['X_Wing', hybrid.ml_kem768_x25519],
  ];
  const hybridAnswers = new Map([
    ['ML_KEM_768_X25519', '6a5f48f4ad79d76f9025f8da2454812adb3ac2aaddea8ae6284d199bcdf8671f'],
    ['ML_KEM_768_P256', '58b112abd35c656c37da1ef66620db36aa0f4b214e7afbf3d0bfab2fae809a84'],
    ['ML_KEM_1024_P384', '069eee4b638333ec0aaa66a7c65af5c88617e65a365cb2bd0d7a879182e0e58e'],
    ['KitchenSink_ML_KEM_768_X25519', '52d1bcea6784af14dec9265c61902bae2330e0f8fbbfb217dd191c504d4f033c'],
    ['QSF_ML_KEM_768_P256', '8994ba6f08ed8c5d8e546e2e645819c262290682fa49c902d685a5cd9de40193'],
    ['QSF_ML_KEM_1024_P384', '56dca8d9ac70bfb08700a48de38e4b1fed67dba799b9d43877c43cb174979cb6'],
  ]);
  const deterministicBytes = (length, tag) => Uint8Array.from(
    { length }, (_, index) => (index * 131 + tag * 17 + 29) & 0xff,
  );
  let hybridIndex = 0;
  for (const [name, implementation] of kemDefinitions) {
    const expected = hybridAnswers.get(name);
    if (expected === undefined) continue;
    hybridIndex++;
    const keys = implementation.keygen(deterministicBytes(implementation.lengths.seed, hybridIndex));
    const sealed = implementation.encapsulate(
      keys.publicKey,
      deterministicBytes(implementation.lengths.msgRand ?? implementation.lengths.msg, hybridIndex + 32),
    );
    const fingerprint = createHash('sha256')
      .update(keys.publicKey).update(sealed.cipherText).update(sealed.sharedSecret).digest();
    equalBytes(fingerprint, Buffer.from(expected, 'hex'), 'hybrid KEM regression fingerprint', {
      operation: 'startup', algorithm: name,
    });
  }

  const slhNames = ['sha2_128f', 'sha2_128s', 'sha2_192f', 'sha2_192s', 'sha2_256f', 'sha2_256s',
    'shake_128f', 'shake_128s', 'shake_192f', 'shake_192s', 'shake_256f', 'shake_256s'];
  const signatureDefinitions = [
    ['ML_DSA_44', mlDsa.ml_dsa44, 'ML-DSA-44', 'ML-DSA', undefined, {}],
    ['ML_DSA_65', mlDsa.ml_dsa65, 'ML-DSA-65', 'ML-DSA', undefined, {}],
    ['ML_DSA_87', mlDsa.ml_dsa87, 'ML-DSA-87', 'ML-DSA', undefined, {}],
    ...slhNames.map((suffix) => [
      `SLH_DSA_${suffix.split('_')[0].toUpperCase()}_${suffix.split('_')[1]}`, slhDsa[`slh_dsa_${suffix}`],
      `SLH-DSA-${suffix.startsWith('sha2') ? 'SHA2' : 'SHAKE'}-${suffix.split('_')[1]}`, 'SLH-DSA', undefined, {},
    ]),
    ['Falcon_512', falcon.falcon512, undefined, 'Falcon', oqs512, { logn: 9, padded: false }],
    ['Falcon_1024', falcon.falcon1024, undefined, 'Falcon', oqs1024, { logn: 10, padded: false }],
  ];
  if (falcon.falcon512padded !== undefined) {
    signatureDefinitions.push([
      'Falcon_512_Padded', falcon.falcon512padded, undefined, 'Falcon', oqsPadded512, { logn: 9, padded: true },
    ]);
  }
  if (falcon.falcon1024padded !== undefined) {
    signatureDefinitions.push([
      'Falcon_1024_Padded', falcon.falcon1024padded, undefined, 'Falcon', oqsPadded1024, { logn: 10, padded: true },
    ]);
  }
  if (
    typeof hybrid.combineSigners === 'function'
    && typeof hybrid.ecSigner === 'function'
    && typeof hybrid.expandSeedXof === 'function'
  ) {
    const combinedSigner = hybrid.combineSigners(
      32,
      hybrid.expandSeedXof(shake256),
      mlDsa.ml_dsa44,
      hybrid.ecSigner(ed25519),
    );
    signatureDefinitions.push([
      'Combined_ML_DSA_44_Ed25519',
      combinedSigner,
      undefined,
      'Hybrid',
      undefined,
      {
        combined: {
          dsaPkLen: mlDsa.ml_dsa44.lengths.publicKey,
          dsaSigLen: mlDsa.ml_dsa44.lengths.signature,
        },
      },
    ]);
  }

  const mlDsaAnswers = [
    [mlDsa.ml_dsa44, '3ea49f495dd58ac19336e9affef737c7ad4e8e1cf2b1ff49071cebb4fc054fcb'],
    [mlDsa.ml_dsa65, '22b81571467bce5328c05e9a8aa2111777fd9f95aed6422a962882334fc93c61'],
    [mlDsa.ml_dsa87, 'a660426396245d3f5463454677cc8782d8fde2ce3496c3a326e1ab191cbf73c5'],
  ];
  for (const [index, [implementation, expected]] of mlDsaAnswers.entries()) {
    const keys = implementation.keygen(deterministicBytes(implementation.lengths.seed, index + 71));
    const signature = implementation.sign(deterministicBytes(129, index + 81), keys.secretKey, {
      context: deterministicBytes(8, index + 91),
      extraEntropy: deterministicBytes(implementation.lengths.signRand, index + 101),
    });
    const fingerprint = createHash('sha256').update(keys.publicKey).update(signature).digest();
    equalBytes(fingerprint, Buffer.from(expected, 'hex'), 'ML-DSA context regression fingerprint', {
      operation: 'startup', algorithm: `ML_DSA_${[44, 65, 87][index]}`,
    });
  }

  const algorithms = new Map();
  for (const [name, implementation, nativeAlg] of kemDefinitions) {
    const family = name.startsWith('ML_KEM_') && !name.includes('X') && !name.includes('P') ? 'ML-KEM' : 'Hybrid';
    algorithms.set(name, {
      name,
      implementation,
      nativeAlg,
      kind: 'kem',
      family,
      webcrypto: webCryptoSupport.get(name),
    });
  }
  for (const [name, implementation, nativeAlg, family, oqs, extra] of signatureDefinitions) {
    algorithms.set(name, {
      name,
      implementation,
      nativeAlg,
      family,
      oqs,
      kind: 'signature',
      prehashes: prehashesFor(implementation),
      ...extra,
    });
  }
  const descriptors = [...algorithms.values()].map(({ name, implementation, family, kind, webcrypto: wc, prehashes, padded }) => ({
    name,
    family,
    kind,
    lengths: implementation.lengths,
    hasWebCrypto: wc !== undefined,
    prehashes: prehashes ?? [],
    padded: Boolean(padded),
  }));

  return {
    algorithms,
    descriptors,
    capabilities,
    materializeRaw(testcase) {
      const info = algorithms.get(testcase.algorithm);
      return info.kind === 'kem' ? materializeRawKem(info, testcase) : materializeRawSignature(info, testcase);
    },
    execute(testcase) {
      const info = algorithms.get(testcase.algorithm);
      if (testcase.mode === 'raw') {
        return info.kind === 'kem'
          ? executeRawKem(info, testcase, capabilities)
          : executeRawSignature(info, testcase, capabilities);
      }
      return info.kind === 'kem'
        ? executeKem(info, testcase, capabilities)
        : executeSignature(info, testcase, capabilities);
    },
  };
}
