import {
  createECDH,
  createHash,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  getCurves,
  sign as nodeSign,
  verify as nodeVerify,
} from 'node:crypto';
import mcl from 'mcl-wasm';
import * as tinySecp from 'tiny-secp256k1';
import { buildBn128 } from 'ffjavascript';
import {
  assertOwnedOutput,
  assertUnmodified,
  wrapBytes,
} from '../layout.mjs';
import { packageImporter } from '../package-importer.mjs';

const NODE_CURVES = new Set(getCurves());
export const FIELD_CALC_OPERATIONS = Object.freeze([
  'Add', 'Sub', 'Mul', 'Div', 'Sqr', 'InvMod', 'Sqrt', 'Neg', 'IsEq', 'IsZero',
]);

function equalBytes(actual, expected, label, testcase) {
  if (!Buffer.from(actual).equals(Buffer.from(expected))) {
    const error = new Error(`${label} mismatch for ${testcase.operation}/${testcase.curve}`);
    error.actual = Buffer.from(actual).toString('hex');
    error.expected = Buffer.from(expected).toString('hex');
    throw error;
  }
}

function assert(value, label, testcase) {
  if (!value) throw new Error(`${label} failed for ${testcase.operation}/${testcase.curve}`);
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

function bytesToNumber(bytes) {
  const hex = Buffer.from(bytes).toString('hex');
  return hex.length === 0 ? 0n : BigInt(`0x${hex}`);
}

function numberToBytes(value, length) {
  return Uint8Array.from(Buffer.from(value.toString(16).padStart(length * 2, '0'), 'hex'));
}

function bytesIndex(bytes, limit) {
  let value = 0;
  for (let index = 0; index < Math.min(bytes.length, 4); index++) value = (value * 256 + bytes[index]) >>> 0;
  return value % limit;
}

function b64(bytes) {
  return Buffer.from(bytes).toString('base64url');
}

function deterministicRng(seedA, seedB, label = '') {
  let counter = 0;
  return (length) => {
    const out = new Uint8Array(length);
    let pos = 0;
    while (pos < length) {
      const h = createHash('sha256')
        .update(label)
        .update(seedA)
        .update(seedB)
        .update(Uint8Array.of(counter & 0xff, (counter >>> 8) & 0xff, (counter >>> 16) & 0xff, (counter >>> 24) & 0xff))
        .digest();
      counter++;
      const take = Math.min(h.length, length - pos);
      out.set(h.subarray(0, take), pos);
      pos += take;
    }
    return out;
  };
}

function normalizedScalar(curve, bytes) {
  const order = curve.Point.Fn.ORDER;
  return bytesToNumber(bytes) % (order - 1n) + 1n;
}

function normalizedSecret(info, bytes) {
  if (info.kind !== 'weierstrass') return bytes;
  return numberToBytes(normalizedScalar(info.curve, bytes), info.curve.lengths.secretKey);
}

function nodePublicAndSecret(info, secret, publicKey) {
  if (!info.nodeName || !NODE_CURVES.has(info.nodeName)) return;
  const ecdh = createECDH(info.nodeName);
  ecdh.setPrivateKey(secret);
  const nodePublic = ecdh.getPublicKey(undefined, 'compressed');
  equalBytes(nodePublic, publicKey, 'Node/OpenSSL public key oracle', { operation: 'ECC_PrivateToPublic', curve: info.name });
  return ecdh;
}

function nodeKeyPair(info, secret, publicKey) {
  if (info.jwkCurve === undefined) return;
  let jwk;
  if (info.kind === 'weierstrass') {
    const affine = info.curve.Point.fromBytes(publicKey).toAffine();
    const length = info.curve.Point.Fp.BYTES;
    jwk = {
      kty: 'EC',
      crv: info.jwkCurve,
      x: b64(numberToBytes(affine.x, length)),
      y: b64(numberToBytes(affine.y, length)),
      d: b64(secret),
    };
  } else {
    jwk = { kty: 'OKP', crv: info.jwkCurve, x: b64(publicKey), d: b64(secret) };
  }
  const privateKey = createPrivateKey({ key: jwk, format: 'jwk' });
  return { privateKey, publicKey: createPublicKey(privateKey) };
}

function nodePublicKeyFromBytes(info, publicKey) {
  if (info.jwkCurve === undefined) return undefined;
  let jwk;
  if (info.kind === 'weierstrass') {
    const affine = info.curve.Point.fromBytes(publicKey).toAffine();
    const length = info.curve.Point.Fp.BYTES;
    jwk = {
      kty: 'EC',
      crv: info.jwkCurve,
      x: b64(numberToBytes(affine.x, length)),
      y: b64(numberToBytes(affine.y, length)),
    };
  } else {
    jwk = { kty: 'OKP', crv: info.jwkCurve, x: b64(publicKey) };
  }
  return createPublicKey({ key: jwk, format: 'jwk' });
}

function mclPoint(kind, point) {
  const result = new mcl[kind]();
  result.deserialize(point.toBytes(true));
  return result;
}

function mclDeserializeBytes(kind, bytes) {
  const result = new mcl[kind]();
  result.deserialize(bytes);
  if (!result.isValidOrder()) throw new Error(`mcl ${kind} invalid subgroup order`);
  if (!Buffer.from(result.serialize()).equals(Buffer.from(bytes))) {
    throw new Error(`mcl ${kind} non-canonical encoding`);
  }
  return result;
}

function mclScalar(value) {
  const result = new mcl.Fr();
  result.setStr(value.toString());
  return result;
}

function mclGroupOracle(testcase, result, P, P2, Q, Q2, a, b) {
  if (testcase.curve !== 'BLS12_381') return;
  const resultBytes = result.is0() ? undefined : result.toBytes(true);
  const kind = resultBytes?.length === 96 || ['BLS_PrivateToPublic_G2', 'BLS_IsG2OnCurve',
    'BLS_G2_Add', 'BLS_G2_Mul', 'BLS_G2_Neg', 'BLS_G2_IsEq', 'BLS_Aggregate_G2',
    'BLS_HashToG2', 'BLS_MapToG2', 'BLS_Sign', 'BLS_Verify', 'BLS_Compress_G2',
    'BLS_Decompress_G2'].includes(testcase.operation) ? 'G2' : 'G1';
  const mP = mclPoint('G1', P);
  const mP2 = mclPoint('G1', P2);
  const mQ = mclPoint('G2', Q);
  const mQ2 = mclPoint('G2', Q2);
  let oracle;
  switch (testcase.operation) {
    case 'BLS_PrivateToPublic':
    case 'BLS_IsG1OnCurve':
    case 'BLS_G1_IsEq':
    case 'BLS_Compress_G1':
    case 'BLS_Decompress_G1': oracle = mP; break;
    case 'BLS_PrivateToPublic_G2':
    case 'BLS_IsG2OnCurve':
    case 'BLS_G2_IsEq':
    case 'BLS_Compress_G2':
    case 'BLS_Decompress_G2': oracle = mQ; break;
    case 'BLS_G1_Add':
    case 'BLS_Aggregate_G1': oracle = mcl.add(mP, mP2); break;
    case 'BLS_G1_Mul': oracle = mcl.mul(mP, mclScalar(b)); break;
    case 'BLS_G1_Neg': oracle = mcl.neg(mP); break;
    case 'BLS_G2_Add':
    case 'BLS_Aggregate_G2': oracle = mcl.add(mQ, mQ2); break;
    case 'BLS_G2_Mul': oracle = mcl.mul(mQ, mclScalar(b)); break;
    case 'BLS_G2_Neg': oracle = mcl.neg(mQ); break;
    case 'BLS_G1_MultiExp':
      oracle = mcl.add(mcl.mul(mP, mclScalar(b)), mcl.mul(mP2, mclScalar(a)));
      break;
    default:
      if (resultBytes !== undefined) oracle = mclPoint(kind, result);
  }
  if (oracle === undefined) return;
  if (result.is0()) {
    assert(oracle.isZero(), `mcl-wasm ${kind} identity oracle`, testcase);
  } else {
    equalBytes(resultBytes, oracle.serialize(), `mcl-wasm ${kind} oracle`, testcase);
  }
}

function mclPairingBytes(g1, g2) {
  const raw = mcl.pairing(mclPoint('G1', g1), mclPoint('G2', g2)).serialize();
  const result = new Uint8Array(raw.length);
  for (let index = 0; index < 12; index += 2) {
    result.set(raw.subarray((index + 1) * 48, (index + 2) * 48), index * 48);
    result.set(raw.subarray(index * 48, (index + 1) * 48), (index + 1) * 48);
  }
  return result;
}

function ffScalar(curve, value) {
  return curve.Fr.e(value);
}

function ffPoint(curve, kind, scalar) {
  const group = curve[kind];
  return group.timesFr(group.g, ffScalar(curve, scalar));
}

function ffPointValues(curve, kind, point) {
  return curve[kind].toObject(curve[kind].toAffine(point));
}

function noblePointValues(point) {
  const affine = point.toAffine();
  if (typeof affine.x === 'bigint') return [affine.x, affine.y, 1n];
  return [[affine.x.c0, affine.x.c1], [affine.y.c0, affine.y.c1], [1n, 0n]];
}

function equalNestedBigints(actual, expected, label, testcase) {
  const actualFlat = actual.flat(Infinity);
  const expectedFlat = expected.flat(Infinity);
  if (actualFlat.length !== expectedFlat.length || actualFlat.some((value, index) => value !== expectedFlat[index])) {
    const error = new Error(`${label} mismatch for ${testcase.operation}/${testcase.curve}`);
    error.actual = actualFlat.map(String).join(',');
    error.expected = expectedFlat.map(String).join(',');
    throw error;
  }
}

function ffPairingOracle(info, noble, testcase) {
  const [a, b] = blsScalars(info.curve, testcase);
  const ffResult = info.wasm.pairing(ffPoint(info.wasm, 'G1', a), ffPoint(info.wasm, 'G2', b));
  const n = noble;
  const nobleValues = [
    [[n.c0.c0.c0, n.c0.c0.c1], [n.c0.c1.c0, n.c0.c1.c1], [n.c0.c2.c0, n.c0.c2.c1]],
    [[n.c1.c0.c0, n.c1.c0.c1], [n.c1.c1.c0, n.c1.c1.c1], [n.c1.c2.c0, n.c1.c2.c1]],
  ];
  equalNestedBigints(nobleValues, info.wasm.Gt.toObject(ffResult), 'ffjavascript BN254 WASM pairing oracle', testcase);
}

function ffGroupOracle(info, testcase, result, P, P2, Q, Q2, a, b) {
  if (testcase.curve !== 'alt_bn128') return;
  const ff = info.wasm;
  const scalar = (value) => ffScalar(ff, value);
  const fP = ffPoint(ff, 'G1', a);
  const fP2 = ffPoint(ff, 'G1', b);
  const fQ = ffPoint(ff, 'G2', a);
  const fQ2 = ffPoint(ff, 'G2', b);
  let kind;
  let oracle;
  switch (testcase.operation) {
    case 'BLS_PrivateToPublic_G2':
    case 'BLS_IsG2OnCurve':
    case 'BLS_G2_IsEq': kind = 'G2'; oracle = fQ; break;
    case 'BLS_IsG1OnCurve':
    case 'BLS_G1_IsEq': kind = 'G1'; oracle = fP; break;
    case 'BLS_G1_Add': kind = 'G1'; oracle = ff.G1.add(fP, fP2); break;
    case 'BLS_G1_Mul': kind = 'G1'; oracle = ff.G1.timesFr(fP, scalar(b)); break;
    case 'BLS_G1_Neg': kind = 'G1'; oracle = ff.G1.neg(fP); break;
    case 'BLS_G2_Add': kind = 'G2'; oracle = ff.G2.add(fQ, fQ2); break;
    case 'BLS_G2_Mul': kind = 'G2'; oracle = ff.G2.timesFr(fQ, scalar(b)); break;
    case 'BLS_G2_Neg': kind = 'G2'; oracle = ff.G2.neg(fQ); break;
    case 'BLS_G1_MultiExp':
      kind = 'G1';
      oracle = ff.G1.add(ff.G1.timesFr(fP, scalar(b)), ff.G1.timesFr(fP2, scalar(a)));
      break;
    default: return;
  }
  if (result.is0()) {
    assert(ff[kind].isZero(oracle), `ffjavascript BN254 WASM ${kind} identity oracle`, testcase);
    return;
  }
  equalNestedBigints(noblePointValues(result), ffPointValues(ff, kind, oracle),
    `ffjavascript BN254 WASM ${kind} oracle`, testcase);
}

function pointOperation(info, testcase) {
  const curve = info.curve;
  const a = normalizedScalar(curve, testcase.secretA);
  const b = normalizedScalar(curve, testcase.secretB);
  const P = curve.Point.BASE.multiply(a);
  const Q = curve.Point.BASE.multiply(b);
  let result;
  if (testcase.operation === 'ECC_Point_Add') {
    result = P.add(Q);
    assert(result.equals(curve.Point.BASE.multiply((a + b) % curve.Point.Fn.ORDER)), 'point addition identity', testcase);
  } else if (testcase.operation === 'ECC_Point_Sub') {
    result = P.subtract(Q);
    assert(result.add(Q).equals(P), 'point subtraction identity', testcase);
  } else if (testcase.operation === 'ECC_Point_Cmp') {
    assert(P.equals(P) && P.equals(Q) === (a === b), 'point comparison', testcase);
    result = P;
  } else if (testcase.operation === 'ECC_Point_Mul') {
    result = P.multiply(b);
    assert(result.equals(curve.Point.BASE.multiply(a * b % curve.Point.Fn.ORDER)), 'point multiplication identity', testcase);
  } else if (testcase.operation === 'ECC_Point_Neg') {
    result = P.negate();
    assert(result.add(P).is0(), 'point negation identity', testcase);
  } else if (testcase.operation === 'ECC_Point_Dbl') {
    result = P.double();
    assert(result.equals(P.add(P)), 'point doubling identity', testcase);
  }
  if (result.is0()) return Uint8Array.of(0);
  result.assertValidity();
  const compressed = result.toBytes(true);
  assert(curve.Point.fromBytes(compressed).equals(result), 'point compressed codec round-trip', testcase);
  if (info.kind === 'weierstrass') {
    const uncompressed = result.toBytes(false);
    assert(curve.Point.fromBytes(uncompressed).equals(result), 'point uncompressed codec round-trip', testcase);
  }
  if (info.name === 'secp256k1') {
    const oracle = testcase.operation === 'ECC_Point_Mul'
      ? tinySecp.pointMultiply(P.toBytes(true), normalizedSecret(info, testcase.secretB), true)
      : undefined;
    if (oracle !== undefined) equalBytes(compressed, oracle, 'tiny-secp256k1 WASM point oracle', testcase);
  }
  return compressed;
}

function damagedMessage(message) {
  if (message.length === 0) return Uint8Array.of(1);
  const copy = Uint8Array.from(message);
  copy[0] ^= 1;
  return copy;
}

function eccOperation(info, testcase) {
  const curve = info.curve;
  const offset = testcase.offset ?? 0;
  const asBuffer = testcase.asBuffer === true;
  const secretARaw = normalizedSecret(info, testcase.secretA);
  const secretBRaw = normalizedSecret(info, testcase.secretB);
  const secretAW = wrapBytes(secretARaw, offset, asBuffer);
  const secretBW = wrapBytes(secretBRaw, (offset + 1) & 3, asBuffer);
  const msgW = wrapBytes(testcase.message, (offset + 2) & 3, asBuffer);

  const publicA = curve.getPublicKey(secretAW.view);
  const publicB = curve.getPublicKey(secretBW.view);
  assertUnmodified(secretAW, `${info.name} getPublicKey secretA`);
  assertUnmodified(secretBW, `${info.name} getPublicKey secretB`);
  assertOwnedOutput(publicA, [secretAW.view], `${info.name} getPublicKey`);

  if (testcase.operation === 'ECC_PrivateToPublic') {
    if (info.kind === 'weierstrass') {
      curve.Point.fromBytes(publicA).assertValidity();
      const uncompressed = curve.getPublicKey(secretAW.view, false);
      assert(curve.Point.fromBytes(uncompressed).equals(curve.Point.fromBytes(publicA)), 'uncompressed pubkey parity', testcase);
      const node = nodePublicAndSecret(info, secretARaw, publicA);
      if (info.name === 'secp256k1') equalBytes(publicA, tinySecp.pointFromScalar(secretARaw, true), 'tiny-secp256k1 WASM public key oracle', testcase);
      return node?.getPublicKey(undefined, 'compressed') ?? publicA;
    }
    if (typeof curve.utils?.isValidPublicKey === 'function') {
      assert(curve.utils.isValidPublicKey(publicA), 'public key validation', testcase);
    } else {
      assert(publicA.length === curve.lengths.publicKey, 'public key length', testcase);
    }
    return publicA;
  }
  if (testcase.operation === 'ECC_ValidatePubkey') {
    const pubW = wrapBytes(publicA, offset, asBuffer);
    assert(curve.utils.isValidPublicKey(pubW.view), 'valid public key accepted', testcase);
    assertUnmodified(pubW, `${info.name} isValidPublicKey`);
    if (info.kind === 'weierstrass') curve.Point.fromBytes(pubW.view).assertValidity();
    return publicA;
  }
  if (testcase.operation === 'ECDH_Derive') {
    const pubAW = wrapBytes(publicA, offset, asBuffer);
    const pubBW = wrapBytes(publicB, (offset + 2) & 3, asBuffer);
    const sharedA = curve.getSharedSecret(secretAW.view, pubBW.view);
    const sharedB = curve.getSharedSecret(secretBW.view, pubAW.view);
    assertUnmodified(secretAW, `${info.name} ECDH secretA`);
    assertUnmodified(secretBW, `${info.name} ECDH secretB`);
    assertUnmodified(pubAW, `${info.name} ECDH pubA`);
    assertUnmodified(pubBW, `${info.name} ECDH pubB`);
    equalBytes(sharedA, sharedB, 'ECDH symmetry', testcase);
    if (info.kind === 'weierstrass') {
      const node = nodePublicAndSecret(info, secretARaw, publicA);
      if (node !== undefined) equalBytes(sharedA.subarray(1), node.computeSecret(publicB), 'Node/OpenSSL ECDH oracle', testcase);
    } else if (info.kind === 'montgomery' && info.jwkCurve !== undefined) {
      const a = nodeKeyPair(info, secretARaw, publicA);
      const b = nodeKeyPair(info, secretBRaw, publicB);
      equalBytes(sharedA, diffieHellman({ privateKey: a.privateKey, publicKey: b.publicKey }),
        'Node native Montgomery ECDH oracle', testcase);
    }
    return sharedA;
  }
  if (testcase.operation.startsWith('ECC_Point_')) return pointOperation(info, testcase);

  const options = info.kind === 'weierstrass' ? { prehash: true, format: 'compact' } : undefined;
  const signature = curve.sign(msgW.view, secretAW.view, options);
  assertUnmodified(msgW, `${info.name} sign message`);
  assertUnmodified(secretAW, `${info.name} sign secret`);
  assertOwnedOutput(signature, [msgW.view, secretAW.view], `${info.name} sign`);
  const sigW = wrapBytes(signature, offset, asBuffer);
  const pubW = wrapBytes(publicA, (offset + 1) & 3, asBuffer);
  assert(curve.verify(sigW.view, msgW.view, pubW.view, options), 'signature verification', testcase);
  assertUnmodified(sigW, `${info.name} verify sig`);
  assertUnmodified(pubW, `${info.name} verify pub`);

  const damaged = damagedMessage(testcase.message);
  assert(!curve.verify(signature, damaged, publicA, options), 'modified-message signature rejection', testcase);
  const damagedSignature = Uint8Array.from(signature);
  damagedSignature[bytesIndex(testcase.secretB, damagedSignature.length)] ^= 1;
  let acceptedDamagedSignature = false;
  try {
    acceptedDamagedSignature = curve.verify(damagedSignature, testcase.message, publicA, options);
  } catch {
    acceptedDamagedSignature = false;
  }
  assert(!acceptedDamagedSignature, 'modified-signature rejection', testcase);

  if (info.name === 'secp256k1') {
    const digest = createHash('sha256').update(testcase.message).digest();
    assert(tinySecp.verify(digest, publicA, signature), 'tiny-secp256k1 WASM signature oracle', testcase);
    equalBytes(signature, tinySecp.sign(digest, secretARaw), 'tiny-secp256k1 WASM deterministic signature oracle', testcase);
  }
  const nativeKeys = nodeKeyPair(info, secretARaw, publicA);
  if (nativeKeys !== undefined) {
    const algorithm = info.kind === 'weierstrass' ? info.nodeHash : null;
    const key = info.kind === 'weierstrass'
      ? { key: nativeKeys.publicKey, dsaEncoding: 'ieee-p1363' }
      : nativeKeys.publicKey;
    assert(nodeVerify(algorithm, testcase.message, key, signature), 'Node native signature verification oracle', testcase);
    const signingKey = info.kind === 'weierstrass'
      ? { key: nativeKeys.privateKey, dsaEncoding: 'ieee-p1363' }
      : nativeKeys.privateKey;
    const nativeSignature = nodeSign(algorithm, testcase.message, signingKey);
    const nativeVerifyOptions = info.kind === 'weierstrass' ? { ...options, lowS: false } : options;
    assert(curve.verify(nativeSignature, testcase.message, publicA, nativeVerifyOptions),
      'Node native signature generation oracle', testcase);
  }
  if (testcase.operation === 'ECDSA_Recover' && info.kind === 'weierstrass') {
    const recoveredSignature = curve.sign(testcase.message, secretARaw, { prehash: true, format: 'recovered' });
    const recovered = curve.recoverPublicKey(recoveredSignature, testcase.message, { prehash: true });
    equalBytes(recovered, publicA, 'ECDSA recovery', testcase);
  }
  return signature;
}

function schnorrOperation(curves, testcase) {
  const info = curves.get('secp256k1');
  const offset = testcase.offset ?? 0;
  const asBuffer = testcase.asBuffer === true;
  const secret = normalizedSecret(info, testcase.secretA);
  const secretW = wrapBytes(secret, offset, asBuffer);
  const msgW = wrapBytes(testcase.message, (offset + 1) & 3, asBuffer);
  const auxW = wrapBytes(testcase.secretB.subarray(0, 32), (offset + 2) & 3, asBuffer);
  const publicKey = info.schnorr.getPublicKey(secretW.view);
  const signature = info.schnorr.sign(msgW.view, secretW.view, auxW.view);
  assertUnmodified(secretW, 'Schnorr sign secret');
  assertUnmodified(msgW, 'Schnorr sign msg');
  assertUnmodified(auxW, 'Schnorr sign aux');
  assertOwnedOutput(signature, [msgW.view, secretW.view, auxW.view], 'Schnorr sign');
  assert(info.schnorr.verify(signature, msgW.view, publicKey), 'Schnorr verification', testcase);
  assert(tinySecp.verifySchnorr(testcase.message, publicKey, signature), 'tiny-secp256k1 WASM Schnorr oracle', testcase);
  equalBytes(signature, tinySecp.signSchnorr(testcase.message, secret, testcase.secretB.subarray(0, 32)),
    'tiny-secp256k1 WASM deterministic Schnorr oracle', testcase);
  const damaged = Uint8Array.from(signature);
  damaged[bytesIndex(testcase.secretB, damaged.length)] ^= 1;
  assert(!info.schnorr.verify(damaged, testcase.message, publicKey), 'modified Schnorr signature rejection', testcase);
  return signature;
}

function materializeRawCurve(curves, testcase) {
  const info = curves.get(testcase.curve);
  const curve = info.curve;
  const secretA = normalizedSecret(info, testcase.secretA);
  const secretB = normalizedSecret(info, testcase.secretB);
  const raw = { ...testcase, mode: 'raw', matched: true };
  if (['ECC_PrivateToPublic', 'ECDSA_Sign', 'Schnorr_Sign'].includes(testcase.operation)) {
    raw.privateKey = Uint8Array.from(secretA);
  }
  if (testcase.operation === 'Schnorr_Sign') raw.aux = Uint8Array.from(testcase.secretB.subarray(0, 32));
  if (testcase.operation === 'ECC_ValidatePubkey') raw.publicKey = Uint8Array.from(curve.getPublicKey(secretA));
  if (testcase.operation === 'ECDH_Derive') {
    raw.secretKey = Uint8Array.from(secretA);
    raw.publicKey = Uint8Array.from(curve.getPublicKey(secretB));
  }
  if (testcase.operation === 'ECDSA_Verify') {
    const options = info.kind === 'weierstrass' ? { prehash: true, format: 'compact' } : undefined;
    raw.publicKey = Uint8Array.from(curve.getPublicKey(secretA));
    raw.signature = Uint8Array.from(curve.sign(testcase.message, secretA, options));
  }
  if (testcase.operation === 'ECDSA_DER') {
    raw.publicKey = Uint8Array.from(curve.getPublicKey(secretA, testcase.uncompressed !== true));
    raw.signature = Uint8Array.from(curve.sign(testcase.message, secretA, { prehash: true, format: 'der' }));
  }
  if (testcase.operation === 'ECDSA_Recover') {
    raw.signature = Uint8Array.from(curve.sign(testcase.message, secretA, { prehash: true, format: 'recovered' }));
  }
  if (testcase.operation === 'Schnorr_Verify') {
    raw.publicKey = Uint8Array.from(info.schnorr.getPublicKey(secretA));
    raw.signature = Uint8Array.from(info.schnorr.sign(testcase.message, secretA, new Uint8Array(32)));
  }
  if (testcase.operation.startsWith('ECC_Point_')) {
    const a = normalizedScalar(curve, testcase.secretA);
    const b = normalizedScalar(curve, testcase.secretB);
    raw.pointA = Uint8Array.from(curve.Point.BASE.multiply(a).toBytes(testcase.uncompressed !== true));
    if (['ECC_Point_Add', 'ECC_Point_Sub', 'ECC_Point_Cmp'].includes(testcase.operation)) {
      raw.pointB = Uint8Array.from(curve.Point.BASE.multiply(b).toBytes(true));
    }
    if (testcase.operation === 'ECC_Point_Mul') raw.scalar = numberToBytes(b, curve.Point.Fn.BYTES);
  }
  return raw;
}

function executeRawCurve(curves, testcase) {
  const info = curves.get(testcase.curve);
  const curve = info.curve;
  if (testcase.operation === 'ECC_PrivateToPublic') {
    const publicKey = attempt(() => curve.getPublicKey(testcase.privateKey));
    if (!publicKey.accepted) {
      if (info.name === 'secp256k1' && testcase.privateKey.length === 32) {
        const oracle = attempt(() => tinySecp.pointFromScalar(testcase.privateKey, true));
        assert(!oracle.accepted || oracle.value === null, 'raw tiny-secp256k1 rejected-scalar agreement', testcase);
      }
      return rawOutcome(false);
    }
    assert(publicKey.value instanceof Uint8Array, 'raw public-key output shape', testcase);
    if (info.kind === 'weierstrass' || info.kind === 'edwards') curve.Point.fromBytes(publicKey.value).assertValidity();
    if (info.name === 'secp256k1') {
      equalBytes(publicKey.value, tinySecp.pointFromScalar(testcase.privateKey, true), 'raw tiny-secp256k1 pubkey oracle', testcase);
    } else if (info.kind === 'weierstrass' && info.nodeName && NODE_CURVES.has(info.nodeName)) {
      nodePublicAndSecret(info, testcase.privateKey, publicKey.value);
    }
    return rawOutcome(true, publicKey.value);
  }
  if (testcase.operation === 'ECC_ValidatePubkey') {
    const checked = attempt(() => curve.utils.isValidPublicKey(testcase.publicKey));
    const nobleValid = checked.accepted && checked.value === true;
    if (info.name === 'secp256k1') {
      const tinyValid = attempt(() => tinySecp.isPoint(testcase.publicKey));
      if (tinyValid.accepted) {
        assert(tinyValid.value === nobleValid, 'raw tiny-secp256k1 pubkey validation oracle', testcase);
      }
    } else if (info.kind === 'weierstrass' && info.nodeName && NODE_CURVES.has(info.nodeName)) {
      const ecdh = createECDH(info.nodeName);
      ecdh.generateKeys();
      const nodeValid = attempt(() => ecdh.computeSecret(testcase.publicKey)).accepted;
      if (testcase.publicKey.length === curve.lengths.publicKey || testcase.publicKey.length === curve.lengths.publicKeyUncompressed) {
        assert(nodeValid === nobleValid, 'raw Node/OpenSSL pubkey validation oracle', testcase);
      }
    }
    if (!nobleValid) return rawOutcome(false);
    if (info.kind === 'weierstrass') {
      const parsed = curve.Point.fromBytes(testcase.publicKey);
      assert(!parsed.is0(), 'Weierstrass valid public key must not be infinity', testcase);
      parsed.assertValidity();
    } else if (info.kind === 'edwards') {
      const parsed = curve.Point.fromBytes(testcase.publicKey, true);
      if (!parsed.is0()) parsed.assertValidity();
    }
    return rawOutcome(true, testcase.publicKey);
  }
  if (testcase.operation === 'ECDH_Derive') {
    const shared = attempt(() => curve.getSharedSecret(testcase.secretKey, testcase.publicKey));
    if (info.kind === 'weierstrass' && info.nodeName && NODE_CURVES.has(info.nodeName) &&
        testcase.secretKey.length === curve.lengths.secretKey &&
        (testcase.publicKey.length === curve.lengths.publicKey || testcase.publicKey.length === curve.lengths.publicKeyUncompressed)) {
      const oracle = attempt(() => {
        const ecdh = createECDH(info.nodeName);
        ecdh.setPrivateKey(testcase.secretKey);
        return ecdh.computeSecret(testcase.publicKey);
      });
      if (shared.accepted && oracle.accepted) {
        equalBytes(shared.value.subarray(1), oracle.value, 'raw Node/OpenSSL ECDH oracle', testcase);
      } else if (shared.accepted !== oracle.accepted) {
        // Node's ECDH accepts scalar >= order via reduction on some curves, while Noble rejects;
        // Noble must never accept what OpenSSL rejects.
        assert(!shared.accepted, 'raw Node/OpenSSL ECDH acceptance mismatch', testcase);
      }
    } else if (info.kind === 'montgomery' && info.jwkCurve !== undefined &&
        testcase.secretKey.length === curve.lengths.secretKey &&
        testcase.publicKey.length === curve.lengths.publicKey) {
      const oracle = attempt(() => {
        const pubA = curve.getPublicKey(testcase.secretKey);
        const priv = createPrivateKey({ key: { kty: 'OKP', crv: info.jwkCurve, x: b64(pubA), d: b64(testcase.secretKey) }, format: 'jwk' });
        const pub = createPublicKey({ key: { kty: 'OKP', crv: info.jwkCurve, x: b64(testcase.publicKey) }, format: 'jwk' });
        return diffieHellman({ privateKey: priv, publicKey: pub });
      });
      if (shared.accepted && oracle.accepted) {
        equalBytes(shared.value, oracle.value, 'raw Node Montgomery ECDH oracle', testcase);
      }
    }
    if (!shared.accepted) return rawOutcome(false);
    assert(shared.value instanceof Uint8Array, 'raw ECDH output shape', testcase);
    equalBytes(curve.getSharedSecret(testcase.secretKey, testcase.publicKey), shared.value,
      'raw ECDH deterministic result', testcase);
    return rawOutcome(true, shared.value);
  }
  if (testcase.operation.startsWith('ECC_Point_')) {
    const calculated = attempt(() => {
      const P = curve.Point.fromBytes(testcase.pointA);
      if (testcase.operation === 'ECC_Point_Neg') return P.negate();
      if (testcase.operation === 'ECC_Point_Dbl') return P.double();
      if (testcase.operation === 'ECC_Point_Mul') return P.multiply(bytesToNumber(testcase.scalar));
      const Q = curve.Point.fromBytes(testcase.pointB);
      if (testcase.operation === 'ECC_Point_Add') return P.add(Q);
      if (testcase.operation === 'ECC_Point_Sub') return P.subtract(Q);
      if (testcase.operation === 'ECC_Point_Cmp') return P.equals(Q);
      throw new Error('unknown raw point operation');
    });
    if (!calculated.accepted) return rawOutcome(false);
    if (typeof calculated.value === 'boolean') return rawOutcome(true, calculated.value);
    if (calculated.value.is0()) return rawOutcome(true, Uint8Array.of(0));
    calculated.value.assertValidity();
    return rawOutcome(true, calculated.value.toBytes(true));
  }
  if (testcase.operation === 'ECDSA_Sign') {
    const options = info.kind === 'weierstrass' ? { prehash: true, format: 'compact' } : undefined;
    const signed = attempt(() => curve.sign(testcase.message, testcase.privateKey, options));
    if (!signed.accepted) return rawOutcome(false);
    assert(signed.value instanceof Uint8Array, 'raw signature output shape', testcase);
    if (testcase.matched === true) {
      const publicKey = curve.getPublicKey(testcase.privateKey);
      assert(curve.verify(signed.value, testcase.message, publicKey, options),
        'raw private-key signature verification', testcase);
    }
    return rawOutcome(true, signed.value);
  }
  if (testcase.operation === 'ECDSA_Verify') {
    const options = info.kind === 'weierstrass' ? { prehash: true, format: 'compact' } : undefined;
    const verified = attempt(() => curve.verify(testcase.signature, testcase.message, testcase.publicKey, options));
    const nobleOk = verified.accepted && verified.value === true;
    if (info.name === 'secp256k1' && testcase.signature.length === 64 &&
        (testcase.publicKey.length === 33 || testcase.publicKey.length === 65)) {
      const digest = createHash('sha256').update(testcase.message).digest();
      const tiny = attempt(() => tinySecp.verify(digest, testcase.publicKey, testcase.signature, true));
      if (tiny.accepted) assert(tiny.value === nobleOk, 'raw tiny-secp256k1 ECDSA verify oracle', testcase);
    } else if (info.kind === 'weierstrass' && info.jwkCurve !== undefined &&
        testcase.signature.length === curve.lengths.signature) {
      const nodePub = attempt(() => nodePublicKeyFromBytes(info, testcase.publicKey));
      if (nodePub.accepted && nodePub.value !== undefined) {
        const nodeOk = attempt(() => nodeVerify(info.nodeHash, testcase.message,
          { key: nodePub.value, dsaEncoding: 'ieee-p1363' }, testcase.signature));
        if (nodeOk.accepted) {
          // Noble enforces lowS by default while OpenSSL accepts high-S too.
          // Compare OpenSSL against Noble(lowS: false) for exact equivalence!
          const nobleNoLowS = attempt(() => curve.verify(testcase.signature, testcase.message, testcase.publicKey,
            { prehash: true, format: 'compact', lowS: false }));
          if (nobleNoLowS.accepted) {
            assert(nodeOk.value === nobleNoLowS.value, 'raw Node/OpenSSL ECDSA verify(lowS:false) oracle', testcase);
          }
          if (nobleOk) assert(nodeOk.value === true, 'raw Node/OpenSSL ECDSA false-accept check', testcase);
        }
      }
    } else if (info.kind === 'edwards' && info.jwkCurve !== undefined &&
        testcase.signature.length === curve.lengths.signature &&
        testcase.publicKey.length === curve.lengths.publicKey) {
      // Compare strict RFC 8032 (zip215: false) against Node/OpenSSL Ed25519/Ed448.
      const strictNoble = attempt(() => curve.verify(testcase.signature, testcase.message, testcase.publicKey, { zip215: false }));
      const nodePub = attempt(() => nodePublicKeyFromBytes(info, testcase.publicKey));
      if (strictNoble.accepted && nodePub.accepted && nodePub.value !== undefined) {
        const nodeOk = attempt(() => nodeVerify(null, testcase.message, nodePub.value, testcase.signature));
        if (nodeOk.accepted) {
          assert(nodeOk.value === strictNoble.value, 'raw Node/OpenSSL EdDSA strict verify oracle', testcase);
        }
      }
    }
    if (!verified.accepted) return rawOutcome(false);
    assert(typeof verified.value === 'boolean', 'raw signature verification result type', testcase);
    return rawOutcome(verified.value);
  }
  if (testcase.operation === 'ECDSA_Recover') {
    const recovered = attempt(() => curve.recoverPublicKey(
      testcase.signature, testcase.message, { prehash: true },
    ));
    if (!recovered.accepted) return rawOutcome(false);
    assert(recovered.value instanceof Uint8Array, 'raw ECDSA recovery output shape', testcase);
    curve.Point.fromBytes(recovered.value).assertValidity();
    return rawOutcome(true, recovered.value);
  }
  if (testcase.operation === 'Schnorr_Sign') {
    const signed = attempt(() => info.schnorr.sign(
      testcase.message, testcase.privateKey, testcase.aux,
    ));
    if (!signed.accepted) return rawOutcome(false);
    assert(signed.value instanceof Uint8Array, 'raw Schnorr signature output shape', testcase);
    if (testcase.matched === true) {
      const publicKey = info.schnorr.getPublicKey(testcase.privateKey);
      assert(info.schnorr.verify(signed.value, testcase.message, publicKey),
        'raw Schnorr private-key signature verification', testcase);
    }
    return rawOutcome(true, signed.value);
  }
  const verified = attempt(() => info.schnorr.verify(testcase.signature, testcase.message, testcase.publicKey));
  if (!verified.accepted) return rawOutcome(false);
  assert(typeof verified.value === 'boolean', 'raw Schnorr verification result type', testcase);
  const independent = attempt(() => tinySecp.verifySchnorr(testcase.message, testcase.publicKey, testcase.signature));
  if (independent.accepted) assert(independent.value === verified.value, 'raw tiny-secp256k1 Schnorr oracle', testcase);
  return rawOutcome(verified.value);
}

function blsScalars(curve, testcase) {
  const order = curve.fields.Fr.ORDER;
  return [bytesToNumber(testcase.secretA) % (order - 1n) + 1n, bytesToNumber(testcase.secretB) % (order - 1n) + 1n];
}

function fieldOperation(curve, testcase) {
  const field = testcase.operation.endsWith('_P') ? curve.fields.Fp : curve.fields.Fr;
  const modulus = field.ORDER;
  const a = bytesToNumber(testcase.secretA) % modulus;
  const b = bytesToNumber(testcase.secretB) % modulus;
  assert(field.eql(field.add(a, b), (a + b) % modulus), 'field addition oracle', testcase);
  assert(field.eql(field.mul(a, b), a * b % modulus), 'field multiplication oracle', testcase);
  assert(field.eql(field.sub(a, b), (a - b + modulus) % modulus), 'field subtraction oracle', testcase);
  if (a !== 0n) assert(field.eql(field.mul(a, field.inv(a)), 1n), 'field inversion identity', testcase);
  if (b !== 0n) {
    assert(field.eql(field.div(a, b), field.mul(a, field.inv(b))), 'field division identity', testcase);
  }
  assert(field.eql(field.sqr(a), field.mul(a, a)), 'field square identity', testcase);
  const square = field.sqr(a);
  const root = field.sqrt(square);
  assert(field.eql(field.sqr(root), square), 'field square-root identity', testcase);
  assert(field.eql(field.add(a, field.neg(a)), 0n), 'field negation identity', testcase);
  assert(field.eql(a, a) && field.eql(a, b) === (a === b), 'field equality oracle', testcase);
  assert(field.is0(a) === (a === 0n) && field.is0(0n), 'field zero oracle', testcase);
  return numberToBytes(field.mul(a, b), field.BYTES);
}

function pairingOperation(info, testcase) {
  const curve = info.curve;
  const [a, b] = blsScalars(curve, testcase);
  const P = curve.G1.Point.BASE.multiply(a);
  const Q = curve.G2.Point.BASE.multiply(b);
  const result = curve.pairing(P, Q);
  const equivalent = curve.pairing(curve.G1.Point.BASE.multiply(a * b % curve.fields.Fr.ORDER), curve.G2.Point.BASE);
  assert(curve.fields.Fp12.eql(result, equivalent), 'pairing bilinearity', testcase);
  if (testcase.curve === 'BLS12_381') {
    equalBytes(curve.fields.Fp12.toBytes(result), mclPairingBytes(P, Q), 'mcl-wasm pairing oracle', testcase);
  } else if (testcase.curve === 'alt_bn128') {
    ffPairingOracle(info, result, testcase);
  }
  if (testcase.operation === 'BLS_FinalExp') {
    const miller = curve.pairing(P, Q, false);
    assert(curve.fields.Fp12.eql(curve.fields.Fp12.finalExponentiate(miller), result), 'final exponentiation identity', testcase);
  }
  return curve.fields.Fp12.toBytes(result);
}

function blsOperation(info, testcase) {
  const curve = info.curve;
  if (testcase.operation === 'BignumCalc_Mod_BLS12_381_P' || testcase.operation === 'BignumCalc_Mod_BLS12_381_R') {
    return fieldOperation(curve, testcase);
  }
  if (testcase.operation === 'BLS_Pairing' || testcase.operation === 'BLS_FinalExp') return pairingOperation(info, testcase);
  const [a, b] = blsScalars(curve, testcase);
  const P = curve.G1.Point.BASE.multiply(a);
  const P2 = curve.G1.Point.BASE.multiply(b);
  const Q = curve.G2.Point.BASE.multiply(a);
  const Q2 = curve.G2.Point.BASE.multiply(b);
  let result;
  switch (testcase.operation) {
    case 'BLS_PrivateToPublic': {
      const secret = numberToBytes(a, curve.fields.Fr.BYTES);
      result = curve.longSignatures.getPublicKey(secret);
      assert(result.equals(P), 'BLS private/public derivation', testcase);
      break;
    }
    case 'BLS_PrivateToPublic_G2': result = Q; break;
    case 'BLS_HashToG1': result = curve.G1.hashToCurve(testcase.message, testcase.dst.length > 0 ? { DST: testcase.dst } : undefined); break;
    case 'BLS_HashToG2': result = curve.G2.hashToCurve(testcase.message, testcase.dst.length > 0 ? { DST: testcase.dst } : undefined); break;
    case 'BLS_MapToG1': result = curve.G1.mapToCurve(a); break;
    case 'BLS_MapToG2': result = curve.G2.mapToCurve([a, b]); break;
    case 'BLS_Compress_G1':
    case 'BLS_Decompress_G1': result = curve.G1.Point.fromBytes(P.toBytes(true)); assert(result.equals(P), 'G1 codec round-trip', testcase); break;
    case 'BLS_Compress_G2':
    case 'BLS_Decompress_G2': result = curve.G2.Point.fromBytes(Q.toBytes(true)); assert(result.equals(Q), 'G2 codec round-trip', testcase); break;
    case 'BLS_IsG1OnCurve': P.assertValidity(); result = P; break;
    case 'BLS_IsG2OnCurve': Q.assertValidity(); result = Q; break;
    case 'BLS_G1_Add': {
      result = P.add(P2);
      const sum = (a + b) % curve.fields.Fr.ORDER;
      assert(sum === 0n ? result.is0() : result.equals(curve.G1.Point.BASE.multiply(sum)), 'G1 addition', testcase);
      break;
    }
    case 'BLS_G1_Mul': result = P.multiply(b); assert(result.equals(curve.G1.Point.BASE.multiply(a * b % curve.fields.Fr.ORDER)), 'G1 multiplication', testcase); break;
    case 'BLS_G1_Neg': result = P.negate(); assert(result.add(P).is0(), 'G1 negation', testcase); break;
    case 'BLS_G1_IsEq': assert(P.equals(P) && P.equals(P2) === (a === b), 'G1 equality', testcase); result = P; break;
    case 'BLS_G2_Add': {
      result = Q.add(Q2);
      const sum = (a + b) % curve.fields.Fr.ORDER;
      assert(sum === 0n ? result.is0() : result.equals(curve.G2.Point.BASE.multiply(sum)), 'G2 addition', testcase);
      break;
    }
    case 'BLS_G2_Mul': result = Q.multiply(b); assert(result.equals(curve.G2.Point.BASE.multiply(a * b % curve.fields.Fr.ORDER)), 'G2 multiplication', testcase); break;
    case 'BLS_G2_Neg': result = Q.negate(); assert(result.add(Q).is0(), 'G2 negation', testcase); break;
    case 'BLS_G2_IsEq': assert(Q.equals(Q) && Q.equals(Q2) === (a === b), 'G2 equality', testcase); result = Q; break;
    case 'BLS_Aggregate_G1':
      result = curve.longSignatures.aggregatePublicKeys([P, P2]);
      assert(result.equals(P.add(P2)), 'BLS public-key aggregation', testcase);
      break;
    case 'BLS_Aggregate_G2':
      result = curve.longSignatures.aggregateSignatures([Q, Q2]);
      assert(result.equals(Q.add(Q2)), 'BLS signature aggregation', testcase);
      break;
    case 'BLS_G1_MultiExp': result = P.multiply(b).add(P2.multiply(a)); break;
    case 'BLS_Sign':
    case 'BLS_Verify': {
      if (testcase.curve !== 'BLS12_381') throw new Error('BLS signatures require BLS12-381');
      const bls = curve.longSignatures;
      const secret = numberToBytes(a, curve.fields.Fr.BYTES);
      const hashed = bls.hash(testcase.message, testcase.dst.length > 0 ? testcase.dst : undefined);
      const signature = bls.sign(hashed, secret);
      const publicKey = bls.getPublicKey(secret);
      assert(bls.verify(signature, hashed, publicKey), 'BLS signature verification', testcase);
      const damaged = Uint8Array.from(signature.toBytes(true));
      damaged[bytesIndex(testcase.secretB, damaged.length)] ^= 1;
      let accepted = false;
      try {
        accepted = bls.verify(damaged, hashed, publicKey);
      } catch {
        accepted = false;
      }
      assert(!accepted, 'modified BLS signature rejection', testcase);
      result = signature;
      break;
    }
    default: throw new Error(`unknown BLS operation ${testcase.operation}`);
  }
  if (result instanceof Uint8Array) return result;
  mclGroupOracle(testcase, result, P, P2, Q, Q2, a, b);
  ffGroupOracle(info, testcase, result, P, P2, Q, Q2, a, b);
  if (result.is0()) return Uint8Array.of(0);
  result.assertValidity();
  return result.toBytes(true);
}

function materializeRawBls(info, testcase) {
  const curve = info.curve;
  const [a, b] = blsScalars(curve, testcase);
  const P = curve.G1.Point.BASE.multiply(a);
  const P2 = curve.G1.Point.BASE.multiply(b);
  const Q = curve.G2.Point.BASE.multiply(a);
  const Q2 = curve.G2.Point.BASE.multiply(b);
  const raw = { ...testcase, mode: 'raw', matched: true };
  if (testcase.operation === 'BLS_PrivateToPublic' || testcase.operation === 'BLS_PrivateToPublic_G2') {
    raw.privateKey = numberToBytes(a, curve.fields.Fr.BYTES);
  } else if (testcase.operation === 'BLS_Verify') {
    const bls = curve.longSignatures;
    const secret = numberToBytes(a, curve.fields.Fr.BYTES);
    const hashed = bls.hash(testcase.message, testcase.dst.length > 0 ? testcase.dst : undefined);
    raw.publicKey = Uint8Array.from(bls.getPublicKey(secret).toBytes(true));
    raw.signature = Uint8Array.from(bls.sign(hashed, secret).toBytes(true));
  } else if (['BLS_Decompress_G1', 'BLS_Decompress_G2', 'BLS_IsG1OnCurve', 'BLS_IsG2OnCurve'].includes(testcase.operation)) {
    raw.point = Uint8Array.from(testcase.operation.endsWith('G2') || testcase.operation.includes('G2')
      ? Q.toBytes(true) : P.toBytes(true));
  } else {
    const g2 = testcase.operation.includes('G2');
    raw.pointA = Uint8Array.from((g2 ? Q : P).toBytes(true));
    if (['BLS_G1_Add', 'BLS_G1_IsEq', 'BLS_G2_Add', 'BLS_G2_IsEq',
      'BLS_Aggregate_G1', 'BLS_Aggregate_G2', 'BLS_G1_MultiExp'].includes(testcase.operation)) {
      raw.pointB = Uint8Array.from((g2 ? Q2 : P2).toBytes(true));
    }
    if (['BLS_G1_Mul', 'BLS_G2_Mul', 'BLS_G1_MultiExp'].includes(testcase.operation)) {
      raw.scalar = numberToBytes(b, curve.fields.Fr.BYTES);
    }
  }
  return raw;
}

function executeRawBls(info, testcase, capabilities) {
  const curve = info.curve;
  if (testcase.operation === 'BLS_PrivateToPublic' || testcase.operation === 'BLS_PrivateToPublic_G2') {
    const publicKey = attempt(() => testcase.operation === 'BLS_PrivateToPublic'
      ? curve.longSignatures.getPublicKey(testcase.privateKey)
      : curve.G2.Point.BASE.multiply(bytesToNumber(testcase.privateKey)));
    if (!publicKey.accepted) return rawOutcome(false);
    publicKey.value.assertValidity();
    return rawOutcome(true, publicKey.value.toBytes(true));
  }
  if (testcase.operation === 'BLS_Verify') {
    const verified = attempt(() => {
      const hashed = curve.longSignatures.hash(testcase.message, testcase.dst);
      return curve.longSignatures.verify(testcase.signature, hashed, testcase.publicKey);
    });
    if (!verified.accepted) return rawOutcome(false);
    assert(typeof verified.value === 'boolean', 'raw BLS verification result type', testcase);
    if (verified.value === true && testcase.curve === 'BLS12_381') {
      // Independent mcl-wasm subgroup & canonical encoding check on accepted compressed key & signature.
      if (testcase.publicKey.length === 48) {
        assert(attempt(() => mclDeserializeBytes('G1', testcase.publicKey)).accepted, 'raw BLS accepted pubkey mcl oracle', testcase);
      }
      if (testcase.signature.length === 96) {
        assert(attempt(() => mclDeserializeBytes('G2', testcase.signature)).accepted, 'raw BLS accepted sig mcl oracle', testcase);
      }
    }
    return rawOutcome(verified.value);
  }
  const isG2 = testcase.operation.includes('G2');
  const Point = isG2 ? curve.G2.Point : curve.G1.Point;
  if (testcase.point !== undefined) {
    const parsed = attempt(() => {
      const p = Point.fromBytes(testcase.point);
      if (!p.is0()) p.assertValidity();
      return p;
    });
    if (testcase.curve === 'BLS12_381' && testcase.point.length === (isG2 ? 96 : 48)) {
      const mclOk = attempt(() => mclDeserializeBytes(isG2 ? 'G2' : 'G1', testcase.point));
      if (parsed.accepted) {
        assert(mclOk.accepted, `raw mcl-wasm ${isG2 ? 'G2' : 'G1'} subgroup/encoding oracle`, testcase);
        equalBytes(parsed.value.toBytes(true), mclOk.value.serialize(), `raw mcl-wasm ${isG2 ? 'G2' : 'G1'} serialize`, testcase);
      } else if (mclOk.accepted) {
        // mcl-wasm accepted a canonical compressed point — Noble must also accept it!
        throw new Error(`Noble rejected valid mcl-wasm ${isG2 ? 'G2' : 'G1'} point for ${testcase.operation}`);
      }
    }
    if (testcase.curve === 'alt_bn128' && capabilities.bn254G2RejectsNonCanonical && isG2 && parsed.accepted && !parsed.value.is0()) {
      const aff = parsed.value.toAffine();
      const p = curve.fields.Fp.ORDER;
      assert(aff.x.c0 < p && aff.x.c1 < p && aff.y.c0 < p && aff.y.c1 < p, 'BN254 G2 canonical coordinates', testcase);
    }
    if (!parsed.accepted) return rawOutcome(false);
    if (parsed.value.is0()) return rawOutcome(true, Uint8Array.of(0));
    equalBytes(Point.fromBytes(parsed.value.toBytes(true)).toBytes(true), parsed.value.toBytes(true),
      'raw BLS point codec round-trip', testcase);
    return rawOutcome(true, parsed.value.toBytes(true));
  }
  const calculated = attempt(() => {
    const P = Point.fromBytes(testcase.pointA);
    if (testcase.operation === 'BLS_G1_Neg' || testcase.operation === 'BLS_G2_Neg') return P.negate();
    if (testcase.operation === 'BLS_G1_Mul' || testcase.operation === 'BLS_G2_Mul') {
      return P.multiply(bytesToNumber(testcase.scalar));
    }
    const Q = Point.fromBytes(testcase.pointB);
    if (testcase.operation === 'BLS_G1_Add' || testcase.operation === 'BLS_G2_Add') return P.add(Q);
    if (testcase.operation === 'BLS_G1_IsEq' || testcase.operation === 'BLS_G2_IsEq') return P.equals(Q);
    if (testcase.operation === 'BLS_Aggregate_G1') return curve.longSignatures.aggregatePublicKeys([P, Q]);
    if (testcase.operation === 'BLS_Aggregate_G2') return curve.longSignatures.aggregateSignatures([P, Q]);
    if (testcase.operation === 'BLS_G1_MultiExp') {
      const scalar = bytesToNumber(testcase.scalar);
      return P.multiply(scalar).add(Q.multiply(scalar));
    }
    throw new Error('unknown raw BLS group operation');
  });
  if (!calculated.accepted) return rawOutcome(false);
  if (typeof calculated.value === 'boolean') return rawOutcome(true, calculated.value);
  if (calculated.value.is0()) return rawOutcome(true, Uint8Array.of(0));
  calculated.value.assertValidity();
  return rawOutcome(true, calculated.value.toBytes(true));
}

// --- New Protocol Operations (phase: 'protocols') ---

function executeEcdsaDer(curves, testcase) {
  const info = curves.get(testcase.curve);
  const curve = info.curve;
  const offset = testcase.offset ?? 0;
  const asBuffer = testcase.asBuffer === true;
  if (testcase.mode === 'raw') {
    const verified = attempt(() => curve.verify(testcase.signature, testcase.message, testcase.publicKey,
      { prehash: true, format: 'der', lowS: false }));
    if (info.jwkCurve !== undefined && verified.accepted) {
      const nodePub = attempt(() => nodePublicKeyFromBytes(info, testcase.publicKey));
      if (nodePub.accepted && nodePub.value !== undefined) {
        const nodeOk = attempt(() => nodeVerify(info.nodeHash, testcase.message,
          { key: nodePub.value, dsaEncoding: 'der' }, testcase.signature));
        if (nodeOk.accepted && verified.value === true) {
          assert(nodeOk.value === true, 'raw DER Node/OpenSSL false-accept check', testcase);
        }
      }
    }
    return rawOutcome(verified.accepted && verified.value === true);
  }

  const secret = normalizedSecret(info, testcase.secretA);
  const secretW = wrapBytes(secret, offset, asBuffer);
  const msgW = wrapBytes(testcase.message, (offset + 1) & 3, asBuffer);
  const publicKey = curve.getPublicKey(secretW.view, testcase.uncompressed !== true);
  const extraEntropy = testcase.extraEntropy === true ? testcase.secretB : undefined;
  const lowS = testcase.lowS !== false;
  const derSig = curve.sign(msgW.view, secretW.view, { prehash: true, format: 'der', lowS, extraEntropy });
  assertUnmodified(secretW, `${info.name} DER sign secret`);
  assertUnmodified(msgW, `${info.name} DER sign msg`);
  assertOwnedOutput(derSig, [secretW.view, msgW.view], `${info.name} DER sign`);

  assert(curve.verify(derSig, msgW.view, publicKey, { prehash: true, format: 'der', lowS }), 'DER verify', testcase);
  assert(!curve.verify(derSig, damagedMessage(testcase.message), publicKey, { prehash: true, format: 'der', lowS }),
    'DER modified-message rejection', testcase);
  const damagedSig = Uint8Array.from(derSig);
  damagedSig[bytesIndex(testcase.secretB, damagedSig.length)] ^= 1;
  const damagedOk = attempt(() => curve.verify(damagedSig, testcase.message, publicKey, { prehash: true, format: 'der', lowS }));
  assert(!(damagedOk.accepted && damagedOk.value === true), 'DER modified-signature rejection', testcase);

  // Also test prehash: false with 32/48/66-byte digest
  const prehashed = createHash(info.nodeHash ?? 'sha256').update(testcase.message).digest();
  const rawHashSig = curve.sign(prehashed, secret, { prehash: false, format: 'der', lowS });
  assert(curve.verify(rawHashSig, prehashed, publicKey, { prehash: false, format: 'der', lowS }), 'DER prehash:false verify', testcase);

  const nativeKeys = nodeKeyPair(info, secret, curve.getPublicKey(secret, true));
  if (nativeKeys !== undefined) {
    assert(nodeVerify(info.nodeHash, testcase.message, { key: nativeKeys.publicKey, dsaEncoding: 'der' }, derSig),
      'Node OpenSSL DER verify oracle', testcase);
    const nodeDerSig = nodeSign(info.nodeHash, testcase.message, { key: nativeKeys.privateKey, dsaEncoding: 'der' });
    assert(curve.verify(nodeDerSig, testcase.message, publicKey, { prehash: true, format: 'der', lowS: false }),
      'Node OpenSSL DER sign oracle', testcase);
  }
  return derSig;
}

function executeEddsaVariants(edVariants, testcase, capabilities) {
  const variant = edVariants.get(testcase.curve);
  const scheme = variant.scheme;
  const offset = testcase.offset ?? 0;
  const asBuffer = testcase.asBuffer === true;
  const context = testcase.dst;
  const secretW = wrapBytes(testcase.secretA, offset, asBuffer);
  const msgW = wrapBytes(testcase.message, (offset + 1) & 3, asBuffer);
  const ctxW = wrapBytes(context, (offset + 2) & 3, asBuffer);
  const publicKey = scheme.getPublicKey(secretW.view);

  // ed25519ctx in RFC 8032 requires non-empty context (1..255 bytes); OpenSSL rejects empty context.
  const effectiveCtx = testcase.curve === 'ed25519ctx' && context.length === 0 ? Uint8Array.of(0x42) : context;
  const effCtxW = wrapBytes(effectiveCtx, (offset + 2) & 3, asBuffer);
  if (testcase.curve === 'ed25519ctx' && capabilities.ed25519ctxRejectsEmpty) {
    assert(!attempt(() => scheme.sign(msgW.view, secretW.view, { context: new Uint8Array(0) })).accepted,
      'ed25519ctx empty context rejection', testcase);
  }

  const sig = scheme.sign(msgW.view, secretW.view, { context: effCtxW.view });
  assertUnmodified(secretW, `${testcase.curve} sign secret`);
  assertUnmodified(msgW, `${testcase.curve} sign msg`);
  assertUnmodified(effCtxW, `${testcase.curve} sign context`);
  assertOwnedOutput(sig, [secretW.view, msgW.view, effCtxW.view], `${testcase.curve} sign`);
  assert(scheme.verify(sig, msgW.view, publicKey, { context: effCtxW.view }), `${testcase.curve} verify`, testcase);
  assert(!scheme.verify(sig, damagedMessage(testcase.message), publicKey, { context: effCtxW.view }),
    `${testcase.curve} damaged message rejection`, testcase);
  // Different context must fail
  const altCtx = effectiveCtx.length === 0 ? Uint8Array.of(1) : Uint8Array.from(effectiveCtx, (b, i) => i === 0 ? b ^ 1 : b);
  assert(!scheme.verify(sig, testcase.message, publicKey, { context: altCtx }),
    `${testcase.curve} context domain separation`, testcase);
  const damagedSig = Uint8Array.from(sig);
  damagedSig[bytesIndex(testcase.secretB, damagedSig.length)] ^= 1;
  const dOk = attempt(() => scheme.verify(damagedSig, testcase.message, publicKey, { context: effCtxW.view }));
  assert(!(dOk.accepted && dOk.value === true), `${testcase.curve} damaged sig rejection`, testcase);
  assertUnmodified(ctxW, `${testcase.curve} original dst`);
  return sig;
}

function executePrimeOrderGroup(primeGroups, testcase, capabilities) {
  const { group, hasher } = primeGroups.get(testcase.curve);
  const Point = group.Point;
  const Fn = Point.Fn;
  const a = bytesToNumber(testcase.secretA) % (Fn.ORDER - 1n) + 1n;
  const b = bytesToNumber(testcase.secretB) % (Fn.ORDER - 1n) + 1n;
  const P = Point.BASE.multiply(a);
  const Q = Point.BASE.multiply(b);
  const sum = (a + b) % Fn.ORDER;
  assert(sum === 0n ? P.add(Q).is0() : P.add(Q).equals(Point.BASE.multiply(sum)), `${testcase.curve} add`, testcase);
  assert(P.subtract(Q).add(Q).equals(P), `${testcase.curve} sub`, testcase);
  assert(P.add(P.negate()).is0(), `${testcase.curve} neg`, testcase);
  assert(P.multiply(b).equals(Point.BASE.multiply((a * b) % Fn.ORDER)), `${testcase.curve} mul`, testcase);
  const enc = P.toBytes();
  assertOwnedOutput(enc, [], `${testcase.curve} toBytes`);
  assert(Point.fromBytes(enc).equals(P), `${testcase.curve} codec round-trip`, testcase);
  assert(Point.fromBytes(Point.ZERO.toBytes()).is0(), `${testcase.curve} identity codec`, testcase);
  // Hash-to-curve & hash-to-scalar (including DST > 255B via repeated DST when dst is non-empty)
  const dst = testcase.dst.length > 0 ? testcase.dst : Uint8Array.from(Buffer.from('NOBLE-FUZZ-DST'));
  const H1 = hasher.hashToCurve(testcase.message, { DST: dst });
  assert(Point.fromBytes(H1.toBytes()).equals(H1), `${testcase.curve} hashToCurve codec`, testcase);
  if (typeof hasher.hashToScalar === 'function') {
    const longDst = new Uint8Array(260).fill(0x41);
    const s1 = hasher.hashToScalar(testcase.message, { DST: dst });
    const s2 = hasher.hashToScalar(testcase.message, { DST: longDst });
    assert(s1 >= 0n && s1 < Fn.ORDER && s2 >= 0n && s2 < Fn.ORDER, `${testcase.curve} hashToScalar range`, testcase);
  }
  // Mutated point decoding must either reject or round-trip canonically
  const mutated = Uint8Array.from(enc);
  mutated[bytesIndex(testcase.secretB, mutated.length)] ^= 1 << (testcase.secretA[0] & 7);
  const dec = attempt(() => Point.fromBytes(mutated));
  if (dec.accepted) {
    equalBytes(dec.value.toBytes(), mutated, `${testcase.curve} canonical mutated decode`, testcase);
  }
  if (capabilities.ristrettoZeroIsSmallOrder && typeof Point.ZERO.isSmallOrder === 'function') {
    assert(Point.ZERO.isSmallOrder() === true, `${testcase.curve} ZERO.isSmallOrder()`, testcase);
  }
  return enc;
}

function executeHashToCurveAll(hashers, testcase, capabilities) {
  const entry = hashers.get(testcase.curve);
  const { hasher, kind } = entry;
  const offset = testcase.offset ?? 0;
  const asBuffer = testcase.asBuffer === true;
  const msgW = wrapBytes(testcase.message, offset, asBuffer);
  const dst = testcase.dst.length > 0 ? testcase.dst : Uint8Array.from(Buffer.from('NOBLE-H2C-DST'));
  const dstW = wrapBytes(dst, (offset + 1) & 3, asBuffer);
  const P = hasher.hashToCurve(msgW.view, { DST: dstW.view });
  assertUnmodified(msgW, `${testcase.curve} hashToCurve msg`);
  assertUnmodified(dstW, `${testcase.curve} hashToCurve dst`);
  if (!P.is0() && typeof P.assertValidity === 'function') P.assertValidity();
  const P2 = hasher.hashToCurve(testcase.message, { DST: dst });
  assert(P.equals(P2), `${testcase.curve} hashToCurve determinism`, testcase);

  if (typeof hasher.encodeToCurve === 'function') {
    const E = hasher.encodeToCurve(msgW.view, { DST: dstW.view });
    if (!E.is0() && typeof E.assertValidity === 'function') E.assertValidity();
  }
  if (capabilities.allowEmptyDST) {
    const E0 = hasher.hashToCurve(testcase.message, { DST: new Uint8Array(0), allowEmptyDST: true });
    if (!E0.is0() && typeof E0.assertValidity === 'function') E0.assertValidity();
    assert(!attempt(() => hasher.hashToCurve(testcase.message, { DST: new Uint8Array(0) })).accepted,
      `${testcase.curve} empty DST without allowEmptyDST must throw`, testcase);
  }
  // Test >255-byte DST (RFC 9380 Section 5.3.3 oversized DST hashing)
  const bigDst = new Uint8Array(270).fill(0x5a);
  bigDst[0] = testcase.secretA[0];
  const Pbig = hasher.hashToCurve(testcase.message, { DST: bigDst });
  if (!Pbig.is0() && typeof Pbig.assertValidity === 'function') Pbig.assertValidity();

  // Check mapToCurve(u + p) === mapToCurve(u) on Weierstrass (catches ANT-2026-15SXLX0V)
  if (kind === 'weierstrass' && capabilities.nistMapToCurveModP && typeof hasher.mapToCurve === 'function' && entry.Fp !== undefined) {
    const u = bytesToNumber(testcase.secretA) % entry.Fp.ORDER;
    const m1 = hasher.mapToCurve(u);
    const m2 = hasher.mapToCurve(u + entry.Fp.ORDER);
    assert(m1.equals(m2), `${testcase.curve} mapToCurve(u + p) invariance`, testcase);
  }
  return P.is0() ? Uint8Array.of(0) : P.toBytes(true);
}

function executeOprf(oprfSuites, testcase, capabilities) {
  const { suite, weierstrass } = oprfSuites.get(testcase.curve);
  const rng = deterministicRng(testcase.secretA, testcase.secretB, `oprf:${testcase.curve}`);
  const offset = testcase.offset ?? 0;
  const asBuffer = testcase.asBuffer === true;
  const msgW = wrapBytes(testcase.message, offset, asBuffer);
  const seed = testcase.secretA.length >= 32 ? testcase.secretA.subarray(0, 32) : numberToBytes(bytesToNumber(testcase.secretA), 32);
  const keyInfo = testcase.dst.subarray(0, Math.min(32, testcase.dst.length));

  // Mode 0: OPRF
  const keys = suite.oprf.deriveKeyPair(seed, keyInfo);
  const { blind, blinded } = suite.oprf.blind(msgW.view, rng);
  const evaluated = suite.oprf.blindEvaluate(keys.secretKey, blinded);
  const finalized = suite.oprf.finalize(msgW.view, blind, evaluated);
  const direct = suite.oprf.evaluate(keys.secretKey, msgW.view);
  assertUnmodified(msgW, `${testcase.curve} OPRF msg`);
  equalBytes(finalized, direct, `${testcase.curve} OPRF round-trip`, testcase);

  // Uncompressed point rejection on Weierstrass OPRF (ANT-2026-WUVUSCQY)
  if (weierstrass !== undefined && capabilities.oprfRejectsUncompressed) {
    const uncompressed = weierstrass.Point.fromBytes(blinded).toBytes(false);
    assert(!attempt(() => suite.oprf.blindEvaluate(keys.secretKey, uncompressed)).accepted,
      `${testcase.curve} OPRF must reject uncompressed point`, testcase);
  }

  // Mode 1: VOPRF + tampered proof rejection
  const vkeys = suite.voprf.deriveKeyPair(seed, keyInfo);
  const vb = suite.voprf.blind(testcase.message, rng);
  const ve = suite.voprf.blindEvaluate(vkeys.secretKey, vkeys.publicKey, vb.blinded, rng);
  const vfin = suite.voprf.finalize(testcase.message, vb.blind, ve.evaluated, vb.blinded, vkeys.publicKey, ve.proof);
  const vdir = suite.voprf.evaluate(vkeys.secretKey, testcase.message);
  equalBytes(vfin, vdir, `${testcase.curve} VOPRF round-trip`, testcase);
  const badProof = Uint8Array.from(ve.proof);
  badProof[bytesIndex(testcase.secretB, badProof.length)] ^= 1;
  assert(!attempt(() => suite.voprf.finalize(testcase.message, vb.blind, ve.evaluated, vb.blinded, vkeys.publicKey, badProof)).accepted,
    `${testcase.curve} VOPRF tampered proof rejection`, testcase);

  // Mode 2: POPRF + domain separation
  const pop = suite.poprf(keyInfo);
  const pkeys = pop.deriveKeyPair(seed, keyInfo);
  const pb = pop.blind(testcase.message, pkeys.publicKey, rng);
  const pe = pop.blindEvaluate(pkeys.secretKey, pb.blinded, rng);
  const pfin = pop.finalize(testcase.message, pb.blind, pe.evaluated, pb.blinded, pe.proof, pb.tweakedKey);
  const pdir = pop.evaluate(pkeys.secretKey, testcase.message);
  equalBytes(pfin, pdir, `${testcase.curve} POPRF round-trip`, testcase);
  const altInfo = keyInfo.length === 0 ? Uint8Array.of(1) : Uint8Array.from(keyInfo, (x, i) => i === 0 ? x ^ 1 : x);
  const pAlt = suite.poprf(altInfo).evaluate(pkeys.secretKey, testcase.message);
  assert(!Buffer.from(pdir).equals(Buffer.from(pAlt)), `${testcase.curve} POPRF info separation`, testcase);
  return finalized;
}

function executeFrostSign(frostSuites, testcase, capabilities) {
  const { suite, nativeCurve } = frostSuites.get(testcase.curve);
  const rng = deterministicRng(testcase.secretA, testcase.secretB, `frost-sign:${testcase.curve}`);
  const deal = suite.trustedDealer({ min: 2, max: 3 }, undefined, undefined, rng);
  const ids = Object.keys(deal.secretShares);
  const chosen = [ids[0], ids[1 + (testcase.secretA[0] & 1)]];
  const c0 = suite.commit(deal.secretShares[chosen[0]], rng);
  const c1 = suite.commit(deal.secretShares[chosen[1]], rng);
  const comms = [c0.commitments, c1.commitments];
  const s0 = suite.signShare(deal.secretShares[chosen[0]], deal.public, c0.nonces, comms, testcase.message);
  const s1 = suite.signShare(deal.secretShares[chosen[1]], deal.public, c1.nonces, comms, testcase.message);
  // Nonce reuse must fail closed (nonces zeroed in place by signShare)
  assert(!attempt(() => suite.signShare(deal.secretShares[chosen[0]], deal.public, c0.nonces, comms, testcase.message)).accepted,
    `${testcase.curve} FROST nonce reuse rejection`, testcase);
  assert(suite.verifyShare(deal.public, comms, testcase.message, chosen[0], s0), `${testcase.curve} FROST verifyShare 0`, testcase);
  assert(suite.verifyShare(deal.public, comms, testcase.message, chosen[1], s1), `${testcase.curve} FROST verifyShare 1`, testcase);

  const sig = suite.aggregate(deal.public, comms, testcase.message, { [chosen[0]]: s0, [chosen[1]]: s1 });
  const groupPub = deal.public.commitments[0];
  assert(suite.verify(sig, testcase.message, groupPub), `${testcase.curve} FROST verify`, testcase);
  assert(!suite.verify(sig, damagedMessage(testcase.message), groupPub),
    `${testcase.curve} FROST damaged message rejection`, testcase);

  // Tampered share must fail aggregate with cheater attribution
  const badShare = Uint8Array.from(s1);
  badShare[0] ^= 1;
  assert(!attempt(() => suite.aggregate(deal.public, comms, testcase.message, { [chosen[0]]: s0, [chosen[1]]: badShare })).accepted,
    `${testcase.curve} FROST tampered share rejection`, testcase);

  // Tampered signature must return false (and not throw on v2.4+: ANT-2026-USHT3FQU)
  const badSig = Uint8Array.from(sig);
  badSig[bytesIndex(testcase.secretB, badSig.length)] ^= 1;
  const badVer = attempt(() => suite.verify(badSig, testcase.message, groupPub));
  if (capabilities.frostVerifyNoThrow) {
    assert(badVer.accepted && badVer.value === false, `${testcase.curve} FROST bad sig returns false`, testcase);
  } else {
    assert(!(badVer.accepted && badVer.value === true), `${testcase.curve} FROST bad sig rejected`, testcase);
  }

  // Native curve interop check where RFC 9591 matches curve's native signature format (Ed25519 / Ed448 / BIP340 Schnorr)
  if (nativeCurve !== undefined) {
    const nativePub = testcase.curve === 'secp256k1_schnorr' ? groupPub.subarray(1) : groupPub;
    assert(nativeCurve.verify(sig, testcase.message, nativePub),
      `${testcase.curve} FROST native curve verify interop`, testcase);
  }
  return sig;
}

function executeFrostDkg(frostSuites, testcase, capabilities) {
  const { suite } = frostSuites.get(testcase.curve);
  const rng = deterministicRng(testcase.secretA, testcase.secretB, `frost-dkg:${testcase.curve}`);
  const id1 = suite.Identifier.fromNumber(1);
  const id2 = suite.Identifier.fromNumber(2);
  const id3 = suite.Identifier.fromNumber(3);
  const signers = { min: 2, max: 3 };
  const r1 = [id1, id2, id3].map((id) => suite.DKG.round1(id, signers, undefined, rng));
  const pubs = r1.map((x) => x.public);

  // Roster-substitution attack check (openvuln high finding, fixed in f685d7b4)
  if (capabilities.frostDkgRosterCheck) {
    const id4 = suite.Identifier.fromNumber(4);
    assert(!attempt(() => suite.DKG.round2(r1[0].secret, [pubs[1], pubs[2]], [id1, id2, id4])).accepted,
      `${testcase.curve} FROST DKG.round2 roster substitution rejection`, testcase);
  }

  const r2 = r1.map((x, idx) => suite.DKG.round2(x.secret, pubs.filter((_, j) => j !== idx),
    capabilities.frostDkgRosterCheck ? [id1, id2, id3] : undefined));
  const ids = [id1, id2, id3];
  const r3 = r1.map((x, idx) => suite.DKG.round3(
    x.secret,
    pubs.filter((_, j) => j !== idx),
    r2.filter((_, j) => j !== idx).map((pkg) => pkg[ids[idx]]),
  ));
  equalBytes(r3[0].public.commitments[0], r3[1].public.commitments[0], `${testcase.curve} DKG verifyingKey 0==1`, testcase);
  equalBytes(r3[1].public.commitments[0], r3[2].public.commitments[0], `${testcase.curve} DKG verifyingKey 1==2`, testcase);

  // Sign & verify using the DKG-derived keys!
  const c0 = suite.commit(r3[0].secret, rng);
  const c2 = suite.commit(r3[2].secret, rng);
  const comms = [c0.commitments, c2.commitments];
  const s0 = suite.signShare(r3[0].secret, r3[0].public, c0.nonces, comms, testcase.message);
  const s2 = suite.signShare(r3[2].secret, r3[2].public, c2.nonces, comms, testcase.message);
  const sig = suite.aggregate(r3[0].public, comms, testcase.message, { [id1]: s0, [id3]: s2 });
  assert(suite.verify(sig, testcase.message, r3[0].public.commitments[0]), `${testcase.curve} DKG threshold sign/verify`, testcase);
  return sig;
}

function executeBlsExtended(pairing, testcase, capabilities) {
  const blsInfo = pairing.get('BLS12_381');
  const bnInfo = pairing.get('alt_bn128');
  const bls = blsInfo.curve;
  const bn = bnInfo.curve;
  const [a, bRaw] = blsScalars(bls, testcase);
  const b = a === bRaw ? (bRaw === 1n ? 2n : bRaw - 1n) : bRaw;
  const skA = numberToBytes(a, bls.fields.Fr.BYTES);
  const skB = numberToBytes(b, bls.fields.Fr.BYTES);

  // 1. shortSignatures (48B G1 sigs, 96B G2 pubkeys) + aggregate + verifyBatch
  const dst = testcase.dst.length > 0 ? testcase.dst : undefined;
  const ss = bls.shortSignatures;
  const m1 = ss.hash(testcase.message, dst);
  const m2 = ss.hash(damagedMessage(testcase.message), dst);
  const sig1 = ss.sign(m1, skA);
  const sig2 = ss.sign(m2, skB);
  const pk1 = ss.getPublicKey(skA);
  const pk2 = ss.getPublicKey(skB);
  assert(ss.verify(sig1, m1, pk1), 'BLS shortSignatures verify', testcase);
  assert(!ss.verify(sig1, m2, pk1), 'BLS shortSignatures wrong-message rejection', testcase);
  const aggSig = ss.aggregateSignatures([sig1, sig2]);
  assert(ss.verifyBatch(aggSig, [{ message: m1, publicKey: pk1 }, { message: m2, publicKey: pk2 }]),
    'BLS shortSignatures verifyBatch', testcase);
  assert(!ss.verifyBatch(aggSig, [{ message: m2, publicKey: pk1 }, { message: m1, publicKey: pk2 }]),
    'BLS shortSignatures verifyBatch swapped rejection', testcase);

  // 2. longSignatures verifyBatch + infinity aggregate (f04f026a)
  const ls = bls.longSignatures;
  const lm1 = ls.hash(testcase.message, dst);
  const lm2 = ls.hash(damagedMessage(testcase.message), dst);
  const lsig1 = ls.sign(lm1, skA);
  const lsig2 = ls.sign(lm2, skB);
  const lpk1 = ls.getPublicKey(skA);
  const lpk2 = ls.getPublicKey(skB);
  const lagg = ls.aggregateSignatures([lsig1, lsig2]);
  assert(ls.verifyBatch(lagg, [{ message: lm1, publicKey: lpk1 }, { message: lm2, publicKey: lpk2 }]),
    'BLS longSignatures verifyBatch', testcase);
  if (capabilities.blsAggregateInfinity) {
    assert(ls.aggregatePublicKeys([lpk1, lpk1.negate()]).is0(), 'BLS aggregatePublicKeys P+(-P)==0', testcase);
    assert(ls.aggregateSignatures([lsig1, lsig1.negate()]).is0(), 'BLS aggregateSignatures S+(-S)==0', testcase);
  }

  // 3. pairingBatch === product of pairings
  const P1 = bls.G1.Point.BASE.multiply(a);
  const P2 = bls.G1.Point.BASE.multiply(b);
  const Q1 = bls.G2.Point.BASE.multiply(b);
  const Q2 = bls.G2.Point.BASE.multiply(a);
  const batch = bls.pairingBatch([{ g1: P1, g2: Q1 }, { g1: P2, g2: Q2 }]);
  const prod = bls.fields.Fp12.mul(bls.pairing(P1, Q1), bls.pairing(P2, Q2));
  assert(bls.fields.Fp12.eql(batch, prod), 'BLS12-381 pairingBatch identity', testcase);

  // 4. BN254 G2 clearCofactor & non-canonical coordinate check (ANT-2026-FU4G9TJU, ANT-2026-Y29TLQ9S)
  if (capabilities.bn254ClearCofactorWorks) {
    const bnQ = bn.G2.Point.BASE.multiply(a % (bn.fields.Fr.ORDER - 1n) + 1n);
    const cleared = bnQ.clearCofactor();
    assert(!cleared.is0(), 'BN254 G2 clearCofactor non-zero on subgroup point', testcase);
  }
  if (capabilities.bn254G2RejectsNonCanonical) {
    const p = bn.fields.Fp.ORDER;
    const g2 = bn.G2.Point.BASE.toAffine();
    const badG2 = new Uint8Array(128);
    badG2.set(numberToBytes(g2.x.c0 + p, 32), 0);
    badG2.set(numberToBytes(g2.x.c1, 32), 32);
    badG2.set(numberToBytes(g2.y.c0, 32), 64);
    badG2.set(numberToBytes(g2.y.c1, 32), 96);
    assert(!attempt(() => bn.G2.Point.fromBytes(badG2)).accepted, 'BN254 G2 non-canonical coord rejection', testcase);
  }
  return aggSig.toBytes(true);
}

function executePoseidonFft(poseidonState, testcase) {
  const { poseidonFn, poseidonSpongeFn, fftMod, Fr } = poseidonState;
  const a = bytesToNumber(testcase.secretA) % Fr.ORDER;
  const b = bytesToNumber(testcase.secretB) % Fr.ORDER;
  const c = bytesToNumber(testcase.message) % Fr.ORDER;
  const p1 = poseidonFn([a, b, c]);
  const p2 = poseidonFn([a, b, c]);
  assert(p1.length === 3 && p1.every((v, i) => v === p2[i] && v >= 0n && v < Fr.ORDER), 'Poseidon determinism & range', testcase);

  // Sponge absorb/squeeze determinism
  const sp1 = poseidonSpongeFn();
  const sp2 = poseidonSpongeFn();
  sp1.absorb([a, b]);
  sp1.absorb([c]);
  sp2.absorb([a, b, c]);
  const sq1 = sp1.squeeze(2);
  const sq2 = sp2.squeeze(2);
  assert(sq1.length === 2 && sq1.every((v, i) => v === sq2[i]), 'PoseidonSponge chunk invariance', testcase);

  // FFT direct/inverse round-trip (size 8 over BN254 Fr)
  const poly = [a, b, c, (a + b) % Fr.ORDER, (a * b) % Fr.ORDER, (b + c) % Fr.ORDER, 1n, 0n];
  const transformed = fftMod.direct(poly);
  const recovered = fftMod.inverse(transformed);
  assert(recovered.length === poly.length && recovered.every((v, i) => v === poly[i]), 'FFT direct/inverse round-trip', testcase);
  return numberToBytes(p1[0], 32);
}

async function executeWebCryptoCurve(webcryptoInfo, curves, testcase, capabilities) {
  const { wc, pureName, kind } = webcryptoInfo.get(testcase.curve);
  const pure = curves.get(pureName).curve;
  const keys = await wc.keygen();
  if (kind === 'weierstrass' || kind === 'edwards') {
    const pubFromSk = await wc.getPublicKey(keys.secretKey);
    equalBytes(pubFromSk, keys.publicKey, `WebCrypto ${testcase.curve} getPublicKey`, testcase);
    if (capabilities.webcryptoJwkClean) {
      const jwkPub = await wc.getPublicKey(keys.secretKey, { formatPub: 'jwk' });
      assert(jwkPub.d === undefined, `WebCrypto ${testcase.curve} JWK public key must not leak d`, testcase);
      // Also test JWK -> JWK getPublicKey path (ANT-2026-L5Y586SH)
      const jwkSec = await wc.utils.convertSecretKey(keys.secretKey, 'pkcs8', 'jwk');
      const jwkPubFromJwk = await wc.getPublicKey(jwkSec, { formatSec: 'jwk', formatPub: 'jwk' });
      assert(jwkPubFromJwk.d === undefined, `WebCrypto ${testcase.curve} JWK->JWK public key must not leak d`, testcase);
    }
    const rawPub = await wc.utils.convertPublicKey(keys.publicKey, 'spki', 'raw');
    const sig = await wc.sign(testcase.message, keys.secretKey);
    assert(await wc.verify(sig, testcase.message, keys.publicKey), `WebCrypto ${testcase.curve} verify`, testcase);
    assert(!(await wc.verify(sig, damagedMessage(testcase.message), keys.publicKey)),
      `WebCrypto ${testcase.curve} modified-message rejection`, testcase);
    // Cross-verify against pure-JS noble-curves!
    const pureOpts = kind === 'weierstrass' ? { prehash: true, format: 'compact', lowS: false } : undefined;
    assert(pure.verify(sig, testcase.message, rawPub, pureOpts),
      `WebCrypto ${testcase.curve} -> pure-JS verify interop`, testcase);
    // Pure-JS sign -> WebCrypto verify!
    const pureSec = normalizedSecret(curves.get(pureName), testcase.secretA);
    const pureRawPub = kind === 'weierstrass' ? pure.getPublicKey(pureSec, false) : pure.getPublicKey(pureSec);
    const pureSig = pure.sign(testcase.message, pureSec, kind === 'weierstrass' ? { prehash: true, format: 'compact' } : undefined);
    assert(await wc.verify(pureSig, testcase.message, pureRawPub, { formatPub: 'raw' }),
      `pure-JS -> WebCrypto ${testcase.curve} verify interop`, testcase);
    return sig;
  }
  // Montgomery ECDH (x25519 / x448)
  const rawPub = await wc.utils.convertPublicKey(keys.publicKey, 'spki', 'raw');
  const peer = pure.keygen(testcase.secretA);
  const sharedWc = await wc.getSharedSecret(keys.secretKey, peer.publicKey, { formatPub: 'raw' });
  const sharedPure = pure.getSharedSecret(peer.secretKey, rawPub);
  equalBytes(sharedWc, sharedPure, `WebCrypto ${testcase.curve} ECDH interop`, testcase);
  return sharedWc;
}

export async function createCurvesTarget(sourceDirectory) {
  const load = await packageImporter('@noble/curves', sourceDirectory);
  const [secp, nist, ed25519Module, ed448Module, misc, blsModule, bnModule, wcModule, poseidonModule, fftModule, ffBn128] = await Promise.all([
    load('secp256k1.js'), load('nist.js'), load('ed25519.js'), load('ed448.js'), load('misc.js'),
    load('bls12-381.js'), load('bn254.js'), load('webcrypto.js'),
    load('abstract/poseidon.js'), load('abstract/fft.js'), buildBn128(true),
  ]);

  // Startup KATs
  equalBytes(ed25519Module.ristretto255.Point.BASE.toBytes(),
    Uint8Array.from(Buffer.from('e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76', 'hex')),
    'Ristretto255 base-point encoding known answer', { operation: 'startup', curve: 'ristretto255' });
  equalBytes(ed448Module.decaf448.Point.BASE.toBytes(),
    Uint8Array.from(Buffer.from(
      '6666666666666666666666666666666666666666666666666666666633333333333333333333333333333333333333333333333333333333',
      'hex')),
    'Decaf448 base-point encoding known answer', { operation: 'startup', curve: 'decaf448' });
  const emptyMessage = new Uint8Array();
  equalBytes(blsModule.bls12_381.G1.hashToCurve(emptyMessage).toBytes(true),
    Uint8Array.from(Buffer.from(
      'b2e0e662181bd9f8cd8ef246071357cd07a23c4391e879b49e32084dcc1a2aede123c8e8bfcde92edac229e28b719142',
      'hex')),
    'BLS12-381 G1 hash-to-curve known answer', { operation: 'startup', curve: 'BLS12_381' });
  equalBytes(blsModule.bls12_381.G2.hashToCurve(emptyMessage).toBytes(true),
    Uint8Array.from(Buffer.from(
      'a8aab303e33ed14f4a904004a92bd26ffc969c1d1e7d4b7f0c04150a73e1845a911e51a2b2d369d5cef06560c5ac9f5' +
      '715c01566993d4469805df3e1f29b536481a832bf2751b6908faed6776d062d585521889232999d72b679d6e38bb5cfff',
      'hex')),
    'BLS12-381 G2 hash-to-curve known answer', { operation: 'startup', curve: 'BLS12_381' });

  await mcl.init(mcl.BLS12_381);
  mcl.setETHserialization(true);

  // Feature-detect post-2.3.0 capabilities so both pinned 2.3.0 and local 2.4.0+ work cleanly
  const isV24Plus = attempt(() => nist.p256_hasher.hashToCurve(emptyMessage, { DST: emptyMessage, allowEmptyDST: true })).accepted;
  const blsAggregateInfinity = attempt(() => blsModule.bls12_381.longSignatures.aggregatePublicKeys([
    blsModule.bls12_381.G1.Point.BASE,
    blsModule.bls12_381.G1.Point.BASE.negate(),
  ]).is0()).value === true;
  const oprfRejectsUncompressed = (() => {
    const k = nist.p256_oprf.oprf.deriveKeyPair(new Uint8Array(32).fill(1), new Uint8Array());
    const { blinded } = nist.p256_oprf.oprf.blind(Uint8Array.of(1), deterministicRng(new Uint8Array(32).fill(2), new Uint8Array(32).fill(3), 'p'));
    const unc = nist.p256.Point.fromBytes(blinded).toBytes(false);
    return !attempt(() => nist.p256_oprf.oprf.blindEvaluate(k.secretKey, unc)).accepted;
  })();
  const frostVerifyNoThrow = (() => {
    const deal = ed25519Module.ed25519_FROST.trustedDealer({ min: 2, max: 2 }, undefined, undefined,
      deterministicRng(new Uint8Array(32).fill(4), new Uint8Array(32).fill(5), 'fv'));
    const r = attempt(() => ed25519Module.ed25519_FROST.verify(new Uint8Array(64).fill(0xff), Uint8Array.of(1), deal.public.commitments[0]));
    return r.accepted && r.value === false;
  })();
  const frostDkgRosterCheck = (() => {
    const f = nist.p256_FROST;
    const rng = deterministicRng(new Uint8Array(32).fill(6), new Uint8Array(32).fill(7), 'dkg');
    const a = f.DKG.round1(f.Identifier.fromNumber(1), { min: 2, max: 2 }, undefined, rng);
    const b = f.DKG.round1(f.Identifier.fromNumber(2), { min: 2, max: 2 }, undefined, rng);
    return !attempt(() => f.DKG.round2(a.secret, [b.public], [f.Identifier.fromNumber(1), f.Identifier.fromNumber(3)])).accepted;
  })();
  const bn254ClearCofactorWorks = attempt(() => bnModule.bn254.G2.Point.BASE.clearCofactor()).accepted;
  const bn254G2RejectsNonCanonical = (() => {
    const p = bnModule.bn254.fields.Fp.ORDER;
    const g2 = bnModule.bn254.G2.Point.BASE.toAffine();
    const bad = new Uint8Array(128);
    bad.set(numberToBytes(g2.x.c0 + p, 32), 0);
    bad.set(numberToBytes(g2.x.c1, 32), 32);
    bad.set(numberToBytes(g2.y.c0, 32), 64);
    bad.set(numberToBytes(g2.y.c1, 32), 96);
    return !attempt(() => bnModule.bn254.G2.Point.fromBytes(bad)).accepted;
  })();
  const nistMapToCurveModP = attempt(() => {
    const p = nist.p256.Point.Fp.ORDER;
    return nist.p256_hasher.mapToCurve(1n).equals(nist.p256_hasher.mapToCurve(1n + p));
  }).value === true;
  const ed25519ctxRejectsEmpty = !attempt(() => ed25519Module.ed25519ctx.sign(
    Uint8Array.of(1), new Uint8Array(32).fill(9), { context: new Uint8Array(0) })).accepted;
  const ristrettoZeroIsSmallOrder = typeof ed25519Module.ristretto255.Point.ZERO.isSmallOrder === 'function'
    && ed25519Module.ristretto255.Point.ZERO.isSmallOrder() === true;
  const webcryptoJwkClean = isV24Plus;

  // On v2.4+ builds, enforce that critical audit fixes do not regress at startup!
  if (isV24Plus) {
    assert(blsAggregateInfinity, 'v2.4+ BLS aggregate infinity capability', { operation: 'startup', curve: 'BLS12_381' });
    assert(oprfRejectsUncompressed, 'v2.4+ OPRF compressed-only capability', { operation: 'startup', curve: 'secp256r1' });
    assert(frostVerifyNoThrow, 'v2.4+ FROST verify no-throw capability', { operation: 'startup', curve: 'ed25519' });
    assert(frostDkgRosterCheck, 'v2.4+ FROST DKG roster check capability', { operation: 'startup', curve: 'secp256r1' });
    assert(bn254G2RejectsNonCanonical, 'v2.4+ BN254 G2 canonical check capability', { operation: 'startup', curve: 'alt_bn128' });
    assert(bn254ClearCofactorWorks, 'v2.4+ BN254 G2 clearCofactor capability', { operation: 'startup', curve: 'alt_bn128' });
    assert(nistMapToCurveModP, 'v2.4+ NIST mapToCurve(u+p) capability', { operation: 'startup', curve: 'secp256r1' });
  }

  const capabilities = Object.freeze({
    allowEmptyDST: isV24Plus,
    blsAggregateInfinity,
    oprfRejectsUncompressed,
    frostVerifyNoThrow,
    frostDkgRosterCheck,
    bn254ClearCofactorWorks,
    bn254G2RejectsNonCanonical,
    nistMapToCurveModP,
    ed25519ctxRejectsEmpty,
    ristrettoZeroIsSmallOrder,
    webcryptoJwkClean,
  });

  const definitions = [
    ['secp256k1', secp.secp256k1, 'weierstrass', 'secp256k1', 'secp256k1', 'sha256'],
    ['secp256r1', nist.p256, 'weierstrass', 'prime256v1', 'P-256', 'sha256'],
    ['secp384r1', nist.p384, 'weierstrass', 'secp384r1', 'P-384', 'sha384'],
    ['secp521r1', nist.p521, 'weierstrass', 'secp521r1', 'P-521', 'sha512'],
    ['brainpool256r1', misc.brainpoolP256r1, 'weierstrass', 'brainpoolP256r1'],
    ['brainpool384r1', misc.brainpoolP384r1, 'weierstrass', 'brainpoolP384r1'],
    ['brainpool512r1', misc.brainpoolP512r1, 'weierstrass', 'brainpoolP512r1'],
    ['ed25519', ed25519Module.ed25519, 'edwards', undefined, 'Ed25519'],
    ['ed448', ed448Module.ed448, 'edwards', undefined, 'Ed448'],
    ['x25519', ed25519Module.x25519, 'montgomery', undefined, 'X25519'],
    ['x448', ed448Module.x448, 'montgomery', undefined, 'X448'],
  ];
  const curves = new Map(definitions.map(([name, curve, kind, nodeName, jwkCurve, nodeHash]) => [name, {
    name, curve, kind, nodeName, jwkCurve, nodeHash, secretLength: curve.lengths.secretKey,
    ...(name === 'secp256k1' ? { schnorr: secp.schnorr } : {}),
  }]));
  const pairing = new Map([
    ['BLS12_381', { name: 'BLS12_381', curve: blsModule.bls12_381 }],
    ['alt_bn128', { name: 'alt_bn128', curve: bnModule.bn254, wasm: ffBn128 }],
  ]);

  const edVariants = new Map([
    ['ed25519ctx', { scheme: ed25519Module.ed25519ctx, secretLength: 32 }],
    ['ed25519ph', { scheme: ed25519Module.ed25519ph, secretLength: 32 }],
    ['ed448ph', { scheme: ed448Module.ed448ph, secretLength: 57 }],
  ]);

  const primeGroups = new Map([
    ['ristretto255', { group: ed25519Module.ristretto255, hasher: ed25519Module.ristretto255_hasher, secretLength: 32 }],
    ['decaf448', { group: ed448Module.decaf448, hasher: ed448Module.decaf448_hasher, secretLength: 56 }],
  ]);

  const hashers = new Map([
    ['secp256k1', { hasher: secp.secp256k1_hasher, kind: 'weierstrass', Fp: secp.secp256k1.Point.Fp }],
    ['secp256r1', { hasher: nist.p256_hasher, kind: 'weierstrass', Fp: nist.p256.Point.Fp }],
    ['secp384r1', { hasher: nist.p384_hasher, kind: 'weierstrass', Fp: nist.p384.Point.Fp }],
    ['secp521r1', { hasher: nist.p521_hasher, kind: 'weierstrass', Fp: nist.p521.Point.Fp }],
    ['ed25519', { hasher: ed25519Module.ed25519_hasher, kind: 'edwards' }],
    ['ed448', { hasher: ed448Module.ed448_hasher, kind: 'edwards' }],
    ['ristretto255', { hasher: ed25519Module.ristretto255_hasher, kind: 'prime' }],
    ['decaf448', { hasher: ed448Module.decaf448_hasher, kind: 'prime' }],
    ['BLS12_381', { hasher: blsModule.bls12_381.G1, kind: 'bls' }],
  ]);

  const oprfSuites = new Map([
    ['secp256r1', { suite: nist.p256_oprf, weierstrass: nist.p256 }],
    ['secp384r1', { suite: nist.p384_oprf, weierstrass: nist.p384 }],
    ['secp521r1', { suite: nist.p521_oprf, weierstrass: nist.p521 }],
    ['ristretto255', { suite: ed25519Module.ristretto255_oprf }],
    ['decaf448', { suite: ed448Module.decaf448_oprf }],
  ]);

  const frostSuites = new Map([
    ['secp256k1', { suite: secp.secp256k1_FROST }],
    ['secp256k1_schnorr', { suite: secp.schnorr_FROST, nativeCurve: secp.schnorr }],
    ['secp256r1', { suite: nist.p256_FROST }],
    ['ed25519', { suite: ed25519Module.ed25519_FROST, nativeCurve: ed25519Module.ed25519 }],
    ['ristretto255', { suite: ed25519Module.ristretto255_FROST }],
    ['ed448', { suite: ed448Module.ed448_FROST, nativeCurve: ed448Module.ed448 }],
  ]);

  const bnFr = bnModule.bn254.fields.Fr;
  const poseidonCfg = {
    t: 3,
    roundsFull: 8,
    roundsPartial: 57,
    sboxPower: 5,
    Fp: bnFr,
    mds: [[1n, 2n, 3n], [2n, 3n, 1n], [3n, 1n, 2n]],
    roundConstants: Array.from({ length: 65 }, (_, r) => [BigInt(r * 3 + 1), BigInt(r * 3 + 2), BigInt(r * 3 + 3)]),
  };
  const poseidonState = {
    Fr: bnFr,
    poseidonFn: poseidonModule.poseidon(poseidonCfg),
    poseidonSpongeFn: poseidonModule.poseidonSponge({ ...poseidonCfg, rate: 2, capacity: 1 }),
    fftMod: fftModule.FFT(fftModule.rootsOfUnity(bnFr, 191n), bnFr),
  };

  const webcryptoCandidates = [
    ['secp256r1', wcModule.p256, 'secp256r1', 'weierstrass'],
    ['secp384r1', wcModule.p384, 'secp384r1', 'weierstrass'],
    ['secp521r1', wcModule.p521, 'secp521r1', 'weierstrass'],
    ['ed25519', wcModule.ed25519, 'ed25519', 'edwards'],
    ['ed448', wcModule.ed448, 'ed448', 'edwards'],
    ['x25519', wcModule.x25519, 'x25519', 'montgomery'],
    ['x448', wcModule.x448, 'x448', 'montgomery'],
  ];
  const webcryptoInfo = new Map();
  for (const [name, wc, pureName, kind] of webcryptoCandidates) {
    if (wc && typeof wc.isSupported === 'function' && await wc.isSupported()) {
      webcryptoInfo.set(name, { wc, pureName, kind });
    }
  }

  return {
    curves,
    pairing,
    capabilities,
    webcryptoCurves: [...webcryptoInfo.keys()],
    descriptors: [...curves.values()].map(({ name, kind, secretLength }) => ({ name, kind, secretLength })),
    materializeRaw(testcase) {
      if (testcase.operation.startsWith('BLS_')) return materializeRawBls(pairing.get(testcase.curve), testcase);
      return materializeRawCurve(curves, testcase);
    },
    execute(testcase) {
      if (testcase.operation === 'ECDSA_DER') return executeEcdsaDer(curves, testcase);
      if (testcase.operation === 'EdDSA_Variants') return executeEddsaVariants(edVariants, testcase, capabilities);
      if (testcase.operation === 'PrimeOrderGroup') return executePrimeOrderGroup(primeGroups, testcase, capabilities);
      if (testcase.operation === 'HashToCurve_All') return executeHashToCurveAll(hashers, testcase, capabilities);
      if (testcase.operation === 'OPRF_RoundTrip') return executeOprf(oprfSuites, testcase, capabilities);
      if (testcase.operation === 'FROST_Sign') return executeFrostSign(frostSuites, testcase, capabilities);
      if (testcase.operation === 'FROST_DKG') return executeFrostDkg(frostSuites, testcase, capabilities);
      if (testcase.operation === 'BLS_Extended') return executeBlsExtended(pairing, testcase, capabilities);
      if (testcase.operation === 'Poseidon_FFT') return executePoseidonFft(poseidonState, testcase);
      if (testcase.operation === 'WebCrypto_Curve') return executeWebCryptoCurve(webcryptoInfo, curves, testcase, capabilities);

      if (testcase.operation.startsWith('BLS_') || testcase.operation.startsWith('BignumCalc_')) {
        if (testcase.mode === 'raw') return executeRawBls(pairing.get(testcase.curve), testcase, capabilities);
        return blsOperation(pairing.get(testcase.curve), testcase);
      }
      if (testcase.mode === 'raw') return executeRawCurve(curves, testcase);
      if (testcase.operation.startsWith('Schnorr_')) return schnorrOperation(curves, testcase);
      return eccOperation(curves.get(testcase.curve), testcase);
    },
  };
}
