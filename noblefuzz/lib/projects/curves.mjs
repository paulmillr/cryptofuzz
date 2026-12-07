import { createCurvesTarget } from './curves-target.mjs';
import { adversarialBytes } from '../layout.mjs';
import { byteSize, cloneCase, compatibleDonor, mutateBytes } from '../mutation.mjs';

export const CURVE_FAST_OPERATIONS = Object.freeze([
  'ECC_PrivateToPublic', 'ECC_ValidatePubkey', 'ECDH_Derive', 'ECDSA_Sign', 'ECDSA_Verify', 'ECDSA_Recover',
  'Schnorr_Sign', 'Schnorr_Verify', 'ECC_Point_Add', 'ECC_Point_Sub', 'ECC_Point_Cmp', 'ECC_Point_Mul',
  'ECC_Point_Neg', 'ECC_Point_Dbl', 'BLS_PrivateToPublic', 'BLS_PrivateToPublic_G2', 'BLS_HashToG1',
  'BLS_HashToG2', 'BLS_MapToG1', 'BLS_MapToG2', 'BLS_Sign', 'BLS_Verify', 'BLS_Compress_G1',
  'BLS_Decompress_G1', 'BLS_Compress_G2', 'BLS_Decompress_G2', 'BLS_IsG1OnCurve', 'BLS_IsG2OnCurve',
  'BLS_G1_Add', 'BLS_G1_Mul', 'BLS_G1_Neg', 'BLS_G1_IsEq', 'BLS_G2_Add', 'BLS_G2_Mul', 'BLS_G2_Neg',
  'BLS_G2_IsEq', 'BLS_Aggregate_G1', 'BLS_Aggregate_G2', 'BLS_G1_MultiExp',
  'BignumCalc_Mod_BLS12_381_P', 'BignumCalc_Mod_BLS12_381_R',
]);
export const CURVE_PROTOCOL_OPERATIONS = Object.freeze([
  'ECDSA_DER', 'EdDSA_Variants', 'PrimeOrderGroup', 'HashToCurve_All',
  'OPRF_RoundTrip', 'FROST_Sign', 'FROST_DKG', 'BLS_Extended', 'Poseidon_FFT', 'WebCrypto_Curve',
]);
export const CURVE_PAIRING_OPERATIONS = Object.freeze(['BLS_Pairing', 'BLS_FinalExp']);

const WEIERSTRASS = [
  'secp256k1', 'secp256r1', 'secp384r1', 'secp521r1',
  'brainpool256r1', 'brainpool384r1', 'brainpool512r1',
];
const EDWARDS = ['ed25519', 'ed448'];
const MONTGOMERY = ['x25519', 'x448'];
const PAIRING = ['BLS12_381', 'alt_bn128'];
const ED_VARIANTS = ['ed25519ctx', 'ed25519ph', 'ed448ph'];
const PRIME_GROUPS = ['ristretto255', 'decaf448'];
const H2C_CURVES = ['secp256k1', 'secp256r1', 'secp384r1', 'secp521r1', 'ed25519', 'ed448', 'ristretto255', 'decaf448', 'BLS12_381'];
const OPRF_CURVES = ['secp256r1', 'secp384r1', 'secp521r1', 'ristretto255', 'decaf448'];
const FROST_CURVES = ['secp256k1', 'secp256k1_schnorr', 'secp256r1', 'ed25519', 'ristretto255', 'ed448'];
const WEBCRYPTO_CURVES = ['secp256r1', 'secp384r1', 'secp521r1', 'ed25519', 'ed448', 'x25519', 'x448'];

const BLS_ONLY = new Set(['BLS_HashToG1', 'BLS_HashToG2', 'BLS_MapToG1', 'BLS_MapToG2', 'BLS_Sign', 'BLS_Verify',
  'BLS_Compress_G1', 'BLS_Decompress_G1', 'BLS_Compress_G2', 'BLS_Decompress_G2',
  'BLS_Aggregate_G1', 'BLS_Aggregate_G2']);

const RAW_FIELDS = Object.freeze({
  ECC_PrivateToPublic: ['privateKey'],
  ECC_ValidatePubkey: ['publicKey'],
  ECDH_Derive: ['secretKey', 'publicKey'],
  ECDSA_Sign: ['privateKey'],
  ECDSA_Verify: ['publicKey', 'signature'],
  ECDSA_DER: ['publicKey', 'signature'],
  ECDSA_Recover: ['signature'],
  Schnorr_Sign: ['privateKey', 'aux'],
  Schnorr_Verify: ['publicKey', 'signature'],
  ECC_Point_Add: ['pointA', 'pointB'],
  ECC_Point_Sub: ['pointA', 'pointB'],
  ECC_Point_Cmp: ['pointA', 'pointB'],
  ECC_Point_Mul: ['pointA', 'scalar'],
  ECC_Point_Neg: ['pointA'],
  ECC_Point_Dbl: ['pointA'],
  BLS_PrivateToPublic: ['privateKey'],
  BLS_PrivateToPublic_G2: ['privateKey'],
  BLS_Verify: ['publicKey', 'signature'],
  BLS_Decompress_G1: ['point'],
  BLS_Decompress_G2: ['point'],
  BLS_IsG1OnCurve: ['point'],
  BLS_IsG2OnCurve: ['point'],
  BLS_G1_Add: ['pointA', 'pointB'],
  BLS_G1_Mul: ['pointA', 'scalar'],
  BLS_G1_Neg: ['pointA'],
  BLS_G1_IsEq: ['pointA', 'pointB'],
  BLS_G2_Add: ['pointA', 'pointB'],
  BLS_G2_Mul: ['pointA', 'scalar'],
  BLS_G2_Neg: ['pointA'],
  BLS_G2_IsEq: ['pointA', 'pointB'],
  BLS_Aggregate_G1: ['pointA', 'pointB'],
  BLS_Aggregate_G2: ['pointA', 'pointB'],
  BLS_G1_MultiExp: ['pointA', 'pointB', 'scalar'],
});

const PROTOCOL_OPERATION_BAG = [
  'ECDSA_DER', 'ECDSA_DER', 'ECDSA_DER',
  'EdDSA_Variants', 'EdDSA_Variants',
  'PrimeOrderGroup', 'PrimeOrderGroup',
  'HashToCurve_All', 'HashToCurve_All', 'HashToCurve_All',
  'OPRF_RoundTrip', 'OPRF_RoundTrip',
  'FROST_Sign', 'FROST_Sign',
  'FROST_DKG',
  'BLS_Extended',
  'Poseidon_FFT', 'Poseidon_FFT',
  'WebCrypto_Curve', 'WebCrypto_Curve',
];

function curvesFor(operation, target) {
  if (operation.startsWith('Schnorr_')) return ['secp256k1'];
  if (operation === 'ECDH_Derive') return [...WEIERSTRASS, ...MONTGOMERY];
  if (operation === 'ECDSA_Recover' || operation === 'ECDSA_DER') return WEIERSTRASS;
  if (operation === 'ECDSA_Sign' || operation === 'ECDSA_Verify') return [...WEIERSTRASS, ...EDWARDS];
  if (operation.startsWith('ECC_Point_') || operation === 'ECC_ValidatePubkey') return [...WEIERSTRASS, ...EDWARDS];
  if (operation === 'ECC_PrivateToPublic') return [...WEIERSTRASS, ...EDWARDS, ...MONTGOMERY];
  if (operation.startsWith('BignumCalc_')) return ['BLS12_381'];
  if (BLS_ONLY.has(operation) || operation === 'BLS_PrivateToPublic' || operation === 'BLS_Extended') return ['BLS12_381'];
  if (operation.startsWith('BLS_')) return PAIRING;
  if (operation === 'EdDSA_Variants') return ED_VARIANTS;
  if (operation === 'PrimeOrderGroup') return PRIME_GROUPS;
  if (operation === 'HashToCurve_All') return H2C_CURVES;
  if (operation === 'OPRF_RoundTrip') return OPRF_CURVES;
  if (operation === 'FROST_Sign' || operation === 'FROST_DKG') return FROST_CURVES;
  if (operation === 'Poseidon_FFT') return ['alt_bn128'];
  if (operation === 'WebCrypto_Curve') return target?.webcryptoCurves?.length ? target.webcryptoCurves : WEBCRYPTO_CURVES;
  throw new Error(`no curve set for ${operation}`);
}

function secretLengthFor(target, name) {
  if (name === 'BLS12_381' || name === 'alt_bn128' || name === 'ristretto255' ||
      name === 'ed25519ctx' || name === 'ed25519ph' || name === 'secp256k1_schnorr') return 32;
  if (name === 'decaf448') return 56;
  if (name === 'ed448ph') return 57;
  const info = target.descriptors.find((item) => item.name === name);
  return info?.secretLength ?? 32;
}

function lengthBucket(length) {
  if (length === 0) return '0';
  const lower = 2 ** Math.floor(Math.log2(length));
  return `${lower}-${2 * lower - 1}`;
}

function makeCase(prng, target, maxLength, operation, forcedCurve) {
  const curve = forcedCurve ?? prng.pick(curvesFor(operation, target));
  const secretLength = secretLengthFor(target, curve);
  const fixed = 2 * secretLength;
  const messageLength = Math.min(maxLength - fixed,
    prng.pick([0, 1, 16, 32, 64, 128, 255].filter((n) => n <= maxLength - fixed)));
  const dstLength = operation === 'EdDSA_Variants' || operation === 'HashToCurve_All' || operation === 'OPRF_RoundTrip'
    ? prng.pick([0, 1, 8, 32, 64, 255].filter((n) => fixed + messageLength + n <= maxLength))
    : 43;
  const dst = operation === 'EdDSA_Variants' || operation === 'HashToCurve_All' || operation === 'OPRF_RoundTrip'
    ? adversarialBytes(prng, dstLength)
    : Uint8Array.from(Buffer.from('BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_'));
  const base = {
    version: 1,
    operation,
    curve,
    secretA: adversarialBytes(prng, secretLength),
    secretB: adversarialBytes(prng, secretLength),
    message: operation.startsWith('Schnorr_') ? adversarialBytes(prng, 32) : adversarialBytes(prng, messageLength),
    dst,
    offset: prng.int(4),
    asBuffer: prng.bool(1, 3),
  };
  if (operation === 'ECDSA_DER') {
    base.lowS = prng.bool(3, 4);
    base.extraEntropy = prng.bool(1, 3);
    base.uncompressed = prng.bool(1, 3);
  }
  return base;
}

// Structure-aware length-preserving raw mutator: hits parser/canonicality/subgroup boundaries
// instead of bouncing off length checks on line 1.
function mutateCurveRawField(testcase, field, bytes, prng) {
  const out = Uint8Array.from(bytes);
  if (out.length === 0) return out;
  const strategy = prng.int(8);
  if (strategy <= 2) {
    // Flip 1-2 bits in place
    const flips = strategy === 0 ? 1 : 2;
    for (let i = 0; i < flips; i++) out[prng.int(out.length)] ^= 1 << prng.int(8);
    return out;
  }
  if (strategy === 3) {
    // Prefix/header/flag byte targeted mutation (SEC1 prefix 0x02/0x03/0x04/0x00/0x05, BLS flags 0xe0, DER tag 0x30)
    if (field === 'publicKey' || field === 'point' || field === 'pointA' || field === 'pointB') {
      if (testcase.curve === 'BLS12_381') {
        out[0] ^= prng.pick([0x80, 0x40, 0x20, 0xc0, 0xe0]);
      } else if (WEIERSTRASS.includes(testcase.curve)) {
        out[0] = prng.pick([0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0xff]);
      } else {
        // Edwards/Montgomery: sign bit or known low-order / non-canonical bytes
        if (prng.bool()) out[out.length - 1] ^= 0x80;
        else {
          out.fill(0);
          out[0] = prng.pick([0x00, 0x01, 0xec, 0xed, 0xff]);
        }
      }
      return out;
    }
    if (field === 'signature' && testcase.operation === 'ECDSA_DER') {
      // Corrupt DER structure while preserving length: tag, length octet, leading zero, or high bit
      const idx = prng.pick([0, 1, 2, 3, 4, out.length - 1].filter((i) => i < out.length));
      out[idx] = prng.pick([0x00, 0x02, 0x30, 0x7f, 0x80, 0x81, 0xff]);
      return out;
    }
  }
  if (strategy === 4) {
    // Boundary scalars / coordinates: all-0x00, all-0xff (triggers >= p / >= n checks!), or 0x00..01
    const mode = prng.int(3);
    out.fill(mode === 0 ? 0x00 : mode === 1 ? 0xff : 0x00);
    if (mode === 2) out[out.length - 1] = 1;
    if (WEIERSTRASS.includes(testcase.curve) && (field === 'publicKey' || field === 'pointA' || field === 'pointB')) {
      out[0] = prng.pick([0x02, 0x03]);
    }
    return out;
  }
  if (strategy === 5) {
    // Corrupt second half (s in ECDSA/EdDSA/Schnorr signature, or y coordinate in uncompressed/G2)
    const half = Math.floor(out.length / 2);
    const idx = half + prng.int(Math.max(1, out.length - half));
    out[idx] ^= prng.pick([0x01, 0x80, 0xff]);
    return out;
  }
  // Single random byte replacement preserving length
  out[prng.int(out.length)] = prng.next() & 0xff;
  return out;
}

export function validateCurveCase(testcase, maxLength = 4096, phase) {
  const operations = phase === 'pairing'
    ? CURVE_PAIRING_OPERATIONS
    : phase === 'protocols'
      ? CURVE_PROTOCOL_OPERATIONS
      : CURVE_FAST_OPERATIONS;
  if (testcase?.version !== 1 || !operations.includes(testcase.operation)) throw new Error('invalid curve testcase envelope');
  if (!curvesFor(testcase.operation).includes(testcase.curve)) throw new Error('operation does not support selected curve');
  for (const field of ['secretA', 'secretB', 'message', 'dst']) {
    if (!(testcase[field] instanceof Uint8Array)) throw new Error(`${field} must be bytes`);
  }
  if (testcase.mode !== undefined && testcase.mode !== 'raw') throw new Error('invalid curve testcase mode');
  if (testcase.mode === 'raw') {
    const rawFields = RAW_FIELDS[testcase.operation];
    if (rawFields === undefined) throw new Error(`${testcase.operation} has no raw-input mode`);
    for (const field of rawFields) {
      if (!(testcase[field] instanceof Uint8Array)) throw new Error(`${field} must be bytes in raw-input mode`);
    }
    if (testcase.matched !== undefined && typeof testcase.matched !== 'boolean') throw new Error('matched must be boolean');
  }
  if (testcase.offset !== undefined && (!Number.isSafeInteger(testcase.offset) || testcase.offset < 0 || testcase.offset > 7)) {
    throw new Error('invalid curve byte offset');
  }
  if (testcase.asBuffer !== undefined && typeof testcase.asBuffer !== 'boolean') throw new Error('asBuffer must be boolean');
  if (testcase.lowS !== undefined && typeof testcase.lowS !== 'boolean') throw new Error('lowS must be boolean');
  if (testcase.extraEntropy !== undefined && typeof testcase.extraEntropy !== 'boolean') throw new Error('extraEntropy must be boolean');
  if (testcase.uncompressed !== undefined && typeof testcase.uncompressed !== 'boolean') throw new Error('uncompressed must be boolean');
  if (testcase.secretA.length !== testcase.secretB.length) throw new Error('curve secret lengths differ');
  if (testcase.secretA.length < 28 || testcase.secretA.length > 66) throw new Error('invalid curve secret length');
  if (testcase.operation.startsWith('Schnorr_') && testcase.message.length !== 32) throw new Error('Schnorr message must be 32 bytes');
  if (testcase.dst.length > 255) throw new Error('BLS DST exceeds limit');
  if (byteSize(testcase) > maxLength) throw new Error('testcase exceeds max length');
  return testcase;
}

export const curvesProject = {
  name: 'noble-curves',
  packageName: '@noble/curves',
  phases: ['fast', 'protocols', 'pairing'],
  createTarget: createCurvesTarget,
  operations(phase) {
    if (phase === 'pairing') return CURVE_PAIRING_OPERATIONS;
    if (phase === 'protocols') return CURVE_PROTOCOL_OPERATIONS;
    return CURVE_FAST_OPERATIONS;
  },
  chooseOperation(phase, prng) {
    if (phase === 'protocols') return prng.pick(PROTOCOL_OPERATION_BAG);
    return prng.pick(this.operations(phase));
  },
  generateCase(phase, prng, target, maxLength, operation) {
    const testcase = makeCase(prng, target, maxLength, operation);
    if (RAW_FIELDS[operation] !== undefined && prng.bool()) {
      const raw = target.materializeRaw(testcase);
      if (byteSize(raw) <= maxLength) return raw;
    }
    return testcase;
  },
  mutateCase(base, phase, prng, target, maxLength, corpus) {
    if (prng.bool(1, 5)) return this.generateCase(phase, prng, target, maxLength, this.chooseOperation(phase, prng));
    let testcase = cloneCase(base);
    if (testcase.mode !== 'raw' && RAW_FIELDS[testcase.operation] !== undefined && prng.bool(1, 3)) {
      const raw = target.materializeRaw(testcase);
      if (byteSize(raw) <= maxLength) testcase = raw;
    }
    if (testcase.mode === 'raw') {
      const fields = [...RAW_FIELDS[testcase.operation], 'message', 'dst'];
      const field = prng.pick(fields);
      const isRawKeyOrSig = RAW_FIELDS[testcase.operation].includes(field);
      if (isRawKeyOrSig && prng.bool(7, 10)) {
        testcase[field] = mutateCurveRawField(testcase, field, testcase[field], prng);
      } else {
        const donor = compatibleDonor(corpus, testcase, fields, prng,
          (candidate, current) => candidate.mode === 'raw' && candidate.curve === current.curve);
        const maximum = maxLength - byteSize(testcase) + testcase[field].length;
        testcase[field] = mutateBytes(testcase[field], prng, maximum, donor?.[field]);
      }
      testcase.matched = false;
      if (testcase.operation.startsWith('Schnorr_') && testcase.message.length !== 32) {
        testcase.message = mutateBytes(testcase.message, prng, 32).subarray(0, 32);
        if (testcase.message.length !== 32) testcase.message = prng.bytes(32);
      }
      if (testcase.dst.length > 255) testcase.dst = testcase.dst.subarray(0, 255);
      validateCurveCase(testcase, maxLength, phase);
      return testcase;
    }
    const action = prng.int(6);
    if (action === 0) {
      testcase.offset = prng.int(4);
      testcase.asBuffer = prng.bool();
    } else if (action === 1 && testcase.operation === 'ECDSA_DER') {
      testcase.lowS = prng.bool();
      testcase.extraEntropy = prng.bool();
      testcase.uncompressed = prng.bool();
    } else if (action === 2 && !testcase.operation.startsWith('Schnorr_')) {
      const field = prng.bool() ? 'message' : 'dst';
      const cap = field === 'dst' ? 255 : Math.max(0, maxLength - byteSize(testcase) + testcase.message.length);
      testcase[field] = mutateBytes(testcase[field], prng, Math.min(cap, maxLength - byteSize(testcase) + testcase[field].length));
    } else {
      const field = prng.pick(['secretA', 'secretB', 'message']);
      if (testcase[field].length > 0) testcase[field][prng.int(testcase[field].length)] ^= 1 << prng.int(8);
    }
    if (testcase.dst.length > 255) testcase.dst = testcase.dst.subarray(0, 255);
    validateCurveCase(testcase, maxLength, phase);
    return testcase;
  },
  seedCases(phase, prng, target, maxLength) {
    const cases = [];
    for (const operation of this.operations(phase)) {
      for (const curve of curvesFor(operation, target)) {
        const testcase = makeCase(prng, target, maxLength, operation, curve);
        cases.push(testcase);
        if (RAW_FIELDS[operation] !== undefined) {
          let raw;
          try {
            raw = target.materializeRaw(testcase);
          } catch (error) {
            error.message = `could not materialize ${operation}/${curve} (secretA=${Buffer.from(testcase.secretA).toString('hex')}): ${error.message}`;
            throw error;
          }
          if (byteSize(raw) <= maxLength) cases.push(raw);
        }
      }
    }
    return cases;
  },
  validateCase: validateCurveCase,
  caseFeatures(testcase, target, result) {
    const features = [
      `op:${testcase.operation}`, `curve:${testcase.curve}`, `curve-op:${testcase.operation}:${testcase.curve}`,
      `${testcase.operation}:message:${testcase.mode === 'raw' ? lengthBucket(testcase.message.length) : testcase.message.length}`,
      `${testcase.operation}:secret-zero:${testcase.secretA.every((b) => b === 0)}`,
      `${testcase.operation}:mode:${testcase.mode ?? 'lifecycle'}`,
      `layout:off:${testcase.offset ?? 0}:buf:${testcase.asBuffer === true}`,
    ];
    if (testcase.operation === 'ECDSA_DER') {
      features.push(`der:lowS:${testcase.lowS !== false}:ent:${testcase.extraEntropy === true}:unc:${testcase.uncompressed === true}`);
    }
    if (testcase.mode === 'raw') {
      features.push(`${testcase.operation}:raw-source:${testcase.matched === true ? 'matched' : 'mutated'}`);
      for (const field of RAW_FIELDS[testcase.operation]) {
        features.push(`${testcase.operation}:${field}-length:${lengthBucket(testcase[field].length)}`);
      }
    }
    if (result?.outcome !== undefined) features.push(`${testcase.operation}:raw-outcome:${result.outcome}`);
    return features;
  },
  executeCase(target, testcase) { return target.execute(testcase); },
  sampleMask(phase) { return phase === 'pairing' ? 0 : phase === 'protocols' ? 3 : 15; },
  yieldInterval(phase) { return phase === 'pairing' ? 1 : phase === 'protocols' ? 4 : 32; },
};
