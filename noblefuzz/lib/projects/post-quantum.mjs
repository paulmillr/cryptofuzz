import { createPostQuantumTarget } from './post-quantum-target.mjs';
import { adversarialBytes } from '../layout.mjs';
import { byteSize, cloneCase, compatibleDonor, mutateBytes } from '../mutation.mjs';

const KEM_OPERATIONS = ['KEM_KeyGen', 'KEM_Encapsulate', 'KEM_Decapsulate'];
const SIGNATURE_OPERATIONS = ['PQSIG_KeyGen', 'PQSIG_Sign', 'PQSIG_Verify'];
const PHASE_OPERATIONS = Object.freeze({ general: [...KEM_OPERATIONS, ...SIGNATURE_OPERATIONS], 'slh-dsa': SIGNATURE_OPERATIONS });
const RAW_FIELDS = Object.freeze({
  KEM_KeyGen: ['seed'],
  KEM_Encapsulate: ['publicKey', 'coins'],
  KEM_Decapsulate: ['secretKey', 'cipherText'],
  PQSIG_KeyGen: ['seed'],
  PQSIG_Sign: ['secretKey', 'entropy'],
  PQSIG_Verify: ['publicKey', 'signature'],
});
const ENTROPY_MODES = Object.freeze(['random', 'deterministic', 'hedged']);
const PREHASH_NAMES = Object.freeze(['sha256', 'sha512', 'shake128_32', 'shake256_64']);
const ML_DSA_LAYOUT = Object.freeze({
  ML_DSA_44: { cTilde: 32, k: 4, omega: 80 },
  ML_DSA_65: { cTilde: 48, k: 6, omega: 55 },
  ML_DSA_87: { cTilde: 64, k: 8, omega: 75 },
});
const NON_CANONICAL_Q = Object.freeze([3329, 3330, 3331, 4095]);

function supportsContext(algorithm) {
  return !algorithm.startsWith('Falcon_') && !algorithm.startsWith('Combined_');
}

function algorithmsFor(target, phase, operation) {
  return target.descriptors.filter((info) => {
    if (operation.startsWith('KEM_')) return phase === 'general' && info.kind === 'kem';
    if (phase === 'slh-dsa') return info.family === 'SLH-DSA';
    return info.kind === 'signature' && info.family !== 'SLH-DSA';
  });
}

function pickAlgorithm(prng, list) {
  // X_Wing aliases ML_KEM_768_X25519; keep it reachable for replay/coverage
  // without spending equal fuzzing budget duplicating ML_KEM_768_X25519.
  let total = 0;
  for (const info of list) total += info.name === 'X_Wing' ? 1 : 4;
  let ticket = prng.int(total);
  for (const info of list) {
    const weight = info.name === 'X_Wing' ? 1 : 4;
    if (ticket < weight) return info;
    ticket -= weight;
  }
  return list[list.length - 1];
}

function lengthBucket(length) {
  if (length === 0) return '0';
  const lower = 2 ** Math.floor(Math.log2(length));
  return `${lower}-${2 * lower - 1}`;
}

function flipBitsInRange(bytes, start, end, prng, count = 1) {
  const lo = Math.max(0, start);
  const hi = Math.min(bytes.length, end);
  if (hi <= lo) return;
  for (let i = 0; i < count; i++) {
    const index = lo + prng.int(hi - lo);
    bytes[index] ^= 1 << prng.int(8);
  }
}

function writeMlKemCoeffPair(bytes, pairByteOffset, c0, c1) {
  bytes[pairByteOffset] = c0 & 0xff;
  bytes[pairByteOffset + 1] = ((c0 >>> 8) & 0x0f) | ((c1 & 0x0f) << 4);
  bytes[pairByteOffset + 2] = (c1 >>> 4) & 0xff;
}

function mutateStructuredInPlace(bytes, field, info, prng) {
  const out = Uint8Array.from(bytes);
  if (out.length === 0) return out;
  const lengths = info.lengths ?? info.implementation?.lengths;

  if (info.family === 'ML-KEM') {
    if (field === 'publicKey' && out.length >= 35) {
      const polyEnd = out.length - 32;
      const mode = prng.int(4);
      if (mode < 2 && polyEnd >= 3) {
        // Inject a non-canonical 12-bit coefficient >= 3329 to target validateModulus/unpack12Checked.
        const pairCount = Math.floor(polyEnd / 3);
        const offset = prng.int(pairCount) * 3;
        const bad = prng.pick(NON_CANONICAL_Q);
        const c0 = out[offset] | ((out[offset + 1] & 0x0f) << 8);
        const c1 = (out[offset + 1] >>> 4) | (out[offset + 2] << 4);
        const which = prng.int(3);
        writeMlKemCoeffPair(out, offset, which !== 1 ? bad : c0, which !== 0 ? bad : c1);
      } else if (mode === 2) {
        flipBitsInRange(out, 0, polyEnd, prng, 1 + prng.int(2));
      } else {
        flipBitsInRange(out, polyEnd, out.length, prng, 1);
      }
      return out;
    }
    if (field === 'secretKey' && out.length >= 96) {
      const pkLen = lengths.publicKey;
      const hStart = out.length - 64;
      const zStart = out.length - 32;
      const ekStart = Math.max(0, hStart - pkLen);
      const region = prng.int(4);
      if (region === 0 && ekStart > 0) flipBitsInRange(out, 0, ekStart, prng, 1); // packed s
      else if (region === 1 && hStart > ekStart) flipBitsInRange(out, ekStart, hStart, prng, 1); // embedded ek
      else if (region === 2) flipBitsInRange(out, hStart, zStart, prng, 1); // H(ek) hash
      else flipBitsInRange(out, zStart, out.length, prng, 1); // rejection seed z
      return out;
    }
    if (field === 'cipherText') {
      flipBitsInRange(out, 0, out.length, prng, 1 + prng.int(3));
      return out;
    }
  }

  if (info.family === 'ML-DSA') {
    const layout = ML_DSA_LAYOUT[info.name];
    if (field === 'signature' && layout !== undefined && out.length === lengths.signature) {
      const { cTilde, k, omega } = layout;
      const hStart = out.length - (omega + k);
      const mode = prng.int(6);
      if (mode === 0) {
        flipBitsInRange(out, 0, cTilde, prng, 1 + prng.int(2));
      } else if (mode === 1) {
        flipBitsInRange(out, cTilde, hStart, prng, 1 + prng.int(2));
      } else if (mode === 2 && hStart - cTilde >= 4) {
        // Push packed z bytes near gamma1 - beta norm boundary.
        const pos = cTilde + prng.int(hStart - cTilde - 3);
        const pattern = prng.pick([0x00, 0xff, 0x7f, 0x80]);
        out.fill(pattern, pos, pos + 4);
      } else if (mode === 3) {
        // Corrupt cumulative hint counts h[omega .. omega + k - 1]: > omega or non-monotonic.
        const countIdx = hStart + omega + prng.int(k);
        if (prng.bool()) {
          out[countIdx] = prng.pick([omega + 1, 255]);
        } else if (k >= 2) {
          out[hStart + omega] = 2;
          out[hStart + omega + 1] = 1;
        }
      } else if (mode === 4) {
        // Corrupt hint indices (duplicate/non-monotonic) or set nonzero trailing padding.
        if (prng.bool()) {
          out[hStart] = 5;
          out[hStart + 1] = 5;
          if (out[hStart + omega] < 2) out[hStart + omega] = 2;
        } else {
          out[hStart + omega - 1] ^= 1;
        }
      } else {
        flipBitsInRange(out, hStart, out.length, prng, 1);
      }
      return out;
    }
    if (field === 'publicKey' && out.length > 32) {
      if (prng.bool()) flipBitsInRange(out, 0, 32, prng, 1);
      else flipBitsInRange(out, 32, out.length, prng, 1);
      return out;
    }
  }

  if (info.family === 'Falcon') {
    const logn = info.name.includes('1024') ? 10 : 9;
    if (field === 'publicKey' && out.length >= 3) {
      const mode = prng.int(4);
      if (mode === 0) {
        out[0] = prng.pick([out[0] ^ (1 << prng.int(8)), 0x00, 0x09, 0x0a, 0x10 + logn, 0xff]);
      } else if (mode <= 2) {
        // Inject 14-bit coefficient >= 12289.
        const pos = 1 + prng.int(out.length - 2);
        out[pos] = 0xff;
        out[pos + 1] = 0xff;
      } else {
        flipBitsInRange(out, 1, out.length, prng, 1 + prng.int(2));
      }
      return out;
    }
    if (field === 'signature' && out.length >= 42) {
      const mode = prng.int(5);
      if (mode === 0) {
        out[0] = prng.pick([out[0] ^ (1 << prng.int(8)), 0x20 + logn, 0x30 + (logn ^ 1), out[0] | 0x80, 0x00]);
      } else if (mode === 1) {
        flipBitsInRange(out, 1, 41, prng, 1); // 40-byte nonce
      } else if (mode === 2) {
        out[out.length - 1] ^= 1 << prng.int(8); // trailing zero padding / s2 tail
      } else {
        flipBitsInRange(out, 41, out.length, prng, 1 + prng.int(2)); // compressed s2
      }
      return out;
    }
    if (field === 'secretKey' && out.length >= 2) {
      if (prng.bool(1, 5)) out[0] ^= 1 << prng.int(8);
      else flipBitsInRange(out, 1, out.length, prng, 1 + prng.int(2)); // f/g/F NTRU basis
      return out;
    }
  }

  if (info.family === 'SLH-DSA' && field === 'signature' && out.length >= 32) {
    const n = info.name.includes('128') ? 16 : info.name.includes('192') ? 24 : 32;
    const forsEnd = Math.min(out.length, n + Math.max(n, Math.floor(out.length / 3)));
    const region = prng.int(3);
    if (region === 0) flipBitsInRange(out, 0, Math.min(n, out.length), prng, 1); // R
    else if (region === 1) flipBitsInRange(out, n, forsEnd, prng, 1); // FORS
    else flipBitsInRange(out, forsEnd, out.length, prng, 1); // Hypertree WOTS+/Merkle
    return out;
  }

  if (info.family === 'Hybrid' && out.length >= 64) {
    const tailStart = Math.max(0, out.length - 64);
    const mode = prng.int(3);
    if (mode === 0) flipBitsInRange(out, 0, tailStart, prng, 1 + prng.int(2));
    else if (mode === 1) flipBitsInRange(out, tailStart, out.length, prng, 1 + prng.int(2));
    else out.fill(prng.bool() ? 0x00 : 0xff, tailStart, out.length);
    return out;
  }

  flipBitsInRange(out, 0, out.length, prng, 1 + prng.int(2));
  return out;
}

function chooseEntropyMode(prng, info) {
  if (info.family === 'Falcon') return prng.pick(ENTROPY_MODES);
  if (info.family === 'ML-DSA' || info.family === 'SLH-DSA') {
    return prng.bool(1, 3) ? 'deterministic' : 'hedged';
  }
  return undefined;
}

function makeCase(prng, maxLength, operation, info) {
  const lengths = info.lengths;
  const seedLength = lengths.seed;
  const coinsLength = info.kind === 'kem' ? (lengths.msgRand ?? lengths.msg) : 0;
  const entropyLength = info.kind === 'signature' ? (lengths.signRand ?? 0) : 0;
  const fixed = seedLength + coinsLength + entropyLength;
  const candidates = [0, 1, 16, 32, 64, 128, 255, 1024].filter((length) => fixed + length <= maxLength);
  const messageLength = info.kind === 'signature' ? prng.pick(candidates) : 0;
  const contextLength = info.kind === 'signature' && supportsContext(info.name) && fixed + messageLength < maxLength
    ? prng.pick([0, 1, 8, 32, 255].filter((length) => fixed + messageLength + length <= maxLength)) : 0;

  const testcase = {
    version: 1,
    operation,
    algorithm: info.name,
    seed: adversarialBytes(prng, seedLength),
    // Hybrid KEMs use these bytes as a rejection-sampling seed. Degenerate
    // repeated patterns can exhaust the bounded sampler instead of exercising
    // the KEM, so keep coins random and mutate them from valid corpus entries.
    coins: prng.bytes(coinsLength),
    message: adversarialBytes(prng, messageLength),
    context: adversarialBytes(prng, contextLength),
    entropy: adversarialBytes(prng, entropyLength),
    offset: prng.int(4),
    asBuffer: prng.bool(1, 4),
  };

  const entropyMode = chooseEntropyMode(prng, info);
  if (entropyMode !== undefined) testcase.entropyMode = entropyMode;

  if (
    info.kind === 'signature'
    && (operation === 'PQSIG_Sign' || operation === 'PQSIG_Verify')
    && info.prehashes.length > 0
    && prng.bool(3, 10)
  ) {
    testcase.prehash = prng.pick(info.prehashes);
  }

  if (info.kind === 'kem' && info.hasWebCrypto && prng.bool(1, 5)) {
    testcase.webcrypto = true;
  }

  return testcase;
}

export function validatePostQuantumCase(testcase, maxLength = 65536, phase) {
  if (testcase?.version !== 1 || !PHASE_OPERATIONS[phase]?.includes(testcase.operation)) throw new Error('invalid post-quantum testcase envelope');
  if (typeof testcase.algorithm !== 'string') throw new Error('invalid post-quantum algorithm');
  for (const field of ['seed', 'coins', 'message', 'context', 'entropy']) {
    if (!(testcase[field] instanceof Uint8Array)) throw new Error(`${field} must be bytes`);
  }
  if (testcase.mode !== undefined && testcase.mode !== 'raw') throw new Error('invalid post-quantum testcase mode');
  if (testcase.mode === 'raw') {
    const rawFields = RAW_FIELDS[testcase.operation];
    if (rawFields === undefined) throw new Error(`${testcase.operation} has no raw-input mode`);
    for (const field of rawFields) {
      if (!(testcase[field] instanceof Uint8Array)) throw new Error(`${field} must be bytes in raw-input mode`);
    }
    if (testcase.matched !== undefined && typeof testcase.matched !== 'boolean') throw new Error('matched must be boolean');
    if (testcase.keyMutated !== undefined && typeof testcase.keyMutated !== 'boolean') throw new Error('keyMutated must be boolean');
  }
  if (testcase.offset !== undefined && (!Number.isSafeInteger(testcase.offset) || testcase.offset < 0 || testcase.offset > 3)) {
    throw new Error('offset must be integer 0..3');
  }
  if (testcase.asBuffer !== undefined && typeof testcase.asBuffer !== 'boolean') {
    throw new Error('asBuffer must be boolean');
  }
  if (testcase.entropyMode !== undefined && !ENTROPY_MODES.includes(testcase.entropyMode)) {
    throw new Error('invalid entropyMode');
  }
  if (testcase.prehash !== undefined && !PREHASH_NAMES.includes(testcase.prehash)) {
    throw new Error('invalid prehash algorithm');
  }
  if (testcase.webcrypto !== undefined && typeof testcase.webcrypto !== 'boolean') {
    throw new Error('webcrypto must be boolean');
  }
  if (testcase.context.length > 255) throw new Error('signature context exceeds limit');
  const size = byteSize(testcase);
  if (size > maxLength) throw new Error('testcase exceeds max length');
  if (!supportsContext(testcase.algorithm) && testcase.context.length !== 0) {
    throw new Error(`${testcase.algorithm} does not support contexts`);
  }
  return testcase;
}

function pickRawMutationField(testcase, prng) {
  if (testcase.operation === 'KEM_Decapsulate') {
    // Bias toward mutating cipherText so secretKey stays intact and triggers the
    // Node OpenSSL implicit-rejection differential oracle.
    return prng.bool(3, 5) ? 'cipherText' : 'secretKey';
  }
  if (testcase.operation === 'KEM_Encapsulate') {
    // Keep coins valid-length most of the time so the Node ML-KEM publicKey oracle runs.
    return prng.bool(3, 4) ? 'publicKey' : 'coins';
  }
  if (testcase.operation === 'PQSIG_Verify') {
    const roll = prng.int(8);
    if (roll < 4) return 'signature';
    if (roll < 6) return 'publicKey';
    if (roll === 6 || !supportsContext(testcase.algorithm)) return 'message';
    return 'context';
  }
  const fields = [...RAW_FIELDS[testcase.operation], ...(testcase.operation.startsWith('PQSIG_') ? ['message'] : []),
    ...(testcase.operation.startsWith('PQSIG_') && supportsContext(testcase.algorithm) ? ['context'] : [])]
    .filter((field) => testcase[field] instanceof Uint8Array);
  return prng.pick(fields);
}

export const postQuantumProject = {
  name: 'noble-post-quantum',
  packageName: '@noble/post-quantum',
  phases: Object.keys(PHASE_OPERATIONS),
  createTarget: createPostQuantumTarget,
  operations(phase) { return PHASE_OPERATIONS[phase]; },
  chooseOperation(phase, prng) { return prng.pick(PHASE_OPERATIONS[phase]); },
  generateCase(phase, prng, target, maxLength, operation) {
    const info = pickAlgorithm(prng, algorithmsFor(target, phase, operation));
    const testcase = makeCase(prng, maxLength, operation, info);
    if (RAW_FIELDS[operation] !== undefined && prng.bool()) {
      const raw = target.materializeRaw(testcase);
      if (byteSize(raw) <= maxLength) return raw;
    }
    return testcase;
  },
  mutateCase(base, phase, prng, target, maxLength, corpus) {
    if (prng.bool(1, 5)) {
      const operation = prng.pick(PHASE_OPERATIONS[phase]);
      return this.generateCase(phase, prng, target, maxLength, operation);
    }
    let testcase = cloneCase(base);
    const info = target.algorithms.get(testcase.algorithm);
    const descriptor = target.descriptors.find((item) => item.name === testcase.algorithm);
    if (testcase.mode !== 'raw' && RAW_FIELDS[testcase.operation] !== undefined && prng.bool(1, 3)) {
      const raw = target.materializeRaw(testcase);
      if (byteSize(raw) <= maxLength) testcase = raw;
    }

    if (prng.bool(1, 4)) testcase.offset = prng.int(4);
    if (prng.bool(1, 6)) testcase.asBuffer = !testcase.asBuffer;

    if (testcase.mode === 'raw') {
      const field = pickRawMutationField(testcase, prng);
      const allRawFields = [...RAW_FIELDS[testcase.operation], 'message', 'context']
        .filter((name) => testcase[name] instanceof Uint8Array);
      const donor = compatibleDonor(corpus, testcase, allRawFields, prng,
        (candidate, current) => candidate.mode === 'raw' && candidate.algorithm === current.algorithm);
      const maximum = maxLength - byteSize(testcase) + testcase[field].length;

      // 75% structure-aware length-preserving mutations to reach deep parsing/verification
      // logic past abytes(len); 25% length-changing mutations to keep length checks covered.
      if (prng.bool(3, 4) && testcase[field].length > 0) {
        testcase[field] = mutateStructuredInPlace(testcase[field], field, info, prng);
      } else {
        testcase[field] = mutateBytes(testcase[field], prng, maximum, donor?.[field]);
      }

      testcase.matched = false;
      if (testcase.operation === 'KEM_Decapsulate' && (field === 'secretKey' || field === 'seed')) {
        testcase.keyMutated = true;
      }
      if (!supportsContext(testcase.algorithm)) testcase.context = new Uint8Array();
      else if (testcase.context.length > 255) testcase.context = testcase.context.subarray(0, 255);
      validatePostQuantumCase(testcase, maxLength, phase);
      return testcase;
    }

    if (info.kind === 'signature' && prng.bool(1, 4)) {
      const mode = chooseEntropyMode(prng, info);
      if (mode !== undefined) testcase.entropyMode = mode;
    }
    if (
      descriptor !== undefined
      && descriptor.prehashes.length > 0
      && (testcase.operation === 'PQSIG_Sign' || testcase.operation === 'PQSIG_Verify')
      && prng.bool(1, 4)
    ) {
      if (prng.bool()) testcase.prehash = prng.pick(descriptor.prehashes);
      else delete testcase.prehash;
    }
    if (descriptor?.hasWebCrypto && prng.bool(1, 5)) {
      if (prng.bool()) testcase.webcrypto = true;
      else delete testcase.webcrypto;
    }

    const mutable = ['seed', 'coins', 'message', 'context', 'entropy'].filter((field) => testcase[field].length > 0);
    if (info.kind === 'signature' && prng.bool(1, 4)) {
      const field = supportsContext(testcase.algorithm) && prng.bool(1, 3) ? 'context' : 'message';
      const limit = Math.min(
        field === 'context' ? 255 : 1024,
        maxLength - byteSize(testcase) + testcase[field].length,
      );
      const lengths = (field === 'context' ? [0, 1, 8, 32, 255] : [0, 1, 16, 32, 64, 128, 255, 1024])
        .filter((len) => len <= limit);
      if (lengths.length > 0) testcase[field] = adversarialBytes(prng, prng.pick(lengths));
    } else if (mutable.length > 0) {
      const field = prng.pick(mutable);
      testcase[field][prng.int(testcase[field].length)] ^= 1 << prng.int(8);
    }
    validatePostQuantumCase(testcase, maxLength, phase);
    return testcase;
  },
  seedCases(phase, prng, target, maxLength) {
    return PHASE_OPERATIONS[phase].flatMap((operation) => algorithmsFor(target, phase, operation).flatMap((info, index) => {
      const testcase = { ...makeCase(prng, maxLength, operation, info), context: new Uint8Array() };
      delete testcase.webcrypto;
      delete testcase.prehash;
      if (info.hasWebCrypto && operation === 'KEM_Encapsulate') testcase.webcrypto = true;
      if (
        operation === 'PQSIG_Sign'
        && (info.family === 'Falcon' || info.family === 'ML-DSA' || (info.family === 'SLH-DSA' && info.name.endsWith('f')))
      ) {
        testcase.entropyMode = 'deterministic';
      } else if (operation === 'PQSIG_Sign' && info.family === 'SLH-DSA') {
        testcase.entropyMode = 'hedged';
      } else if (operation === 'PQSIG_Verify' && info.family === 'Falcon') {
        testcase.entropyMode = 'hedged';
      }
      if (
        info.prehashes.length > 0
        && ((phase === 'general' && operation === 'PQSIG_Sign') || (phase === 'slh-dsa' && index === 0 && operation === 'PQSIG_Verify'))
      ) {
        testcase.prehash = info.prehashes[index % info.prehashes.length];
      }
      // A full SLH-DSA lifecycle matrix is already expensive. Seed one raw
      // encoding per operation there; generated cases expand raw coverage to
      // every variant without nearly doubling phase startup time.
      if (RAW_FIELDS[operation] === undefined || (phase === 'slh-dsa' && index !== 0)) return [testcase];
      const raw = target.materializeRaw(testcase);
      return byteSize(raw) <= maxLength ? [testcase, raw] : [testcase];
    }));
  },
  validateCase: validatePostQuantumCase,
  caseFeatures(testcase, target, result) {
    const info = target.algorithms.get(testcase.algorithm);
    return [
      `op:${testcase.operation}`,
      `pq:${testcase.algorithm}`,
      `pq-op:${testcase.operation}:${testcase.algorithm}`,
      `pq-family:${info.family}`,
      `${testcase.algorithm}:message:${testcase.mode === 'raw' ? lengthBucket(testcase.message.length) : testcase.message.length}`,
      `${testcase.algorithm}:context:${testcase.mode === 'raw' ? lengthBucket(testcase.context.length) : testcase.context.length}`,
      `${testcase.algorithm}:seed-zero:${testcase.seed.every((b) => b === 0)}`,
      `${testcase.operation}:mode:${testcase.mode ?? 'lifecycle'}`,
      `layout:offset:${testcase.offset ?? 0}`,
      `layout:buffer:${Boolean(testcase.asBuffer)}`,
      ...(testcase.entropyMode === undefined ? [] : [`${testcase.algorithm}:entropy:${testcase.entropyMode}`]),
      ...(testcase.prehash === undefined ? [] : [`${testcase.algorithm}:prehash:${testcase.prehash}`]),
      ...(testcase.webcrypto === true ? [`${testcase.algorithm}:webcrypto`] : []),
      ...(testcase.mode === 'raw' ? [`${testcase.operation}:raw-source:${testcase.matched === true ? 'matched' : 'mutated'}`] : []),
      ...(testcase.mode === 'raw' && testcase.operation === 'KEM_Decapsulate'
        ? [`KEM_Decapsulate:key-mutated:${Boolean(testcase.keyMutated)}`] : []),
      ...(testcase.mode === 'raw' ? RAW_FIELDS[testcase.operation].map((field) =>
        `${testcase.operation}:${field}-length:${lengthBucket(testcase[field].length)}`) : []),
      ...(result?.outcome === undefined ? [] : [`${testcase.operation}:raw-outcome:${result.outcome}`]),
    ];
  },
  executeCase(target, testcase) { return target.execute(testcase); },
  sampleMask(phase) { return phase === 'slh-dsa' ? 0 : 3; },
  yieldInterval() { return 1; },
};
