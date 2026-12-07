const CANARY_BEFORE = 0xa5;
const CANARY_AFTER = 0x5a;

const ADVERSARIAL_WORDS_32 = Object.freeze([
  0x00000000,
  0xffffffff,
  0x7fffffff,
  0x80000000,
  0x55aaff00,
  0x00ffaa55,
  0xfffffffe,
  0x00000001,
]);

/**
 * Generates deterministic byte patterns including all-zero, all-0xff, uniform,
 * ramp, ASCII, 32/64-bit sign & carry-boundary words (BE & LE), and random bytes.
 */
export function adversarialBytes(prng, length) {
  const mode = prng.int(10);
  if (mode === 0) return new Uint8Array(length);
  if (mode === 1) return new Uint8Array(length).fill(0xff);
  if (mode === 2) return new Uint8Array(length).fill(prng.next() & 0xff);
  if (mode === 3) return Uint8Array.from({ length }, (_, index) => index & 0xff);
  if (mode === 4) return Uint8Array.from({ length }, (_, index) => 0x61 + (index % 26));
  if (mode === 5 || mode === 6) {
    const littleEndian = mode === 5;
    const out = new Uint8Array(length);
    const view = new DataView(out.buffer);
    const baseWord = prng.pick(ADVERSARIAL_WORDS_32);
    const vary = prng.bool();
    let offset = 0;
    for (; offset + 4 <= length; offset += 4) {
      const word = vary ? prng.pick(ADVERSARIAL_WORDS_32) : baseWord;
      view.setUint32(offset, word, littleEndian);
    }
    for (; offset < length; offset++) out[offset] = (baseWord >>> ((offset & 3) * 8)) & 0xff;
    return out;
  }
  return prng.bytes(length);
}

/**
 * Embeds `bytes` inside a larger backing buffer at `byteOffset` (with canary guard
 * bytes on both sides) so unaligned views (`byteOffset % 4 !== 0`) and Node `Buffer`
 * subclasses are exercised and any out-of-bounds read/write or input mutation is caught.
 */
export function wrapBytes(bytes, offset = 0, asBuffer = false) {
  const lead = Math.max(0, offset | 0);
  const padBefore = 8 + lead;
  const padAfter = 8;
  const backing = new Uint8Array(padBefore + bytes.length + padAfter);
  backing.fill(CANARY_BEFORE, 0, padBefore);
  backing.set(bytes, padBefore);
  backing.fill(CANARY_AFTER, padBefore + bytes.length);
  const view = asBuffer
    ? Buffer.from(backing.buffer, padBefore, bytes.length)
    : backing.subarray(padBefore, padBefore + bytes.length);
  return { backing, view, padBefore, padAfter, original: bytes };
}

/**
 * Verifies that neither the caller's bytes nor the surrounding canary guard bytes
 * were modified by the target function.
 */
export function assertUnmodified(wrapped, label) {
  const { backing, padBefore, padAfter, original } = wrapped;
  for (let i = 0; i < padBefore; i++) {
    if (backing[i] !== CANARY_BEFORE) {
      throw new Error(`${label} corrupted leading canary byte at ${i}`);
    }
  }
  for (let i = 0; i < original.length; i++) {
    if (backing[padBefore + i] !== original[i]) {
      throw new Error(`${label} mutated caller-owned input at byte ${i}`);
    }
  }
  const afterStart = padBefore + original.length;
  for (let i = 0; i < padAfter; i++) {
    if (backing[afterStart + i] !== CANARY_AFTER) {
      throw new Error(`${label} corrupted trailing canary byte at ${i}`);
    }
  }
}

/**
 * Verifies that a newly allocated output owns its backing ArrayBuffer (no secret
 * scratch bytes or caller input buffers leaked via a shared ArrayBuffer view).
 */
export function assertOwnedOutput(output, inputs, label) {
  if (!(output instanceof Uint8Array)) {
    throw new Error(`${label} did not return a Uint8Array`);
  }
  if (output.byteOffset !== 0 || output.buffer.byteLength !== output.byteLength) {
    throw new Error(
      `${label} returned non-owning view (byteOffset=${output.byteOffset}, byteLength=${output.byteLength}, buffer=${output.buffer.byteLength})`,
    );
  }
  for (const input of inputs) {
    if (input instanceof Uint8Array && output.buffer === input.buffer) {
      throw new Error(`${label} output aliases caller input buffer`);
    }
  }
}

/**
 * Allocates a destination buffer with optional unaligned offset and trailing guard
 * bytes (`0x5a`) to test `digestInto`, `xofInto`, or cipher `output` parameters.
 */
export function allocGuardedOutput(length, offset = 0, extraTail = 0, asBuffer = false) {
  const lead = Math.max(0, offset | 0);
  const padBefore = 8 + lead;
  const padAfter = 8 + Math.max(0, extraTail | 0);
  const backing = new Uint8Array(padBefore + length + padAfter);
  backing.fill(CANARY_BEFORE, 0, padBefore);
  backing.fill(0xcc, padBefore, padBefore + length);
  backing.fill(CANARY_AFTER, padBefore + length);
  const view = asBuffer
    ? Buffer.from(backing.buffer, padBefore, length + extraTail)
    : backing.subarray(padBefore, padBefore + length + extraTail);
  return { backing, view, padBefore, length, extraTail };
}

export function assertGuardedOutputIntact(guarded, label) {
  const { backing, padBefore, length, extraTail } = guarded;
  for (let i = 0; i < padBefore; i++) {
    if (backing[i] !== CANARY_BEFORE) {
      throw new Error(`${label} wrote before output start at ${i}`);
    }
  }
  const tailStart = padBefore + length;
  for (let i = tailStart; i < backing.length; i++) {
    if (backing[i] !== CANARY_AFTER) {
      throw new Error(`${label} wrote past output length (at offset +${i - tailStart}, extraTail=${extraTail})`);
    }
  }
}
