import {
  caseFeatures,
  chooseOperation,
  generateCase,
  mutateCase,
  PHASE_OPERATIONS,
  seedCases,
  validateCase,
} from '../cases.mjs';
import { createTarget } from '../target.mjs';
import { executeCase } from '../verifier.mjs';

export const hashesProject = {
  name: 'noble-hashes',
  packageName: '@noble/hashes',
  phases: Object.keys(PHASE_OPERATIONS),
  createTarget,
  operations(phase) {
    return PHASE_OPERATIONS[phase];
  },
  chooseOperation,
  generateCase(phase, prng, target, maxLength, operation) {
    return generateCase(phase, prng, target.algorithms, maxLength, operation);
  },
  mutateCase(base, phase, prng, target, maxLength) {
    return mutateCase(base, phase, prng, target.algorithms, maxLength);
  },
  seedCases(phase, prng, target, maxLength) {
    return seedCases(phase, prng, target.algorithms, maxLength);
  },
  validateCase,
  caseFeatures,
  executeCase,
  sampleMask(phase) {
    if (phase === 'digest') return 255;
    if (phase === 'argon2') return 0;
    return 15;
  },
  yieldInterval(phase) {
    if (phase === 'digest') return 4096;
    if (phase === 'addons' || phase === 'stateful') return 64;
    if (phase === 'kdfs') return 32;
    return 1;
  },
};
