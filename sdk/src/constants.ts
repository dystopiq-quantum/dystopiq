/** Registry ids of signature schemes. ECDSA is native to accounts; the rest live in the SchemeRegistry. */
export const ALG = {
  ECDSA_SECP256K1: 0x0001,
  ML_DSA_44: 0x0101,
  ML_DSA_65: 0x0102,
  FN_DSA_512: 0x0201,
  SLH_DSA_128S: 0x0301,
} as const;

export const ML_DSA_44 = {
  algId: ALG.ML_DSA_44,
  publicKeyBytes: 1312,
  signatureBytes: 2420,
} as const;

/** Gas measured with Foundry on the contracts in this repository (see contracts/README.md). */
export const GAS = {
  expandKeyRow0: 5_906_421n,
  expandKeyRow: 4_412_621n,
  verifyExpanded: 4_781_594n,
  verifyRaw: 19_523_332n,
  executeHybrid: 5_093_280n,
  executeClassic: 135_136n,
  executeSession: 56_376n,
} as const;

/** Account execution paths, as emitted in the Executed event. */
export const PATH = { HYBRID: 1, CLASSIC: 2, SESSION: 3 } as const;
