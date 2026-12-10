import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { randomBytes } from '@noble/hashes/utils';
import { bytesToHex, hexToBytes, keccak256, type Address, type Hex } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { ALG } from './constants.js';

/** A post-quantum key pair. Keep `secretKey` (or the seed it came from) private. */
export interface PQKeys {
  algId: number;
  publicKey: Hex;
  secretKey: Uint8Array;
  /** keccak256(publicKey): the only thing the account stores on-chain. */
  keyHash: Hex;
}

/** Everything needed to sign for a Dystopiq account. */
export interface HybridKeys {
  ecdsaPrivateKey: Hex;
  owner: Address;
  pq: PQKeys;
}

const toBytes = (x: Uint8Array | Hex) => (typeof x === 'string' ? hexToBytes(x) : x);

/** Derives an ML-DSA-44 key pair from a 32-byte seed (FIPS 204 ML-DSA.KeyGen_internal). */
export function pqKeysFromSeed(seed: Uint8Array | Hex): PQKeys {
  const s = toBytes(seed);
  if (s.length !== 32) throw new Error('ML-DSA-44 seed must be 32 bytes');
  const { publicKey, secretKey } = ml_dsa44.keygen(Uint8Array.from(s));
  const pk = bytesToHex(publicKey);
  return { algId: ALG.ML_DSA_44, publicKey: pk, secretKey, keyHash: keccak256(pk) };
}

/** Fresh ML-DSA-44 key pair. Store the returned seed somewhere safe: it recreates the key. */
export function generatePQKeys(): PQKeys & { seed: Hex } {
  const seed = randomBytes(32);
  return { ...pqKeysFromSeed(seed), seed: bytesToHex(seed) };
}

/** Fresh ECDSA owner key plus ML-DSA-44 key. */
export function generateHybridKeys(): HybridKeys & { pqSeed: Hex } {
  const ecdsaPrivateKey = generatePrivateKey();
  const pq = generatePQKeys();
  const { seed, ...pqKeys } = pq;
  return { ecdsaPrivateKey, owner: privateKeyToAccount(ecdsaPrivateKey).address, pq: pqKeys, pqSeed: seed };
}

export function hybridKeysFrom(ecdsaPrivateKey: Hex, pqSeed: Uint8Array | Hex): HybridKeys {
  return { ecdsaPrivateKey, owner: privateKeyToAccount(ecdsaPrivateKey).address, pq: pqKeysFromSeed(pqSeed) };
}

export const keyHash = (publicKey: Hex): Hex => keccak256(publicKey);

/**
 * Signs a 32-byte digest with ML-DSA-44 (FIPS 204, empty context), as the contracts expect:
 * the message is the raw 32 digest bytes. Hedged by default (fresh randomness per signature).
 */
export function signPQ(pq: PQKeys, digest: Hex, opts: { deterministic?: boolean } = {}): Hex {
  const msg = hexToBytes(digest);
  const rnd = opts.deterministic ? undefined : randomBytes(32);
  // Runtime signature is sign(secretKey, msg, ctx, random); the bundled .d.ts omits ctx.
  const sign = ml_dsa44.sign as unknown as (sk: Uint8Array, m: Uint8Array, ctx: Uint8Array, r?: Uint8Array) => Uint8Array;
  return bytesToHex(sign(pq.secretKey, msg, new Uint8Array(0), rnd));
}

export function verifyPQ(publicKey: Hex, digest: Hex, signature: Hex): boolean {
  return ml_dsa44.verify(hexToBytes(publicKey), hexToBytes(digest), hexToBytes(signature));
}

/** Plain secp256k1 signature over a digest (no EIP-191 prefix), r || s || v. */
export async function signECDSA(privateKey: Hex, digest: Hex): Promise<Hex> {
  return privateKeyToAccount(privateKey).sign({ hash: digest });
}
