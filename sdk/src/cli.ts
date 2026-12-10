#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { keccak256, type Hex } from 'viem';
import { generateHybridKeys, pqKeysFromSeed } from './keys.js';

const [cmd, arg] = process.argv.slice(2);
const help = `dystopiq <command>

  keygen            new ECDSA owner key + ML-DSA-44 seed, printed as JSON (keep it secret)
  pubkey <seed>     ML-DSA-44 public key and key hash for a 32-byte hex seed
  keyhash <pk|file> keccak256 of an ML-DSA-44 public key (hex string or file containing it)
`;

if (cmd === 'keygen') {
  const k = generateHybridKeys();
  console.log(
    JSON.stringify(
      { owner: k.owner, ecdsaPrivateKey: k.ecdsaPrivateKey, pqSeed: k.pqSeed, pqAlgId: k.pq.algId, pqKeyHash: k.pq.keyHash, pqPublicKey: k.pq.publicKey },
      null,
      2,
    ),
  );
  console.error('\nStore ecdsaPrivateKey and pqSeed offline. Anyone with both controls the account.');
} else if (cmd === 'pubkey' && arg) {
  const k = pqKeysFromSeed(arg as Hex);
  console.log(JSON.stringify({ pqPublicKey: k.publicKey, pqKeyHash: k.keyHash }, null, 2));
} else if (cmd === 'keyhash' && arg) {
  const pk = (arg.startsWith('0x') ? arg : readFileSync(arg, 'utf8').trim()) as Hex;
  console.log(keccak256(pk));
} else {
  console.log(help);
  process.exit(cmd ? 1 : 0);
}
