#!/usr/bin/env node
// Test helper called from Foundry tests through vm.ffi.
// Prints a single 0x-prefixed hex string so forge decodes it as bytes.
//   pk   <seed32hex>                 ML-DSA-44 public key from a 32-byte seed
//   sign <seed32hex> <msgHex>        ML-DSA-44 signature (FIPS 204, empty context, deterministic)
//   shake <128|256> <inputHex> <len> SHAKE output
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { shake128, shake256 } from '@noble/hashes/sha3';

const [cmd, a, b, c] = process.argv.slice(2);
const unhex = (h) => Uint8Array.from(Buffer.from(h.replace(/^0x/, ''), 'hex'));
const hex = (u) => '0x' + Buffer.from(u).toString('hex');

if (cmd === 'pk') {
  process.stdout.write(hex(ml_dsa44.keygen(unhex(a)).publicKey));
} else if (cmd === 'sign') {
  const { secretKey } = ml_dsa44.keygen(unhex(a));
  process.stdout.write(hex(ml_dsa44.sign(secretKey, unhex(b))));
} else if (cmd === 'shake') {
  const f = a === '128' ? shake128 : shake256;
  process.stdout.write(hex(f(unhex(b), { dkLen: Number(c) })));
} else {
  console.error('unknown command');
  process.exit(1);
}
