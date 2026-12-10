# Security

Dystopiq has not been audited yet. Do not hold significant value in these contracts until an
external audit report is published in this repository.

Report vulnerabilities privately (do not open a public issue). Add your security contact
address here before publishing the repository.

## Known trade-offs, by design

- **Classic path.** `executeClassic` accepts ECDSA alone for native transfers up to the
  owner's daily limit. A quantum attacker who breaks ECDSA could drain at most that limit per
  day. Set the limit to 0 to remove the path.
- **Session keys are ECDSA.** They are short-lived and scoped to one target, one selector, a
  value cap and an expiry. Do not grant broad sessions (selector 0x00000000) to token contracts.
- **Gas.** ML-DSA-44 verification costs about 4.8M gas with an expanded key and about 19.5M
  without. Expand keys (`MLDSA44Verifier.expandKey`) before use; the SDK does it automatically.
- **Expanded key data** is derived deterministically from the public key and written with
  CREATE2, so it cannot be substituted; it is only an optimisation of the stateless path.
- **Governance** with $DYSQ uses ECDSA votes. The post-quantum council (PQMultisig) holds the
  timelock canceller role as a veto, and registry changes wait behind their own timelock.
