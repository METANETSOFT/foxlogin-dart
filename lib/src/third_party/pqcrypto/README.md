# Vendored: pqcrypto (ML-DSA only)

Origin: the Dart package [`pqcrypto`](https://pub.dev/packages/pqcrypto) **0.4.5**
(published 2026-11-25, source https://github.com/turkananation/pqcrypto), MIT License — see
`LICENSE` in this folder (copied unchanged).

Copied files (from the package's `lib/src/`):

- `algos/dilithium/` — `dsa.dart`, `ntt.dart`, `packing.dart`, `params.dart`, `poly.dart`,
  `reduce.dart`, `rounding.dart`, `symmetric.dart` (FIPS 204 ML-DSA)
- `common/` — `keccak.dart`, `keccak_parameters.dart`, `shake.dart`, `sha2.dart`,
  `zeroize.dart`, `mod_mask.dart` (SHAKE/SHA-2 and helpers ML-DSA uses)

The only change: three `package:pqcrypto/src/common/...` imports were rewritten as relative
imports (`mod_mask.dart` in `ntt.dart` and `poly.dart`, `zeroize.dart` in `sha2.dart`). No
algorithm code was edited. The Fox Login SDK uses only `MlDsa.verify` with
`DilithiumParams.mlDsa44` and an empty context (`lib/src/server.dart`).

Why vendored instead of a dependency: Fox Login SDKs take a crypto dependency only when it is
the platform's own or a long-established library; Dart has no such ML-DSA package, so a
working one was copied and checked with the RFC 9964 ML-DSA-44 example the other SDKs test
with (`test/fixtures/rfc9964-ml-dsa-44.json`, `test/server_test.dart`). The upstream package
states byte-exact results on the FIPS 204 KAT corpus; it is not a CMVP-validated module.

To update: copy the same files from a newer release, redo the import rewrite, run `dart test`.
