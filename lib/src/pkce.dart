/// PKCE (RFC 7636, S256) for sign-in links and the hosted pages.
library;

import 'dart:convert';
import 'dart:math';

import 'package:crypto/crypto.dart' as crypto;

import 'models.dart';

/// A fresh PKCE pair (S256): 32 random bytes as the base64url verifier, its
/// SHA-256 as the challenge. Keep the verifier, send the challenge.
///
/// For the hosted pages (`hostedSignInUrl`), and for sign-in links when your
/// app keeps the verifier itself (`sendMagicLink(codeChallenge: …)`).
FoxPkce createPkce() {
  final random = Random.secure();
  final bytes = List<int>.generate(32, (_) => random.nextInt(256));
  final verifier = _base64Url(bytes);
  return FoxPkce(verifier: verifier, challenge: pkceChallenge(verifier));
}

/// The S256 challenge of [verifier]: base64url, without padding, of its SHA-256.
String pkceChallenge(String verifier) =>
    _base64Url(crypto.sha256.convert(ascii.encode(verifier)).bytes);

String _base64Url(List<int> bytes) =>
    base64Url.encode(bytes).replaceAll('=', '');
