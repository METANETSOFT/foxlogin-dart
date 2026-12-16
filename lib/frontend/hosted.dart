/// Fox Login frontend feature: the hosted sign-in pages (sign-in, sign-up,
/// password reset and sign-out pages Fox Login serves), with PKCE.
///
/// ```dart
/// import 'package:foxlogin/frontend.dart';
/// import 'package:foxlogin/frontend/hosted.dart';
///
/// final pkce = createPkce();
/// final url = fox.hostedSignInUrl(
///     redirectUri: 'myapp://auth', state: state, codeChallenge: pkce.challenge);
/// ```
library foxlogin.frontend.hosted;

import 'dart:convert';
import 'dart:math';

import 'package:crypto/crypto.dart' as crypto;

import '../src/client.dart';
import '../src/errors.dart';
import '../src/models.dart';

/// A fresh PKCE pair (S256) for [FoxHosted.hostedSignInUrl]: 32 random
/// bytes as the base64url verifier, its SHA-256 as the challenge.
FoxPkce createPkce() {
  final random = Random.secure();
  final bytes = List<int>.generate(32, (_) => random.nextInt(256));
  final verifier = _base64Url(bytes);
  final challenge =
      _base64Url(crypto.sha256.convert(ascii.encode(verifier)).bytes);
  return FoxPkce(verifier: verifier, challenge: challenge);
}

String _base64Url(List<int> bytes) =>
    base64Url.encode(bytes).replaceAll('=', '');

/// Compares two strings in time that does not depend on where they differ.
bool _sameText(String a, String b) {
  final x = utf8.encode(a);
  final y = utf8.encode(b);
  if (x.length != y.length) return false;
  var diff = 0;
  for (var i = 0; i < x.length; i++) {
    diff |= x[i] ^ y[i];
  }
  return diff == 0;
}

/// Hosted pages on [FoxLoginFrontend].
extension FoxHosted on FoxLoginFrontend {
  /// The URL of a hosted page (the sign-in pages Fox Login serves for the
  /// application): [page] is `sign-in`, `sign-up` or `reset-password`.
  /// [state] is a random value you keep and compare on return;
  /// [codeChallenge] comes from [createPkce]. [redirectUri] must be one of
  /// the application's redirect URLs. The page returns there with `code`,
  /// `state` and `fox_region`: finish with [handleHostedRedirect].
  ///
  /// ```dart
  /// final pkce = createPkce();
  /// final url = fox.hostedSignInUrl(
  ///     redirectUri: 'myapp://auth', state: state,
  ///     codeChallenge: pkce.challenge);
  /// ```
  String hostedSignInUrl({
    required String redirectUri,
    required String state,
    required String codeChallenge,
    String page = 'sign-in',
    String? locale,
  }) {
    if (!hostedPages.contains(page)) {
      throw const FoxLoginException(
        status: 0,
        code: 'invalid_field',
        message: 'page must be sign-in, sign-up or reset-password.',
        details: {'field': 'page'},
      );
    }
    if (state.isEmpty) {
      throw const FoxLoginException(
        status: 0,
        code: 'invalid_state',
        message: 'state is required: keep it and compare it on return.',
      );
    }
    final query = <String, String>{
      'publishable_key': publishableKey,
      'redirect_uri': redirectUri,
      'state': state,
      'code_challenge': codeChallenge,
      'code_challenge_method': 'S256',
      if (locale != null && locale.isNotEmpty) 'locale': locale,
    };
    final op = opIn(
        foxDiscovery.document, 'hosted.${page.replaceAll('-', '_')}', const {});
    return Uri.parse('${entryHostNow()}${op.path}')
        .replace(queryParameters: query)
        .toString();
  }

  /// Exchanges the one-time [code] of a hosted page for the session, at
  /// the host of the [region] (`fox_region`) that came with it. Compare
  /// `state` yourself first, or use [handleHostedRedirect]. A refusal is
  /// `invalid_grant` (`details['reason']`). Resolves like [signIn].
  Future<SignInResult> exchangeHostedCode({
    required String code,
    required String codeVerifier,
    required String redirectUri,
    String? region,
  }) async {
    final host =
        region != null && region.isNotEmpty ? await hostOf(region) : null;
    return completeSignIn(
      'client.hosted.token',
      {
        'code': code,
        'code_verifier': codeVerifier,
        'redirect_uri': redirectUri,
      },
      host: host,
    );
  }

  /// Call with the URL a hosted page returned to. Resolves to `null` when
  /// [url] carries no `code`; otherwise compares its `state` with [state]
  /// (a mismatch throws `invalid_state` and nothing is sent) and exchanges
  /// the code with [codeVerifier] at the `fox_region` host.
  Future<SignInResult?> handleHostedRedirect(
    Uri url, {
    required String state,
    required String codeVerifier,
    required String redirectUri,
  }) async {
    final q = url.queryParameters;
    final code = q['code'];
    if (code == null || code.isEmpty) return null;
    final returned = q['state'];
    if (state.isEmpty || returned == null || !_sameText(returned, state)) {
      throw const FoxLoginException(
        status: 400,
        code: 'invalid_state',
        message: 'The sign-in did not start in this app. Start again.',
      );
    }
    return exchangeHostedCode(
      code: code,
      codeVerifier: codeVerifier,
      redirectUri: redirectUri,
      region: q['fox_region'],
    );
  }

  /// The URL of the hosted sign-out page for the current session, on the
  /// host of the user's region. The browser comes back to [redirectUri]
  /// with `fox_status=signed_out` or `cancelled`; call [signOut] there to
  /// forget the session locally. `null` when signed out (or the session was
  /// stored by an older version without its id).
  Future<String?> hostedSignOutUrl({
    required String redirectUri,
    String? state,
    String? locale,
  }) async {
    await loaded;
    final sessionId = storedSessionId;
    if (sessionId == null || sessionId.isEmpty) return null;
    final query = <String, String>{
      'publishable_key': publishableKey,
      'redirect_uri': redirectUri,
      'session_id': sessionId,
      if (state != null && state.isNotEmpty) 'state': state,
      if (locale != null && locale.isNotEmpty) 'locale': locale,
    };
    final op = opIn(await foxDiscovery.current(), 'hosted.sign_out', const {});
    return Uri.parse('${await accountHost()}${op.path}')
        .replace(queryParameters: query)
        .toString();
  }
}
