/// Fox Login frontend feature: sign-in links by email (magic links).
///
/// ```dart
/// import 'package:foxlogin/frontend.dart';
/// import 'package:foxlogin/frontend/magic_link.dart';
///
/// await fox.sendMagicLink(email: email, redirectUri: 'myapp://auth');
/// // on the return page:
/// await fox.handleMagicLinkRedirect(url);
/// // or, when the email was opened on another device:
/// await fox.signInWithMagicLinkCode(email: email, code: '123456');
/// ```
library foxlogin.frontend.magic_link;

import 'dart:convert';

import '../src/client.dart';
import '../src/errors.dart';
import '../src/models.dart';
import '../src/pkce.dart';

export '../src/pkce.dart' show createPkce;

/// A sign-in link lives 15 minutes; its verifier is kept that long after the
/// last request.
const _magicLife = Duration(minutes: 15);

/// The PKCE verifier of the sign-in links this client asked for, in the
/// session storage: the app may be restarted between asking for the link and
/// opening it.
extension _KeptVerifier on FoxLoginFrontend {
  String get _magicKey => '$storageKey:magic';

  /// `null` when there is none, or the last request is over 15 minutes old.
  Future<String?> _readVerifier() async {
    final raw = await storage.get(_magicKey);
    if (raw == null) return null;
    try {
      final kept = jsonDecode(raw);
      if (kept is! Map) return null;
      final verifier = kept['v'];
      final at = kept['at'];
      if (verifier is! String || verifier.isEmpty || at is! int) return null;
      final age = now().millisecondsSinceEpoch - at;
      return age < _magicLife.inMilliseconds ? verifier : null;
    } on FormatException {
      return null;
    }
  }

  Future<void> _keepVerifier(String verifier) => storage.set(_magicKey,
      jsonEncode({'v': verifier, 'at': now().millisecondsSinceEpoch}));

  Future<void> _dropVerifier() => storage.remove(_magicKey);
}

/// Sign-in links on [FoxLoginFrontend].
extension FoxMagicLink on FoxLoginFrontend {
  /// Emails a sign-in link that opens [redirectUri] (one of the
  /// application's redirect URLs) with `fox_magic` and `fox_region`; read it
  /// with [handleMagicLinkRedirect]. Resolves to `link_sent`, also when the address
  /// has no account. The email also carries a six-digit code for
  /// [signInWithMagicLinkCode].
  ///
  /// The link works once, for 15 minutes, and only for the client that asked:
  /// the SDK makes a PKCE verifier, keeps it in the session storage and sends
  /// its challenge. Asking again keeps the verifier, so an earlier link still
  /// works.
  ///
  /// [codeChallenge] is for an app that keeps the verifier itself
  /// ([createPkce]): the SDK then stores nothing, and the verifier is passed
  /// to the sign-in call.
  Future<String> sendMagicLink(
      {required String email,
      required String redirectUri,
      String? codeChallenge}) async {
    final host = await hostForEmail(email);
    var challenge = codeChallenge;
    if (challenge == null) {
      final verifier = await _readVerifier() ?? createPkce().verifier;
      await _keepVerifier(verifier);
      challenge = pkceChallenge(verifier);
    }
    return statusOp(
        'client.sign_in.magic_link',
        {
          'email': email,
          'redirect_uri': redirectUri,
          'code_challenge': challenge,
        },
        'link_sent',
        host: host);
  }

  /// Signs in with the `fox_magic` token of a sign-in link, at the host of
  /// its `fox_region`, with the verifier [sendMagicLink] kept (or
  /// [codeVerifier]). Resolves like [signIn].
  ///
  /// A client that did not ask for the link gets a [FoxLoginException] with
  /// the code `link_other_browser`: nobody is signed in and the link stays
  /// usable where it was asked for.
  Future<SignInResult> signInWithMagicLink(
      {required String token, String? region, String? codeVerifier}) async {
    final verifier = codeVerifier ?? await _readVerifier();
    final host =
        region != null && region.isNotEmpty ? await hostOf(region) : null;
    final result = await completeSignIn('client.sign_in.magic_link.verify',
        {'token': token, if (verifier != null) 'code_verifier': verifier},
        host: host);
    if (codeVerifier == null) await _dropVerifier();
    return result;
  }

  /// The email was opened on another device: signs in with the six-digit
  /// [code] of the same email, typed into the app that asked for the link.
  /// Resolves like [signIn].
  ///
  /// Throws `magic_link_not_started` (status 0, nothing is sent) when this
  /// client has no live verifier, `invalid_code` for a wrong code.
  Future<SignInResult> signInWithMagicLinkCode(
      {required String email,
      required String code,
      String? codeVerifier}) async {
    final verifier = codeVerifier ?? await _readVerifier();
    if (verifier == null) {
      throw const FoxLoginException(
        status: 0,
        code: 'magic_link_not_started',
        message: 'This browser did not ask for a sign-in link, or asked more '
            'than 15 minutes ago. Send a new link.',
      );
    }
    final result = await completeSignIn('client.sign_in.magic_link.code',
        {'email': email, 'code': code, 'code_verifier': verifier},
        host: await hostForEmail(email));
    if (codeVerifier == null) await _dropVerifier();
    return result;
  }

  /// Call with the URL a sign-in link returned to. Resolves to `null` when
  /// [url] carries no `fox_magic`; otherwise signs in like
  /// [signInWithMagicLink] at the host of its `fox_region`. Social sign-in
  /// returns are handled by `handleRedirect`
  /// (`package:foxlogin/frontend/social.dart`); `FoxLoginClient.handleRedirect`
  /// handles both.
  Future<SignInResult?> handleMagicLinkRedirect(Uri url,
      {String? codeVerifier}) async {
    final q = url.queryParameters;
    final magic = q['fox_magic'];
    if (magic == null || magic.isEmpty) return null;
    final region = q['fox_region'];
    return signInWithMagicLink(
        token: magic,
        region: region != null && region.isNotEmpty ? region : null,
        codeVerifier: codeVerifier);
  }
}
