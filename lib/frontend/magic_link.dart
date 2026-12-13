/// Fox Login frontend feature: sign-in links by email (magic links).
///
/// ```dart
/// import 'package:foxlogin/frontend.dart';
/// import 'package:foxlogin/frontend/magic_link.dart';
///
/// await fox.sendMagicLink(email: email, redirectUri: 'myapp://auth');
/// // on the return page:
/// await fox.handleMagicLinkRedirect(url);
/// ```
library foxlogin.frontend.magic_link;

import '../src/client.dart';
import '../src/models.dart';

/// Sign-in links on [FoxLoginFrontend].
extension FoxMagicLink on FoxLoginFrontend {
  /// Emails a sign-in link that opens [redirectUri] (one of the
  /// application's redirect URLs) with `fox_magic` and `fox_region`; read it
  /// with [handleMagicLinkRedirect]. Resolves to `link_sent`, also when the address
  /// has no account.
  Future<String> sendMagicLink(
      {required String email, required String redirectUri}) async {
    return statusOp('client.sign_in.magic_link',
        {'email': email, 'redirect_uri': redirectUri}, 'link_sent',
        host: await hostForEmail(email));
  }

  /// Signs in with the `fox_magic` token of a sign-in link, at the host of
  /// its `fox_region`. Resolves like [signIn].
  Future<SignInResult> signInWithMagicLink(
      {required String token, String? region}) async {
    final host =
        region != null && region.isNotEmpty ? await hostOf(region) : null;
    return completeSignIn('client.sign_in.magic_link.verify', {'token': token},
        host: host);
  }

  /// Call with the URL a sign-in link returned to. Resolves to `null` when
  /// [url] carries no `fox_magic`; otherwise signs in like
  /// [signInWithMagicLink] at the host of its `fox_region`. Social sign-in
  /// returns are handled by `handleRedirect`
  /// (`package:foxlogin/frontend/social.dart`); `FoxLoginClient.handleRedirect`
  /// handles both.
  Future<SignInResult?> handleMagicLinkRedirect(Uri url) async {
    final q = url.queryParameters;
    final magic = q['fox_magic'];
    if (magic == null || magic.isEmpty) return null;
    final region = q['fox_region'];
    return signInWithMagicLink(
        token: magic,
        region: region != null && region.isNotEmpty ? region : null);
  }
}
