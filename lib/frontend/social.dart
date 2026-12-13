/// Fox Login frontend feature: social sign-in (Google, Microsoft, GitHub,
/// Apple) and its return page.
///
/// ```dart
/// import 'package:foxlogin/frontend.dart';
/// import 'package:foxlogin/frontend/social.dart';
///
/// final url = fox.oauthSignInUrl(provider: 'github', redirectUri: 'myapp://auth');
/// // on the return page:
/// final result = await fox.handleRedirect(Uri.parse(returnedUrl));
/// ```
library foxlogin.frontend.social;

import '../src/client.dart';
import '../src/errors.dart';
import '../src/models.dart';
import '../src/validate.dart';

/// Reads the URL a social sign-in (or an emailed sign-in link) returned to.
/// Returns `null` when [url] is not a Fox Login return (no `fox_code`,
/// `fox_status`, `fox_error` or `fox_magic`).
///
/// When you passed a `state` to [FoxSocial.oauthSignInUrl], pass the
/// same value as [expectedState]: a different `state` throws a
/// [FoxLoginException] with code `invalid_state`. Sign-in links carry no
/// state, so [expectedState] is not checked for them.
GoogleRedirect? parseGoogleRedirect(Uri url, {String? expectedState}) {
  final q = url.queryParameters;
  if (!q.containsKey('fox_code') &&
      !q.containsKey('fox_status') &&
      !q.containsKey('fox_error') &&
      !q.containsKey('fox_magic')) {
    return null;
  }
  final magic = q['fox_magic'];
  if (magic != null && magic.isNotEmpty) {
    final region = q['fox_region'];
    return GoogleRedirect(
      magicToken: magic,
      state: q['state'],
      region: region != null && region.isNotEmpty ? region : null,
    );
  }
  if (expectedState != null && q['state'] != expectedState) {
    throw const FoxLoginException(
      status: 400,
      code: 'invalid_state',
      message: 'The sign-in did not start in this app. Start again.',
    );
  }
  final error = q['fox_error'];
  if (error != null) return GoogleRedirect(error: error, state: q['state']);
  if (q['fox_status'] == 'country_required') {
    return GoogleRedirect(ticket: q['fox_ticket'] ?? '', state: q['state']);
  }
  if (q['fox_status'] == 'profile_required') {
    return GoogleRedirect(
      ticket: q['fox_ticket'] ?? '',
      state: q['state'],
      fields: (q['fox_fields'] ?? '')
          .split(',')
          .where((f) => f.isNotEmpty)
          .toList(),
      country: q['fox_country'],
    );
  }
  return GoogleRedirect(
      code: q['fox_code'], state: q['state'], region: q['fox_region']);
}

/// Social sign-in on [FoxLoginFrontend].
extension FoxSocial on FoxLoginFrontend {
  /// The URL that starts Google sign-in; open it in a browser (for example
  /// with `flutter_web_auth_2`). [redirectUri] must be one of the
  /// application's redirect URLs. Fox Login picks the Google app itself (its
  /// own, or the application's own when set up in the dashboard), so the URL
  /// is the same in both modes. Read the return with [handleRedirect] or
  /// [parseGoogleRedirect]. Same as `oauthSignInUrl(provider: 'google', …)`.
  String googleSignInUrl({
    required String redirectUri,
    String? state,
    String? country,
  }) {
    return oauthSignInUrl(
        provider: 'google',
        redirectUri: redirectUri,
        state: state,
        country: country);
  }

  /// The URL that starts a social sign-in with [provider]: `google`,
  /// `microsoft`, `github` or `apple` (any other throws `invalid_provider`,
  /// status 0). The return is read like Google's: [handleRedirect] or
  /// [parseGoogleRedirect], then [exchangeGoogleCode] /
  /// [completeGoogleSignUp], which work for every provider.
  ///
  /// ```dart
  /// final url = fox.oauthSignInUrl(
  ///     provider: 'github', redirectUri: 'myapp://auth', state: state);
  /// ```
  String oauthSignInUrl({
    required String provider,
    required String redirectUri,
    String? state,
    String? country,
  }) {
    if (!socialProviders.contains(provider)) {
      throw const FoxLoginException(
        status: 0,
        code: 'invalid_provider',
        message: 'Provider must be one of: google, microsoft, github, apple.',
        details: {'field': 'provider'},
      );
    }
    final query = <String, String>{
      'publishable_key': publishableKey,
      'redirect_uri': redirectUri,
      if (state != null && state.isNotEmpty) 'state': state,
      if (country != null && country.isNotEmpty) 'country': country,
    };
    final op =
        opIn(foxDiscovery.document, 'oauth.start', {'provider': provider});
    return Uri.parse('${entryHostNow()}${op.path}')
        .replace(queryParameters: query)
        .toString();
  }

  /// Reads the URL a social sign-in (Google, Microsoft, GitHub, Apple)
  /// returned to and finishes what it can: a `fox_code` is exchanged
  /// ([RedirectCompleted]); a new social user needs the country
  /// ([RedirectCountryRequired]) or profile fields
  /// ([RedirectProfileRequired]). A `fox_error` throws a [FoxLoginException]
  /// with that code (`retryable` is false for `access_denied` and
  /// `email_not_verified`). Returns `null` when [url] is not a social
  /// sign-in return, also for a sign-in link (`fox_magic`): those are
  /// handled by `handleMagicLinkRedirect`
  /// (`package:foxlogin/frontend/magic_link.dart`), and
  /// `FoxLoginClient.handleRedirect` handles both. [expectedState] is
  /// checked like in [parseGoogleRedirect].
  Future<FoxRedirectResult?> handleRedirect(Uri url,
      {String? expectedState}) async {
    final r = parseGoogleRedirect(url, expectedState: expectedState);
    if (r == null || r.magicToken != null) return null;
    final error = r.error;
    if (error != null) {
      throw FoxLoginException(
        status: 400,
        code: error,
        message: 'The sign-in did not finish ($error).',
        retryable: error != 'access_denied' && error != 'email_not_verified',
      );
    }
    if (r.profileRequired) {
      return RedirectProfileRequired(
          r.ticket ?? '', r.fields ?? const [], r.country);
    }
    if (r.countryRequired) return RedirectCountryRequired(r.ticket ?? '');
    final code = r.code;
    if (code == null || code.isEmpty) return null;
    return RedirectCompleted(await exchangeGoogleCode(code, region: r.region));
  }

  /// Exchanges the `fox_code` from the Google sign-in return for a session.
  /// Pass [GoogleRedirect.region] as [region]: the code is exchanged at the
  /// region that issued it. Resolves to [SignInSuccess] or [MfaRequired],
  /// like [signIn].
  Future<SignInResult> exchangeGoogleCode(String code, {String? region}) async {
    final host =
        region != null && region.isNotEmpty ? await hostOf(region) : null;
    return completeSignIn('client.oauth.token', {'code': code}, host: host);
  }

  /// New Google user ([GoogleRedirect.countryRequired] or
  /// [GoogleRedirect.profileRequired]): creates the account and signs in.
  /// [country] is needed unless the redirect carried one
  /// ([GoogleRedirect.country]); [profile] holds the required fields from
  /// [GoogleRedirect.fields] (and optional ones). Field errors
  /// (`missing_field`, `invalid_field`, `field_taken`) can be fixed and sent
  /// again with the same ticket. A malformed `phone` in [profile] throws
  /// `invalid_field` (status 0) before anything is sent.
  Future<SignInResult> completeGoogleSignUp({
    required String ticket,
    String? country,
    Map<String, Object?>? profile,
  }) async {
    final phone = profile?['phone'];
    if (phone is String &&
        phone.trim().isNotEmpty &&
        normalizePhone(phone) == null) {
      throw invalidPhoneError;
    }
    return completeSignIn('client.oauth.complete', {
      'ticket': ticket,
      if (country != null) 'country': country,
      if (profile != null) 'profile': profile,
    });
  }
}
