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

import 'dart:convert';
import 'dart:math';

import 'package:crypto/crypto.dart' as crypto;

import '../src/client.dart';
import '../src/errors.dart';
import '../src/models.dart';
import '../src/pkce.dart';
import '../src/validate.dart';

export '../src/pkce.dart' show createPkce;

/// How long the state and verifier of a started sign-in are kept after the last start.
const _pendingLife = Duration(minutes: 15);

extension _Pending on FoxLoginFrontend {
  ({String state, String? verifier, DateTime at})? get _pending {
    final kept = socialPending;
    return kept != null && now().difference(kept.at) < _pendingLife
        ? kept
        : null;
  }
}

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
  final status = q['fox_status'];
  if (status == 'email_code_required' || status == 'social_link_ready') {
    final region = q['fox_region'];
    return GoogleRedirect(
      status: status,
      ticket: q['fox_ticket'] ?? '',
      state: q['state'],
      region: region != null && region.isNotEmpty ? region : null,
    );
  }
  if (status == 'country_required') {
    return GoogleRedirect(
        status: status, ticket: q['fox_ticket'] ?? '', state: q['state']);
  }
  if (q['fox_status'] == 'profile_required') {
    return GoogleRedirect(
      status: status,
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

/// The nonce of one native sign-in. Give [hashed] to the provider (Sign in
/// with Apple's `nonce`, Credential Manager's `GetGoogleIdOption` nonce), so
/// it ends up in the ID token; send [raw] to
/// [FoxSocial.signInWithIdToken]. Fox Login checks that the token carries
/// the SHA-256 of [raw]. Make a new one for every sign-in; each works once.
class NativeNonce {
  final String raw;
  final String hashed;

  const NativeNonce(this.raw, this.hashed);

  /// A new random nonce (32 bytes, base64url) and its SHA-256.
  factory NativeNonce.create() {
    final random = Random.secure();
    final bytes = List<int>.generate(32, (_) => random.nextInt(256));
    final raw = base64Url.encode(bytes).replaceAll('=', '');
    return NativeNonce(raw, sha256Hex(raw));
  }

  /// SHA-256 of [value] in lowercase hex: what the provider must put in the
  /// token.
  static String sha256Hex(String value) =>
      crypto.sha256.convert(utf8.encode(value)).toString();

  @override
  String toString() => 'NativeNonce(hashed: $hashed)';
}

/// What [FoxSocial.signInWithIdToken] answers.
sealed class NativeSignInResult {
  const NativeSignInResult();
}

/// Signed in, or a second factor is needed: [result] as from any other
/// sign-in.
class NativeSignInCompleted extends NativeSignInResult {
  final SignInResult result;
  const NativeSignInCompleted(this.result);
}

/// A new user: ask for the country, then call
/// [FoxSocial.completeGoogleSignUp] with [ticket].
class NativeCountryRequired extends NativeSignInResult {
  final String ticket;
  const NativeCountryRequired(this.ticket);
}

/// The provider's verified email belongs to an existing account and nobody
/// is signed in. The person proves the account is theirs at [region]
/// (`POST /v1/client/oauth/link/start` and `/v1/client/oauth/link` with
/// [ticket]), or signs in the way they used before.
class NativeLinkRequired extends NativeSignInResult {
  final String ticket;
  final String? region;
  const NativeLinkRequired(this.ticket, this.region);
}

/// The provider did not verify the email: send a code with
/// [FoxSocial.startSocialEmailCode] ([ticket], [region]) and finish with
/// [FoxSocial.finishSocialEmailCode]. The ticket lives 15 minutes.
class NativeEmailCodeRequired extends NativeSignInResult {
  final String ticket;
  final String? region;
  const NativeEmailCodeRequired(this.ticket, this.region);
}

/// The providers [FoxSocial.signInWithIdToken] accepts.
const nativeProviders = ['google', 'apple'];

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
    String? codeChallenge,
  }) {
    return oauthSignInUrl(
        provider: 'google',
        redirectUri: redirectUri,
        state: state,
        country: country,
        codeChallenge: codeChallenge);
  }

  /// The URL that starts a social sign-in with [provider]: `google`,
  /// `microsoft`, `github` or `apple` (any other throws `invalid_provider`,
  /// status 0). The return is read like Google's: [handleRedirect] or
  /// [parseGoogleRedirect], then [exchangeGoogleCode] /
  /// [completeGoogleSignUp], which work for every provider.
  ///
  /// The URL always carries `state` and an S256 `code_challenge`: the SDK
  /// makes them (or uses your [state]) and keeps them 15 minutes in this
  /// client's memory for [handleRedirect]. A server that serves many visitors
  /// keeps its own per visitor: pass [state] and [codeChallenge]
  /// ([createPkce]) here, and both the state and the verifier on return.
  ///
  /// ```dart
  /// final url = fox.oauthSignInUrl(
  ///     provider: 'github', redirectUri: 'myapp://auth');
  /// ```
  String oauthSignInUrl({
    required String provider,
    required String redirectUri,
    String? state,
    String? country,
    String? codeChallenge,
  }) {
    if (!socialProviders.contains(provider)) {
      throw const FoxLoginException(
        status: 0,
        code: 'invalid_provider',
        message: 'Provider must be one of: google, microsoft, github, apple.',
        details: {'field': 'provider'},
      );
    }
    var sentState = state == null || state.isEmpty ? null : state;
    var challenge = codeChallenge;
    if (challenge == null) {
      // Reused while live: one URL per provider button keeps all of them valid.
      final kept = _pending;
      sentState ??= kept?.state ?? createPkce().verifier;
      final verifier = kept?.verifier ?? createPkce().verifier;
      socialPending = (state: sentState, verifier: verifier, at: now());
      challenge = pkceChallenge(verifier);
    } else if (sentState == null) {
      throw const FoxLoginException(
        status: 0,
        code: 'invalid_state',
        message: 'Pass state together with codeChallenge.',
      );
    }
    final query = <String, String>{
      'publishable_key': publishableKey,
      'redirect_uri': redirectUri,
      'state': sentState,
      'code_challenge': challenge,
      'code_challenge_method': 'S256',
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
  /// ([RedirectProfileRequired]); an unverified provider email needs a code
  /// ([RedirectEmailCodeRequired]); a social account link is ready to finish
  /// ([RedirectSocialLinkReady]). A `fox_error` throws a [FoxLoginException]
  /// with that code (`retryable` is false for `access_denied` and
  /// `email_not_verified`). Returns `null` when [url] is not a social
  /// sign-in return, also for a sign-in link (`fox_magic`): those are
  /// handled by `handleMagicLinkRedirect`
  /// (`package:foxlogin/frontend/magic_link.dart`), and
  /// `FoxLoginClient.handleRedirect` handles both. The return's `state` must
  /// equal [expectedState], or the one the SDK kept when it built the start
  /// URL; otherwise, or when there is neither, `invalid_state`.
  Future<FoxRedirectResult?> handleRedirect(Uri url,
      {String? expectedState, String? codeVerifier}) async {
    final magic = url.queryParameters['fox_magic'];
    if (magic != null && magic.isNotEmpty) return null;
    final expected = expectedState ?? _pending?.state;
    final r = parseGoogleRedirect(url, expectedState: expected);
    if (r == null) return null;
    final error = r.error;
    // A provider's own error is reported as it is; nothing else passes
    // without a state.
    // A ready account link needs the signed-in user who started it, so it may
    // also come back to a restarted app.
    if (error == null && expected == null && !r.socialLinkReady) {
      throw const FoxLoginException(
        status: 400,
        code: 'invalid_state',
        message: 'The sign-in did not start in this app. Start again.',
      );
    }
    if (error != null) {
      throw FoxLoginException(
        status: 400,
        code: error,
        message: 'The sign-in did not finish ($error).',
        retryable: error != 'access_denied' &&
            error != 'email_not_verified' &&
            error != 'social_account_in_use',
      );
    }
    if (r.emailCodeRequired) {
      return RedirectEmailCodeRequired(r.ticket ?? '', r.region);
    }
    if (r.socialLinkReady) {
      return RedirectSocialLinkReady(r.ticket ?? '', r.region);
    }
    if (r.profileRequired) {
      return RedirectProfileRequired(
          r.ticket ?? '', r.fields ?? const [], r.country);
    }
    if (r.countryRequired) return RedirectCountryRequired(r.ticket ?? '');
    final code = r.code;
    if (code == null || code.isEmpty) return null;
    return RedirectCompleted(await exchangeGoogleCode(code,
        region: r.region, codeVerifier: codeVerifier));
  }

  /// Exchanges the `fox_code` from the Google sign-in return for a session.
  /// Pass [GoogleRedirect.region] as [region]: the code is exchanged at the
  /// region that issued it. Resolves to [SignInSuccess] or [MfaRequired],
  /// like [signIn]. Sends [codeVerifier], or the one the SDK kept. It does not
  /// check `state`: compare it yourself, or use [handleRedirect].
  Future<SignInResult> exchangeGoogleCode(String code,
      {String? region, String? codeVerifier}) async {
    final verifier = codeVerifier ?? _pending?.verifier;
    final host =
        region != null && region.isNotEmpty ? await hostOf(region) : null;
    final result = await completeSignIn('client.oauth.token',
        {'code': code, if (verifier != null) 'code_verifier': verifier},
        host: host);
    if (codeVerifier == null) socialPending = null;
    return result;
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

  /// Signs in with an ID token the app got on the device, without a
  /// browser: Google's account sheet on Android (Credential Manager, e.g.
  /// through the `google_sign_in` or `credential_manager` packages) or Sign
  /// in with Apple on iPhone and Mac (`sign_in_with_apple`), each requested
  /// with [NativeNonce.hashed].
  ///
  /// [provider] is `google` or `apple`; [nonce] is [NativeNonce.raw].
  /// [country] creates a new user at once (else [NativeCountryRequired]);
  /// [profile] holds the application's user fields for a new user; [name]
  /// is the name Apple gave the app (the first time only). The application
  /// must list the app's client IDs (Google) or bundle IDs (Apple) in the
  /// dashboard, else `provider_not_configured`. A token that is not for this
  /// application, has expired or carries another nonce throws
  /// `invalid_id_token`; a nonce used before throws `nonce_used`. Another
  /// provider throws `invalid_provider` (status 0) before anything is sent.
  Future<NativeSignInResult> signInWithIdToken({
    required String provider,
    required String idToken,
    required String nonce,
    String? country,
    Map<String, Object?>? profile,
    String? name,
  }) async {
    if (!nativeProviders.contains(provider)) {
      throw const FoxLoginException(
        status: 0,
        code: 'invalid_provider',
        message: 'Native sign-in takes google or apple.',
        details: {'field': 'provider'},
      );
    }
    final phone = profile?['phone'];
    if (phone is String &&
        phone.trim().isNotEmpty &&
        normalizePhone(phone) == null) {
      throw invalidPhoneError;
    }
    final trimmed = name?.trim();
    final host = await entryHost();
    final json = await postOp<Map<String, dynamic>>(
      'client.oauth.native',
      {
        'provider': provider,
        'id_token': idToken,
        'nonce': nonce,
        if (country != null) 'country': country,
        if (profile != null) 'profile': profile,
        if (trimmed != null && trimmed.isNotEmpty) 'name': trimmed,
      },
      (json) => json as Map<String, dynamic>,
      host: host,
    );
    final ticket = json['ticket'];
    if (ticket is String) {
      if (json['status'] == 'country_required') {
        return NativeCountryRequired(ticket);
      }
      if (json['status'] == 'link_required') {
        return NativeLinkRequired(ticket, json['region'] as String?);
      }
      if (json['status'] == 'email_code_required') {
        return NativeEmailCodeRequired(ticket, json['region'] as String?);
      }
    }
    return NativeSignInCompleted(await finishSignInJson(json, host));
  }

  // ---- unverified provider email: prove it with an emailed code ----

  /// The provider did not verify the email ([RedirectEmailCodeRequired] or
  /// [NativeEmailCodeRequired]): emails a six-digit code (10 minutes, 5
  /// tries) to the provider's address. Pass the ticket's [region]. At most
  /// 3 codes per ticket, then `rate_limited` (429); a wrong or expired
  /// ticket throws `invalid_code`.
  Future<FoxSocialEmailCodeSent> startSocialEmailCode(
      {required String ticket, String? region}) async {
    final host =
        region != null && region.isNotEmpty ? await hostOf(region) : null;
    return postOp<FoxSocialEmailCodeSent>(
      'client.oauth.email_code.start',
      {'ticket': ticket},
      (json) => FoxSocialEmailCodeSent.fromJson(
          Map<String, dynamic>.from(json as Map)),
      host: host,
    );
  }

  /// Finishes [startSocialEmailCode] with the [code] the person got. Signs
  /// in ([NativeSignInCompleted]: [SignInSuccess] or [MfaRequired]); an
  /// existing account with that email gets the provider linked. A new user
  /// whose country is not known yet gets [NativeCountryRequired] (pass
  /// [country] to avoid it; finish with [completeGoogleSignUp]); an account
  /// in another region gets [NativeLinkRequired]. A wrong code, or a wrong
  /// or expired ticket, throws `invalid_code`.
  Future<NativeSignInResult> finishSocialEmailCode({
    required String ticket,
    required String code,
    String? country,
    String? region,
  }) async {
    final host = region != null && region.isNotEmpty
        ? await hostOf(region)
        : await entryHost();
    final json = await postOp<Map<String, dynamic>>(
      'client.oauth.email_code',
      {
        'ticket': ticket,
        'code': code,
        if (country != null) 'country': country,
      },
      (json) => Map<String, dynamic>.from(json as Map),
      host: host,
    );
    final next = json['ticket'];
    if (next is String) {
      if (json['status'] == 'country_required') {
        return NativeCountryRequired(next);
      }
      if (json['status'] == 'link_required') {
        return NativeLinkRequired(next, json['region'] as String?);
      }
    }
    return NativeSignInCompleted(await finishSignInJson(json, host));
  }

  // ---- social accounts of the signed-in user ----
  //
  // Linking and unlinking need a fresh proof: otherwise
  // `reauthentication_required` (403, `details['factors']`); step up
  // (`stepUp` / `stepUpWithPasskey`) and call again.

  /// The social accounts linked to the signed-in user.
  Future<List<FoxSocialAccount>> listSocialAccounts() {
    return authedOp<List<FoxSocialAccount>>(
      'client.social_accounts.list',
      null,
      (json) => ((json is Map ? json['data'] as List? : null) ?? const [])
          .map((a) =>
              FoxSocialAccount.fromJson(Map<String, dynamic>.from(a as Map)))
          .toList(),
    );
  }

  /// Starts linking a [provider] account to the signed-in user: send the
  /// browser to [FoxSocialLinkStart.url]. It comes back to [redirectUri]
  /// (one of the application's redirect URLs) with
  /// [RedirectSocialLinkReady]; finish with [finishSocialLink]. Throws
  /// `provider_disabled`, `provider_not_configured`, `apple_native_only`
  /// (use [linkSocialNative]) or `redirect_uri_not_allowed`.
  Future<FoxSocialLinkStart> startSocialLink({
    required String provider,
    required String redirectUri,
    String? state,
  }) async {
    // Kept so that handleRedirect accepts the return; a link has no verifier.
    final sentState =
        state == null || state.isEmpty ? createPkce().verifier : state;
    final start = await authedOp<FoxSocialLinkStart>(
      'client.social_accounts.start',
      {'redirect_uri': redirectUri, 'state': sentState},
      (json) =>
          FoxSocialLinkStart.fromJson(Map<String, dynamic>.from(json as Map)),
      params: {'provider': provider},
    );
    socialPending = (state: sentState, verifier: null, at: now());
    return start;
  }

  /// Finishes linking with the ticket of [RedirectSocialLinkReady], signed
  /// in as the user who started it (else `not_this_account`). Resolves to
  /// the linked account. The call goes to the signed-in account's region,
  /// which is the ticket's [region]. A provider account linked to another
  /// user throws `social_account_in_use`.
  Future<FoxSocialAccount> finishSocialLink(
      {required String ticket, String? region}) {
    return authedOp<FoxSocialAccount>(
      'client.social_accounts.finish',
      {'ticket': ticket},
      (json) =>
          FoxSocialAccount.fromJson(Map<String, dynamic>.from(json as Map)),
    );
  }

  /// Links a `google` or `apple` account to the signed-in user with an ID
  /// token got on the device (see [signInWithIdToken]; [nonce] is
  /// [NativeNonce.raw]). Throws `invalid_id_token`, `nonce_used` or
  /// `social_account_in_use`; another provider throws `invalid_provider`
  /// (status 0) before anything is sent.
  Future<FoxSocialAccount> linkSocialNative({
    required String provider,
    required String idToken,
    required String nonce,
  }) {
    if (!nativeProviders.contains(provider)) {
      throw const FoxLoginException(
        status: 0,
        code: 'invalid_provider',
        message: 'Native sign-in takes google or apple.',
        details: {'field': 'provider'},
      );
    }
    return authedOp<FoxSocialAccount>(
      'client.social_accounts.native',
      {'provider': provider, 'id_token': idToken, 'nonce': nonce},
      (json) =>
          FoxSocialAccount.fromJson(Map<String, dynamic>.from(json as Map)),
    );
  }

  /// Unlinks the signed-in user's [provider] account. Throws `not_found`
  /// when none is linked and `last_sign_in_method` when it is the account's
  /// only way to sign in.
  Future<void> unlinkSocialAccount({required String provider}) {
    return authedOp<void>('client.social_accounts.delete', null, (_) {},
        params: {'provider': provider});
  }
}
