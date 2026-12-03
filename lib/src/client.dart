import 'dart:async';
import 'dart:convert';

import 'package:http/http.dart' as http;

import 'errors.dart';
import 'models.dart';
import 'storage.dart';

final _pkRegionPattern = RegExp(r'^pk_(?:live|test)_([a-z]{2})_');

/// Reads the region out of a publishable key, e.g. `pk_live_eu_…` → `eu`.
///
/// Throws a [FoxLoginException] (`invalid_publishable_key`) when [key] does
/// not match the `pk_<live|test>_<region>_…` shape.
String regionFromPublishableKey(String key) {
  final match = _pkRegionPattern.firstMatch(key);
  final region = match?.group(1);
  if (region == null) {
    throw const FoxLoginException(
      status: 0,
      code: 'invalid_publishable_key',
      message: 'The publishable key must look like pk_live_<region>_…',
    );
  }
  return region;
}

/// Reads the URL Google sign-in returned to. Returns `null` when [url] is
/// not a Fox Login return (no `fox_code`, `fox_status` or `fox_error`).
///
/// When you passed a `state` to [FoxLoginClient.googleSignInUrl], pass the
/// same value as [expectedState]: a different `state` throws a
/// [FoxLoginException] with code `invalid_state`.
GoogleRedirect? parseGoogleRedirect(Uri url, {String? expectedState}) {
  final q = url.queryParameters;
  if (!q.containsKey('fox_code') &&
      !q.containsKey('fox_status') &&
      !q.containsKey('fox_error')) {
    return null;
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
  return GoogleRedirect(code: q['fox_code'], state: q['state']);
}

class _StoredSession {
  final FoxUser user;
  final String refreshToken;
  final String accessToken;
  final int expiresAtMillis;

  _StoredSession({
    required this.user,
    required this.refreshToken,
    required this.accessToken,
    required this.expiresAtMillis,
  });

  factory _StoredSession.fromJson(Map<String, dynamic> json) => _StoredSession(
        user: FoxUser.fromJson(json['user'] as Map<String, dynamic>),
        refreshToken: json['refresh_token'] as String,
        accessToken: json['access_token'] as String,
        expiresAtMillis: json['expires_at'] as int,
      );

  Map<String, dynamic> toJson() => {
        'user': user.toJson(),
        'refresh_token': refreshToken,
        'access_token': accessToken,
        'expires_at': expiresAtMillis,
      };
}

/// End-user client for Fox Login: sign-up, sign-in and sessions.
///
/// One instance per application:
///
/// ```dart
/// final fox = FoxLoginClient(publishableKey: 'pk_live_eu_...');
/// await fox.signUp(email: email, password: password, country: 'TR');
/// switch (await fox.verifySignUp(email: email, code: code)) {
///   case SignInSuccess(user: final user):
///     print('signed in as ${user.email}');
///   case MfaRequired(mfaToken: final mfaToken):
///     await fox.verifyMfa(mfaToken: mfaToken, code: totpCode);
/// }
/// final token = await fox.getToken(); // send to your backend as Bearer
/// ```
class FoxLoginClient {
  /// The resolved host, e.g. `https://eu.auth.foxlogin.app`.
  final String baseUrl;

  final String _publishableKey;
  final SessionStorage _storage;
  final http.Client _httpClient;
  final String _storageKey;

  _StoredSession? _session;
  late final Future<void> _loaded;
  Future<String?>? _refreshing;

  final StreamController<AuthState> _changesController =
      StreamController<AuthState>.broadcast();

  /// Creates a client for the application behind [publishableKey].
  ///
  /// The region — and therefore [baseUrl] — is read from the key unless
  /// [baseUrl] overrides it (tests, self-hosting). [storage] defaults to an
  /// in-memory [MemorySessionStorage]. [httpClient] is injectable for tests.
  FoxLoginClient({
    required String publishableKey,
    String? baseUrl,
    SessionStorage? storage,
    http.Client? httpClient,
  })  : _publishableKey = publishableKey,
        baseUrl = (baseUrl ??
                'https://${regionFromPublishableKey(publishableKey)}.auth.foxlogin.app')
            .replaceAll(RegExp(r'/+$'), ''),
        _storage = storage ?? MemorySessionStorage(),
        _httpClient = httpClient ?? http.Client(),
        _storageKey =
            'foxlogin:${publishableKey.substring(0, publishableKey.length < 24 ? publishableKey.length : 24)}' {
    _loaded = _load();
  }

  Future<void> _load() async {
    final raw = await _storage.get(_storageKey);
    if (raw == null) return;
    try {
      _session =
          _StoredSession.fromJson(jsonDecode(raw) as Map<String, dynamic>);
    } catch (_) {
      await _storage.remove(_storageKey);
    }
  }

  Future<T> _post<T>(
    String path,
    Map<String, dynamic>? body,
    T Function(dynamic json) parse,
  ) async {
    http.Response res;
    try {
      final url = Uri.parse('$baseUrl$path');
      res = body == null
          ? await _httpClient.get(url, headers: {
              'accept': 'application/json',
              'x-fox-publishable-key': _publishableKey,
            })
          : await _httpClient.post(
              url,
              headers: {
                'accept': 'application/json',
                'content-type': 'application/json',
                'x-fox-publishable-key': _publishableKey,
              },
              body: jsonEncode(body),
            );
    } catch (cause) {
      throw FoxLoginException(
        status: 0,
        code: 'network_error',
        message: 'Could not reach Fox Login: $cause',
        retryable: true,
      );
    }
    if (res.statusCode == 204) {
      return parse(null);
    }
    dynamic decoded;
    try {
      decoded = res.body.isEmpty ? null : jsonDecode(res.body);
    } catch (_) {
      decoded = null;
    }
    if (res.statusCode < 200 || res.statusCode >= 300) {
      final error = (decoded is Map && decoded['error'] is Map)
          ? decoded['error'] as Map
          : const {};
      final retryAfterHeader = res.headers['retry-after'];
      throw FoxLoginException(
        status: res.statusCode,
        code: error['code'] is String ? error['code'] as String : 'http_error',
        message: error['message'] is String
            ? error['message'] as String
            : 'HTTP ${res.statusCode}',
        retryable: (error['retryable'] == true) ||
            res.statusCode == 429 ||
            res.statusCode >= 500,
        retryAfter:
            retryAfterHeader != null ? int.tryParse(retryAfterHeader) : null,
        region: error['region'] is String ? error['region'] as String : null,
        details: error['details'] is Map
            ? Map<String, dynamic>.from(error['details'] as Map)
            : const {},
      );
    }
    return parse(decoded);
  }

  Future<void> _save(FoxUser user, FoxTokenPair tokens) async {
    _session = _StoredSession(
      user: user,
      refreshToken: tokens.refreshToken,
      accessToken: tokens.accessToken,
      expiresAtMillis:
          DateTime.now().millisecondsSinceEpoch + tokens.expiresIn * 1000,
    );
    await _storage.set(_storageKey, jsonEncode(_session!.toJson()));
    _emit();
  }

  Future<void> _clear() async {
    final had = _session != null;
    _session = null;
    await _storage.remove(_storageKey);
    if (had) _emit();
  }

  void _emit() {
    if (!_changesController.isClosed) {
      _changesController.add(state);
    }
  }

  /// The current signed-in/signed-out state.
  AuthState get state =>
      _session != null ? SignedIn(_session!.user) : const SignedOut();

  /// The signed-in user, or `null`. Await [ready] first after process start.
  FoxUser? get user => _session?.user;

  /// Fired on sign-in, refresh and sign-out.
  Stream<AuthState> get changes => _changesController.stream;

  /// Resolves once the stored session has been read.
  Future<void> ready() => _loaded;

  /// The application's public configuration: name, region, which sign-in
  /// methods are on, the providers and the user fields the sign-up form
  /// should show (off / optional / required).
  Future<FoxAppConfig> getAppConfig() => _post<FoxAppConfig>(
        '/v1/client/app',
        null,
        (json) => FoxAppConfig.fromJson(json as Map<String, dynamic>),
      );

  /// Always resolves to `verification_sent`, also when the address already
  /// has an account. [profile] holds the values of the application's user
  /// fields (see [getAppConfig]).
  Future<void> signUp({
    required String email,
    required String password,
    required String country,
    String? name,
    Map<String, Object?>? profile,
  }) async {
    await _post<void>(
      '/v1/client/sign_up',
      {
        'email': email,
        'password': password,
        'country': country,
        if (name != null) 'name': name,
        if (profile != null) 'profile': profile,
      },
      (_) {},
    );
  }

  /// The URL that starts Google sign-in; open it in a browser (for example
  /// with `flutter_web_auth_2`). [redirectUri] must be one of the
  /// application's redirect URLs. Fox Login picks the Google app itself (its
  /// own, or the application's own when set up in the dashboard), so the URL
  /// is the same in both modes. Read the return with [parseGoogleRedirect].
  String googleSignInUrl({
    required String redirectUri,
    String? state,
    String? country,
  }) {
    final query = <String, String>{
      'publishable_key': _publishableKey,
      'redirect_uri': redirectUri,
      if (state != null && state.isNotEmpty) 'state': state,
      if (country != null && country.isNotEmpty) 'country': country,
    };
    return Uri.parse('$baseUrl/v1/oauth/google/start')
        .replace(queryParameters: query)
        .toString();
  }

  /// Exchanges the `fox_code` from the Google sign-in return for a session.
  /// Resolves to [SignInSuccess] or [MfaRequired], like [signIn].
  Future<SignInResult> exchangeGoogleCode(String code) =>
      _completeSignIn('/v1/client/oauth/token', {'code': code});

  /// New Google user ([GoogleRedirect.countryRequired]): creates the
  /// account in the chosen [country] and signs in.
  Future<SignInResult> completeGoogleSignUp(
          {required String ticket, required String country}) =>
      _completeSignIn(
          '/v1/client/oauth/complete', {'ticket': ticket, 'country': country});

  /// Posts to a sign-in-shaped endpoint and either stores the resulting
  /// session ([SignInSuccess]) or, when the account has two-factor
  /// authentication on, returns the MFA token without storing anything
  /// ([MfaRequired]).
  Future<SignInResult> _completeSignIn(
      String path, Map<String, dynamic>? body) async {
    final json = await _post<Map<String, dynamic>>(
      path,
      body,
      (json) => json as Map<String, dynamic>,
    );
    if (json['status'] == 'mfa_required') {
      return MfaRequired(json['mfa_token'] as String);
    }
    final session = FoxSession.fromJson(json);
    await _save(session.user, session.tokens);
    return SignInSuccess(session.user);
  }

  /// Confirms the verification code sent by [signUp]. Resolves to
  /// [SignInSuccess] (the session is stored) or, when the account has
  /// two-factor authentication on, [MfaRequired] — finish with [verifyMfa].
  Future<SignInResult> verifySignUp(
      {required String email, required String code}) {
    return _completeSignIn(
        '/v1/client/sign_up/verify', {'email': email, 'code': code});
  }

  /// Authenticates a user. Resolves to [SignInSuccess] (the session is
  /// stored) or, when the account has two-factor authentication on,
  /// [MfaRequired] — finish with [verifyMfa].
  Future<SignInResult> signIn(
      {required String email, required String password}) {
    return _completeSignIn(
        '/v1/client/sign_in', {'email': email, 'password': password});
  }

  /// Finishes a sign-in that returned [MfaRequired]: a 6-digit TOTP code or
  /// a recovery code. Stores the new session and returns the signed-in
  /// user.
  Future<FoxUser> verifyMfa(
      {required String mfaToken, required String code}) async {
    final session = await _post<FoxSession>(
      '/v1/client/sign_in/mfa',
      {'mfa_token': mfaToken, 'code': code},
      (json) => FoxSession.fromJson(json as Map<String, dynamic>),
    );
    await _save(session.user, session.tokens);
    return session.user;
  }

  /// Emails a one-time sign-in code. Always resolves, also when the address
  /// has no account.
  Future<void> sendSignInCode({required String email}) async {
    await _post<void>(
      '/v1/client/sign_in/email_code',
      {'email': email},
      (_) {},
    );
  }

  /// Signs in with the code emailed by [sendSignInCode] (passwordless).
  /// Resolves to [SignInSuccess] or [MfaRequired], like [signIn].
  Future<SignInResult> signInWithCode(
      {required String email, required String code}) {
    return _completeSignIn(
        '/v1/client/sign_in/email_code/verify', {'email': email, 'code': code});
  }

  /// Emails a password reset code. Always resolves, also when the address
  /// has no account.
  Future<void> startPasswordReset({required String email}) async {
    await _post<void>(
      '/v1/client/password_reset',
      {'email': email},
      (_) {},
    );
  }

  /// Sets a new password with the code emailed by [startPasswordReset],
  /// ends all other sessions and signs in. Resolves to [SignInSuccess] or
  /// [MfaRequired], like [signIn].
  Future<SignInResult> confirmPasswordReset(
      {required String email, required String code, required String password}) {
    return _completeSignIn('/v1/client/password_reset/confirm',
        {'email': email, 'code': code, 'password': password});
  }

  /// A valid access token, refreshed first when it expires within 60
  /// seconds; `null` when signed out. Concurrent calls share one refresh
  /// (refresh tokens rotate, so two parallel refreshes would end the
  /// session).
  Future<String?> getToken() async {
    await _loaded;
    final session = _session;
    if (session == null) return null;
    final remainingMillis =
        session.expiresAtMillis - DateTime.now().millisecondsSinceEpoch;
    if (remainingMillis > 60000) return session.accessToken;
    return refresh();
  }

  /// Forces a refresh. Signs out on an invalid refresh token.
  Future<String?> refresh() {
    return _refreshing ??= _doRefresh().whenComplete(() {
      _refreshing = null;
    });
  }

  Future<String?> _doRefresh() async {
    await _loaded;
    final session = _session;
    if (session == null) return null;
    try {
      final tokens = await _post<FoxTokenPair>(
        '/v1/client/token',
        {'refresh_token': session.refreshToken},
        (json) => FoxTokenPair.fromJson(json as Map<String, dynamic>),
      );
      await _save(session.user, tokens);
      return tokens.accessToken;
    } on FoxLoginException catch (e) {
      if (e.status == 401) {
        await _clear();
        return null;
      }
      rethrow;
    }
  }

  /// Ends the session on the server and locally.
  Future<void> signOut() async {
    await _loaded;
    final session = _session;
    await _clear();
    if (session != null) {
      try {
        await _post<void>(
          '/v1/client/sign_out',
          {'refresh_token': session.refreshToken},
          (_) {},
        );
      } catch (_) {
        // Already signed out locally; the server session expires on its own.
      }
    }
  }

  /// Releases the underlying HTTP client and closes [changes].
  void close() {
    _httpClient.close();
    unawaited(_changesController.close());
  }
}
