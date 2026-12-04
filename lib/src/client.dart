import 'dart:async';
import 'dart:convert';

import 'package:http/http.dart' as http;

import 'errors.dart';
import 'models.dart';
import 'storage.dart';
import 'validate.dart';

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

class _StoredSession {
  /// Host of the user's region: refresh, sign-out and profile calls go
  /// there. `null` in sessions stored by older versions.
  final String? host;
  final FoxUser user;
  final String refreshToken;
  final String accessToken;
  final int expiresAtMillis;

  _StoredSession({
    this.host,
    required this.user,
    required this.refreshToken,
    required this.accessToken,
    required this.expiresAtMillis,
  });

  factory _StoredSession.fromJson(Map<String, dynamic> json) => _StoredSession(
        host: json['host'] as String?,
        user: FoxUser.fromJson(json['user'] as Map<String, dynamic>),
        refreshToken: json['refresh_token'] as String,
        accessToken: json['access_token'] as String,
        expiresAtMillis: json['expires_at'] as int,
      );

  Map<String, dynamic> toJson() => {
        if (host != null) 'host': host,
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
///   case MfaSetupRequired(mfaToken: final mfaToken):
///     await fox.setupTotp(mfaToken: mfaToken); // show the QR code
///     await fox.enableTotp(code: totpCode, mfaToken: mfaToken);
/// }
/// final token = await fox.getToken(); // send to your backend as Bearer
/// ```
///
/// Users are stored in their country's region; the client sends every call
/// to the right region host by itself.
class FoxLoginClient {
  /// The entry host, e.g. `https://eu.auth.foxlogin.app`.
  final String baseUrl;

  final String _publishableKey;
  final SessionStorage _storage;
  final http.Client _httpClient;
  final String _storageKey;

  final Map<String, String> _hostOverrides;

  _StoredSession? _session;
  late final Future<void> _loaded;
  Future<String?>? _refreshing;
  Future<FoxAppConfig>? _config;

  /// Email → host of its region (from sign-up or `locate`), so codes are
  /// checked where they were sent.
  final Map<String, String> _emailHosts = {};

  /// MFA token → host that issued it.
  final Map<String, String> _mfaHosts = {};

  final StreamController<AuthState> _changesController =
      StreamController<AuthState>.broadcast();

  /// Creates a client for the application behind [publishableKey].
  ///
  /// The entry region — and therefore [baseUrl] — is read from the key
  /// unless [baseUrl] overrides it (tests, self-hosting). [regionHosts]
  /// overrides region hosts, e.g.
  /// `{'EU': 'http://localhost:8081', 'TR': 'http://localhost:8082'}`.
  /// [storage] defaults to an in-memory [MemorySessionStorage]. [httpClient]
  /// is injectable for tests.
  FoxLoginClient({
    required String publishableKey,
    String? baseUrl,
    Map<String, String>? regionHosts,
    SessionStorage? storage,
    http.Client? httpClient,
  })  : _publishableKey = publishableKey,
        _hostOverrides = {
          for (final e in (regionHosts ?? const <String, String>{}).entries)
            e.key.toUpperCase(): _stripSlash(e.value),
        },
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

  static String _stripSlash(String host) => host.replaceAll(RegExp(r'/+$'), '');

  /// Host of a region: an override, the application's map, or
  /// `https://<region>.auth.foxlogin.app`.
  Future<String> _hostOf(String region) async {
    final r = region.toUpperCase();
    final override = _hostOverrides[r];
    if (override != null) return override;
    FoxAppConfig? cfg;
    try {
      cfg = await getAppConfig();
    } catch (_) {
      cfg = null;
    }
    final known = cfg?.regions?.hosts[r];
    return known != null
        ? _stripSlash(known)
        : 'https://${r.toLowerCase()}.auth.foxlogin.app';
  }

  /// Which region a [country]'s users are stored in, from the application's
  /// map (Türkiye → `TR`, every other country → `EU` when the map is not
  /// available).
  ///
  /// ```dart
  /// await fox.regionForCountry('tr'); // 'TR'
  /// await fox.regionForCountry('DE'); // 'EU'
  /// ```
  Future<String> regionForCountry(String country) async {
    FoxAppConfig? cfg;
    try {
      cfg = await getAppConfig();
    } catch (_) {
      cfg = null;
    }
    final c = country.trim().toUpperCase();
    return cfg?.regions?.countries[c] ??
        cfg?.regions?.defaultRegion ??
        (c == 'TR' ? 'TR' : 'EU');
  }

  /// The region host where this address signs in (asks Fox Login once per
  /// address and caches it). Fox Login answers without telling whether the
  /// address has an account.
  Future<String> _hostForEmail(String email) async {
    final k = email.trim().toLowerCase();
    final known = _emailHosts[k];
    if (known != null) return known;
    Map<String, dynamic> r;
    try {
      r = await _post<Map<String, dynamic>>(
        '/v1/client/locate',
        {'email': email},
        (json) => json as Map<String, dynamic>,
      );
    } on FoxLoginException catch (e) {
      if (e.code == 'rate_limited' || e.code == 'invalid_publishable_key') {
        rethrow;
      }
      return baseUrl; // older servers: single region
    } catch (_) {
      return baseUrl;
    }
    final region = (r['region'] as String? ?? '').toUpperCase();
    final answered = r['host'] as String?;
    final host = _hostOverrides[region] ??
        (answered != null ? _stripSlash(answered) : await _hostOf(region));
    _emailHosts[k] = host;
    return host;
  }

  /// The region host of the user with this phone number (SMS sign-in);
  /// asked once per number and cached, the entry host when the server can't
  /// tell.
  Future<String> _hostForPhone(String phone) async {
    final k = 'phone:${normalizePhone(phone) ?? phone.trim()}';
    final known = _emailHosts[k];
    if (known != null) return known;
    Map<String, dynamic> r;
    try {
      r = await _post<Map<String, dynamic>>(
        '/v1/client/locate',
        {'phone': phone},
        (json) => json as Map<String, dynamic>,
      );
    } on FoxLoginException catch (e) {
      if (e.code == 'rate_limited' || e.code == 'invalid_publishable_key') {
        rethrow;
      }
      return baseUrl;
    } catch (_) {
      return baseUrl;
    }
    final region = (r['region'] as String? ?? '').toUpperCase();
    final answered = r['host'] as String?;
    final host = _hostOverrides[region] ??
        (answered != null ? _stripSlash(answered) : await _hostOf(region));
    _emailHosts[k] = host;
    return host;
  }

  /// Host of the signed-in user's region (the entry host when signed out).
  Future<String> _sessionHost() async {
    final s = _session;
    if (s == null) return baseUrl;
    return s.host ?? await _hostOf(s.user.region);
  }

  Future<T> _post<T>(
    String path,
    Map<String, dynamic>? body,
    T Function(dynamic json) parse, {
    String? host,
  }) {
    return _send<T>(
      body == null ? 'GET' : 'POST',
      '${host ?? baseUrl}$path',
      {'x-fox-publishable-key': _publishableKey},
      body,
      parse,
    );
  }

  /// A call with the user's access token (`Authorization: Bearer …`).
  Future<T> _authorized<T>(
    String method,
    String path,
    String token,
    Map<String, dynamic>? body,
    T Function(dynamic json) parse,
  ) async {
    return _send<T>(
      method,
      '${await _sessionHost()}$path',
      {'authorization': 'Bearer $token'},
      body,
      parse,
    );
  }

  Future<T> _send<T>(
    String method,
    String url,
    Map<String, String> headers,
    Map<String, dynamic>? body,
    T Function(dynamic json) parse,
  ) async {
    http.Response res;
    try {
      final request = http.Request(method, Uri.parse(url))
        ..headers['accept'] = 'application/json'
        ..headers.addAll(headers);
      if (body != null) {
        request.headers['content-type'] = 'application/json';
        request.body = jsonEncode(body);
      }
      res = await http.Response.fromStream(await _httpClient.send(request));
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

  Future<void> _save(FoxUser user, FoxTokenPair tokens, {String? host}) async {
    _session = _StoredSession(
      host: host ?? _session?.host,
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
  /// should show (off / optional / required), and where users are stored.
  /// Fetched once and cached; a failed fetch is tried again next time.
  Future<FoxAppConfig> getAppConfig() {
    return _config ??= _post<FoxAppConfig>(
      '/v1/client/app',
      null,
      (json) => FoxAppConfig.fromJson(json as Map<String, dynamic>),
    ).catchError((Object e) {
      _config = null;
      throw e;
    });
  }

  /// The visitor's IP country and whether the application lets them sign up
  /// / sign in from there (dashboard: Login settings › General › only listed
  /// countries + IP check). Use it to explain before the form; the server
  /// enforces it anyway (`ip_country_not_allowed`, 403).
  ///
  /// ```dart
  /// final ip = await fox.checkIp();
  /// if (!ip.signUpAllowed) print('Sign-up is not available in your country.');
  /// ```
  Future<FoxIpCheck> checkIp() {
    return _post<FoxIpCheck>(
      '/v1/client/ip',
      null,
      (json) => FoxIpCheck.fromJson(json as Map<String, dynamic>),
    );
  }

  /// Is this username or phone number valid and still free in the
  /// application (all regions)? Use it while the user types in a sign-up or
  /// profile form. [field] is `username` or `phone`. Email addresses can't
  /// be checked (that would reveal which addresses have accounts).
  ///
  /// ```dart
  /// final r = await fox.checkAvailability(field: 'username', value: 'ece');
  /// if (!r.available) print('taken');
  /// ```
  Future<FoxAvailability> checkAvailability(
      {required String field, required String value}) {
    return _post<FoxAvailability>(
      '/v1/client/check',
      {'field': field, 'value': value},
      (json) => FoxAvailability.fromJson(json as Map<String, dynamic>),
    );
  }

  /// Always resolves to `verification_sent`, also when the address already
  /// has an account. [profile] holds the values of the application's user
  /// fields (see [getAppConfig]).
  ///
  /// The user is stored in [country]'s region, so the sign-up goes to that
  /// region's host. A malformed [email] (`invalid_email`) or `phone` profile
  /// value (`invalid_field`) throws a [FoxLoginException] with status `0`
  /// before anything is sent.
  Future<void> signUp({
    required String email,
    required String password,
    required String country,
    String? name,
    Map<String, Object?>? profile,
  }) async {
    if (!isValidEmail(email)) {
      throw const FoxLoginException(
        status: 0,
        code: 'invalid_email',
        message: 'Enter a valid email address.',
        details: {'field': 'email'},
      );
    }
    final phone = profile?['phone'];
    if (phone is String &&
        phone.trim().isNotEmpty &&
        normalizePhone(phone) == null) {
      throw _invalidPhone;
    }
    final body = {
      'email': email,
      'password': password,
      'country': country,
      if (name != null) 'name': name,
      if (profile != null) 'profile': profile,
    };
    var host = await _hostOf(await regionForCountry(country));
    try {
      await _post<void>('/v1/client/sign_up', body, (_) {}, host: host);
    } on FoxLoginException catch (e) {
      final answered = e.details['host'];
      if (e.code != 'wrong_region' || answered is! String) rethrow;
      final region = (e.details['region'] ?? '').toString().toUpperCase();
      host = _hostOverrides[region] ?? _stripSlash(answered);
      await _post<void>('/v1/client/sign_up', body, (_) {}, host: host);
    }
    _emailHosts[email.trim().toLowerCase()] = host;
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
  /// Pass [GoogleRedirect.region] as [region]: the code is exchanged at the
  /// region that issued it. Resolves to [SignInSuccess] or [MfaRequired],
  /// like [signIn].
  Future<SignInResult> exchangeGoogleCode(String code, {String? region}) async {
    final host =
        region != null && region.isNotEmpty ? await _hostOf(region) : baseUrl;
    return _completeSignIn('/v1/client/oauth/token', {'code': code},
        host: host);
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
      throw _invalidPhone;
    }
    return _completeSignIn('/v1/client/oauth/complete', {
      'ticket': ticket,
      if (country != null) 'country': country,
      if (profile != null) 'profile': profile,
    });
  }

  static const _invalidPhone = FoxLoginException(
    status: 0,
    code: 'invalid_field',
    message: 'phone: an international number such as +905321234567.',
    details: {'field': 'phone'},
  );

  /// Posts to a sign-in-shaped endpoint and either stores the resulting
  /// session ([SignInSuccess]) or, when the account has two-factor
  /// authentication on, returns the MFA token without storing anything
  /// ([MfaRequired]).
  Future<SignInResult> _completeSignIn(String path, Map<String, dynamic>? body,
      {String? host}) async {
    final used = host ?? baseUrl;
    final json = await _post<Map<String, dynamic>>(
      path,
      body,
      (json) => json as Map<String, dynamic>,
      host: used,
    );
    final status = json['status'];
    if (status == 'mfa_required' || status == 'mfa_setup_required') {
      final token = json['mfa_token'] as String;
      _mfaHosts[token] = used;
      return status == 'mfa_required'
          ? MfaRequired(token)
          : MfaSetupRequired(token);
    }
    final session = FoxSession.fromJson(json);
    // The session belongs to the user's region (a Google sign-up may be
    // created elsewhere).
    final sessionHost = session.user.region.isNotEmpty
        ? await _hostOf(session.user.region)
        : used;
    await _save(session.user, session.tokens, host: sessionHost);
    return SignInSuccess(session.user);
  }

  /// Confirms the verification code sent by [signUp]. Resolves to
  /// [SignInSuccess] (the session is stored) or, when the account has
  /// two-factor authentication on, [MfaRequired] — finish with [verifyMfa].
  Future<SignInResult> verifySignUp(
      {required String email, required String code}) async {
    return _completeSignIn(
        '/v1/client/sign_up/verify', {'email': email, 'code': code},
        host: await _hostForEmail(email));
  }

  /// Authenticates a user. Resolves to [SignInSuccess] (the session is
  /// stored) or, when the account has two-factor authentication on,
  /// [MfaRequired] — finish with [verifyMfa].
  Future<SignInResult> signIn(
      {required String email, required String password}) async {
    return _completeSignIn(
        '/v1/client/sign_in', {'email': email, 'password': password},
        host: await _hostForEmail(email));
  }

  /// Finishes a sign-in that returned [MfaRequired]: a 6-digit TOTP code or
  /// a recovery code. Stores the new session and returns the signed-in
  /// user.
  Future<FoxUser> verifyMfa(
      {required String mfaToken, required String code}) async {
    final host = _mfaHosts[mfaToken] ?? baseUrl;
    final session = await _post<FoxSession>(
      '/v1/client/sign_in/mfa',
      {'mfa_token': mfaToken, 'code': code},
      (json) => FoxSession.fromJson(json as Map<String, dynamic>),
      host: host,
    );
    _mfaHosts.remove(mfaToken);
    await _save(session.user, session.tokens, host: host);
    return session.user;
  }

  /// Starts two-factor setup: returns the secret and an `otpauth://` URL to
  /// show as a QR code. For the signed-in user, or with [mfaToken] from
  /// [MfaSetupRequired] during a sign-in in an application that requires
  /// 2FA. Not active until [enableTotp].
  Future<FoxTotpSetup> setupTotp({String? mfaToken}) {
    return _mfaCall<FoxTotpSetup>(
      '/v1/client/mfa/totp/setup',
      {},
      (json) => FoxTotpSetup.fromJson(json as Map<String, dynamic>),
      mfaToken: mfaToken,
    );
  }

  /// Turns 2FA on with the first [code] from the authenticator app. Returns
  /// the one-time recovery codes (empty when the application turned them
  /// off) — show them once. With [mfaToken] the waiting sign-in finishes
  /// too: the session is stored and [FoxTotpEnabled.user] is the signed-in
  /// user.
  Future<FoxTotpEnabled> enableTotp(
      {required String code, String? mfaToken}) async {
    final json = await _mfaCall<Map<String, dynamic>>(
      '/v1/client/mfa/totp/enable',
      {'code': code},
      (json) => json is Map ? Map<String, dynamic>.from(json) : {},
      mfaToken: mfaToken,
    );
    final codes =
        ((json['recovery_codes'] as List?) ?? const []).cast<String>().toList();
    FoxUser? user;
    if (mfaToken != null &&
        json['user'] is Map &&
        json['access_token'] != null) {
      final host = _mfaHosts.remove(mfaToken) ?? baseUrl;
      final session = FoxSession.fromJson(json);
      await _save(session.user, session.tokens, host: host);
      user = session.user;
    }
    return FoxTotpEnabled(recoveryCodes: codes, user: user);
  }

  /// Turns 2FA off for the signed-in user; needs a current [code] (or a
  /// recovery code).
  Future<void> disableTotp({required String code}) {
    return _mfaCall<void>(
        '/v1/client/mfa/totp/disable', {'code': code}, (_) {});
  }

  /// A 2FA call with the access token, or (during a sign-in) with the setup
  /// [mfaToken] in the body, sent to the host that issued it.
  Future<T> _mfaCall<T>(
    String path,
    Map<String, dynamic> body,
    T Function(dynamic json) parse, {
    String? mfaToken,
  }) async {
    if (mfaToken != null) {
      return _post<T>(path, {...body, 'mfa_token': mfaToken}, parse,
          host: _mfaHosts[mfaToken] ?? baseUrl);
    }
    final token = await _requireToken();
    return _send<T>(
      'POST',
      '${await _sessionHost()}$path',
      {
        'x-fox-publishable-key': _publishableKey,
        'authorization': 'Bearer $token',
      },
      body,
      parse,
    );
  }

  /// SMS sign-in, step 1: sends a 6-digit code to the user with this
  /// [phone] number (international format, e.g. `+905321234567`). Always
  /// resolves, also when no account has the number. Needs SMS sign-in
  /// turned on for the application. A malformed number throws
  /// `invalid_field` (status 0) before anything is sent.
  Future<void> sendSmsCode({required String phone}) async {
    final normalized = normalizePhone(phone);
    if (normalized == null) throw _invalidPhone;
    await _post<void>(
      '/v1/client/sign_in/sms',
      {'phone': normalized},
      (_) {},
      host: await _hostForPhone(normalized),
    );
  }

  /// SMS sign-in, step 2: the [code] from the SMS signs the user in.
  /// Resolves to [SignInSuccess], [MfaRequired] or [MfaSetupRequired], like
  /// [signIn].
  Future<SignInResult> signInWithSms(
      {required String phone, required String code}) async {
    final normalized = normalizePhone(phone) ?? phone;
    return _completeSignIn(
        '/v1/client/sign_in/sms/verify', {'phone': normalized, 'code': code},
        host: await _hostForPhone(normalized));
  }

  /// Emails a one-time sign-in code. Always resolves, also when the address
  /// has no account.
  Future<void> sendSignInCode({required String email}) async {
    await _post<void>(
      '/v1/client/sign_in/email_code',
      {'email': email},
      (_) {},
      host: await _hostForEmail(email),
    );
  }

  /// Signs in with the code emailed by [sendSignInCode] (passwordless).
  /// Resolves to [SignInSuccess] or [MfaRequired], like [signIn].
  Future<SignInResult> signInWithCode(
      {required String email, required String code}) async {
    return _completeSignIn(
        '/v1/client/sign_in/email_code/verify', {'email': email, 'code': code},
        host: await _hostForEmail(email));
  }

  /// Emails a password reset code. Always resolves, also when the address
  /// has no account.
  Future<void> startPasswordReset({required String email}) async {
    await _post<void>(
      '/v1/client/password_reset',
      {'email': email},
      (_) {},
      host: await _hostForEmail(email),
    );
  }

  /// Sets a new password with the code emailed by [startPasswordReset],
  /// ends all other sessions and signs in. Resolves to [SignInSuccess] or
  /// [MfaRequired], like [signIn].
  Future<SignInResult> confirmPasswordReset(
      {required String email,
      required String code,
      required String password}) async {
    return _completeSignIn('/v1/client/password_reset/confirm',
        {'email': email, 'code': code, 'password': password},
        host: await _hostForEmail(email));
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
        host: await _sessionHost(),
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

  /// The signed-in user, fresh from the server, with their profile. Throws
  /// a [FoxLoginException] (`signed_out`, status 401) when nobody is signed
  /// in.
  ///
  /// ```dart
  /// final me = await fox.getProfile();
  /// print(me.profile?['username']);
  /// ```
  Future<FoxUser> getProfile() async {
    final token = await _requireToken();
    final user = await _authorized<FoxUser>('GET', '/v1/client/profile', token,
        null, (json) => FoxUser.fromJson(json as Map<String, dynamic>));
    await _updateStoredUser(user);
    return user;
  }

  /// The signed-in user changes their own details: [name] and the
  /// application's user fields marked "user can edit" in [profile]. An empty
  /// string (or `null` inside [profile]) removes a value unless the field is
  /// required; a parameter left out is not changed. Updates [user] and
  /// fires [changes].
  ///
  /// Errors: `signed_out` (401), `field_not_editable`, `missing_field`,
  /// `invalid_field` (400) and `field_taken` (409), with
  /// `details['field']`.
  ///
  /// ```dart
  /// await fox.updateProfile(name: 'Ece', profile: {'username': 'ece'});
  /// ```
  Future<FoxUser> updateProfile(
      {String? name, Map<String, Object?>? profile}) async {
    final token = await _requireToken();
    final user = await _authorized<FoxUser>(
      'PATCH',
      '/v1/client/profile',
      token,
      {
        if (name != null) 'name': name,
        if (profile != null) 'profile': profile,
      },
      (json) => FoxUser.fromJson(json as Map<String, dynamic>),
    );
    await _updateStoredUser(user);
    return user;
  }

  Future<String> _requireToken() async {
    final token = await getToken();
    if (token == null) {
      throw const FoxLoginException(
        status: 401,
        code: 'signed_out',
        message: 'Sign in first.',
      );
    }
    return token;
  }

  Future<void> _updateStoredUser(FoxUser user) async {
    final s = _session;
    if (s == null) return;
    _session = _StoredSession(
      host: s.host,
      user: user,
      refreshToken: s.refreshToken,
      accessToken: s.accessToken,
      expiresAtMillis: s.expiresAtMillis,
    );
    await _storage.set(_storageKey, jsonEncode(_session!.toJson()));
    _emit();
  }

  /// Ends the session on the server and locally.
  Future<void> signOut() async {
    await _loaded;
    final session = _session;
    final host = await _sessionHost();
    await _clear();
    if (session != null) {
      try {
        await _post<void>(
          '/v1/client/sign_out',
          {'refresh_token': session.refreshToken},
          (_) {},
          host: host,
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
