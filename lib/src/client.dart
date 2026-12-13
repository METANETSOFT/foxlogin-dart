import 'dart:async';
import 'dart:convert';
import 'dart:math';

import 'package:crypto/crypto.dart' as crypto;
import 'package:http/http.dart' as http;

import 'discovery.dart';
import 'env.dart';
import 'errors.dart';
import 'models.dart';
import 'storage.dart';
import 'validate.dart';

final _pkRegionPattern = RegExp(r'^pk_(?:live|test)_([a-z]{2})_');
final _tokenRegionPattern = RegExp(r'^(prt|fit)_([a-z]{2})_');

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

/// Reads the URL a social sign-in (or an emailed sign-in link) returned to.
/// Returns `null` when [url] is not a Fox Login return (no `fox_code`,
/// `fox_status`, `fox_error` or `fox_magic`).
///
/// When you passed a `state` to [FoxLoginClient.oauthSignInUrl], pass the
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

class _StoredSession {
  /// A host a region named for this account with `409 wrong_region`
  /// ([hostRegion] is set then). Without [hostRegion] it is the host the
  /// sign-in went to, kept by older versions and not used: calls after
  /// sign-in go to the host of the account's region.
  final String? host;
  final String? hostRegion;
  final FoxUser user;
  final String refreshToken;
  final String accessToken;
  final int expiresAtMillis;

  /// The session id (`ses_…`), for the hosted sign-out page. `null` in
  /// sessions stored by older versions.
  final String? sessionId;

  _StoredSession({
    this.host,
    this.hostRegion,
    required this.user,
    required this.refreshToken,
    required this.accessToken,
    required this.expiresAtMillis,
    this.sessionId,
  });

  factory _StoredSession.fromJson(Map<String, dynamic> json) => _StoredSession(
        host: json['host'] as String?,
        hostRegion: json['host_region'] as String?,
        user: FoxUser.fromJson(json['user'] as Map<String, dynamic>),
        refreshToken: json['refresh_token'] as String,
        accessToken: json['access_token'] as String,
        expiresAtMillis: json['expires_at'] as int,
        sessionId: json['session_id'] as String?,
      );

  Map<String, dynamic> toJson() => {
        if (host != null) 'host': host,
        if (hostRegion != null) 'host_region': hostRegion,
        'user': user.toJson(),
        'refresh_token': refreshToken,
        'access_token': accessToken,
        'expires_at': expiresAtMillis,
        if (sessionId != null) 'session_id': sessionId,
      };

  _StoredSession copyWith({
    FoxUser? user,
    String? accessToken,
    int? expiresAtMillis,
    String? sessionId,
    String? host,
    String? hostRegion,
  }) =>
      _StoredSession(
        host: host ?? this.host,
        hostRegion: hostRegion ?? this.hostRegion,
        user: user ?? this.user,
        refreshToken: refreshToken,
        accessToken: accessToken ?? this.accessToken,
        expiresAtMillis: expiresAtMillis ?? this.expiresAtMillis,
        sessionId: sessionId ?? this.sessionId,
      );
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
  /// The entry host this client was created with: the [baseUrl] you
  /// passed, or `https://<region of the key>.auth.foxlogin.app`. The
  /// discovery document is read from this host; without an override, calls
  /// go to the host the document names for the key's region.
  final String baseUrl;

  /// Whether [baseUrl] was passed (it then wins over the document).
  final bool _explicitBaseUrl;

  late final FoxDiscovery _discovery;

  final String _publishableKey;
  final SessionStorage _storage;
  final http.Client _httpClient;
  final String _storageKey;

  final Map<String, String> _hostOverrides;

  /// The region of the publishable key (`EU` for `pk_live_eu_…`).
  final String _entryRegion;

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
  ///
  /// Hosts and paths come from the deployment's discovery document
  /// (`/.well-known/foxlogin-configuration`), read from [discoveryUrl]
  /// (default: [baseUrl] + that path) on first use and cached (also in
  /// [storage]). A document may only name `https` hosts under
  /// `foxlogin.app`, the hosts of [baseUrl], [discoveryUrl] and
  /// [regionHosts], and the entries of [allowedHosts] (`host` or
  /// `scheme://host`; `http` only for `localhost` and `127.0.0.1`).
  /// [clock] replaces the system clock in tests.
  ///
  /// Without [baseUrl] and [discoveryUrl], the `FOXLOGIN_BASE_URL`
  /// environment variable (the deployment root, e.g.
  /// `https://api-staging.foxlogin.app`; read where `dart:io` exists, not on
  /// the web) names where the document is read; region hosts then come from
  /// the document, and its host is trusted. Explicit options win.
  FoxLoginClient({
    required String publishableKey,
    String? baseUrl,
    Map<String, String>? regionHosts,
    SessionStorage? storage,
    http.Client? httpClient,
    String? discoveryUrl,
    List<String> allowedHosts = const [],
    DateTime Function()? clock,
  })  : _publishableKey = publishableKey,
        _explicitBaseUrl = baseUrl != null,
        _entryRegion = (RegExp(r'^pk_(?:live|test)_([a-z]{2})_')
                    .firstMatch(publishableKey)
                    ?.group(1) ??
                '')
            .toUpperCase(),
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
    // FOXLOGIN_BASE_URL is the deployment root where the document is read;
    // region hosts then come from the document. Explicit options win.
    final env =
        baseUrl == null && discoveryUrl == null ? foxLoginEnvBaseUrl() : null;
    _discovery = FoxDiscovery(
      url: _documentUrl(discoveryUrl ?? env ?? this.baseUrl),
      httpClient: _httpClient,
      storage: _storage,
      clock: clock,
      policy: FoxHostPolicy([
        ...allowedHosts,
        if (baseUrl != null) baseUrl,
        if (discoveryUrl != null) discoveryUrl,
        if (env != null) env,
        ..._hostOverrides.values,
      ]),
    );
    _loaded = _load();
  }

  static String _documentUrl(String url) {
    final u = _stripSlash(url);
    return u.endsWith(discoveryPath) ? u : '$u$discoveryPath';
  }

  /// The operations this SDK wraps, used when no discovery document is
  /// available and for operations a document does not list.
  static const builtInOperations = <String, FoxOperation>{
    'client.app': FoxOperation('GET', '/v1/client/app', 'region'),
    'client.check': FoxOperation('POST', '/v1/client/check', 'region'),
    'client.hosted.token':
        FoxOperation('POST', '/v1/client/hosted/token', 'region'),
    'client.invitations.accept':
        FoxOperation('POST', '/v1/client/invitations/accept', 'region'),
    'client.invitations.lookup':
        FoxOperation('POST', '/v1/client/invitations/lookup', 'region'),
    'client.ip': FoxOperation('GET', '/v1/client/ip', 'region'),
    'client.locate': FoxOperation('POST', '/v1/client/locate', 'region'),
    'client.mfa.sms.enable':
        FoxOperation('POST', '/v1/client/mfa/sms/enable', 'region'),
    'client.mfa.sms.remove':
        FoxOperation('POST', '/v1/client/mfa/sms/remove', 'region'),
    'client.mfa.sms.send':
        FoxOperation('POST', '/v1/client/mfa/sms/send', 'region'),
    'client.mfa.sms.setup':
        FoxOperation('POST', '/v1/client/mfa/sms/setup', 'region'),
    'client.mfa.totp.disable':
        FoxOperation('POST', '/v1/client/mfa/totp/disable', 'region'),
    'client.mfa.totp.enable':
        FoxOperation('POST', '/v1/client/mfa/totp/enable', 'region'),
    'client.mfa.totp.setup':
        FoxOperation('POST', '/v1/client/mfa/totp/setup', 'region'),
    'client.oauth.complete':
        FoxOperation('POST', '/v1/client/oauth/complete', 'region'),
    'client.oauth.token':
        FoxOperation('POST', '/v1/client/oauth/token', 'region'),
    'client.passkeys.delete':
        FoxOperation('DELETE', '/v1/client/passkeys/{passkey_id}', 'region'),
    'client.passkeys.list':
        FoxOperation('GET', '/v1/client/passkeys', 'region'),
    'client.passkeys.register.finish':
        FoxOperation('POST', '/v1/client/passkeys/register/finish', 'region'),
    'client.passkeys.register.start':
        FoxOperation('POST', '/v1/client/passkeys/register/start', 'region'),
    'client.passkeys.update':
        FoxOperation('PATCH', '/v1/client/passkeys/{passkey_id}', 'region'),
    'client.password_reset':
        FoxOperation('POST', '/v1/client/password_reset', 'region'),
    'client.password_reset.confirm':
        FoxOperation('POST', '/v1/client/password_reset/confirm', 'region'),
    'client.password_reset.link.check':
        FoxOperation('POST', '/v1/client/password_reset/link/check', 'region'),
    'client.password_reset.link.confirm': FoxOperation(
        'POST', '/v1/client/password_reset/link/confirm', 'region'),
    'client.profile.get': FoxOperation('GET', '/v1/client/profile', 'region'),
    'client.profile.update':
        FoxOperation('PATCH', '/v1/client/profile', 'region'),
    'client.sign_in': FoxOperation('POST', '/v1/client/sign_in', 'region'),
    'client.sign_in.email_code':
        FoxOperation('POST', '/v1/client/sign_in/email_code', 'region'),
    'client.sign_in.email_code.verify':
        FoxOperation('POST', '/v1/client/sign_in/email_code/verify', 'region'),
    'client.sign_in.magic_link':
        FoxOperation('POST', '/v1/client/sign_in/magic_link', 'region'),
    'client.sign_in.magic_link.verify':
        FoxOperation('POST', '/v1/client/sign_in/magic_link/verify', 'region'),
    'client.sign_in.mfa':
        FoxOperation('POST', '/v1/client/sign_in/mfa', 'region'),
    'client.sign_in.mfa.passkey':
        FoxOperation('POST', '/v1/client/sign_in/mfa/passkey', 'region'),
    'client.sign_in.mfa.passkey.verify':
        FoxOperation('POST', '/v1/client/sign_in/mfa/passkey/verify', 'region'),
    'client.sign_in.mfa.sms':
        FoxOperation('POST', '/v1/client/sign_in/mfa/sms', 'region'),
    'client.sign_in.passkey':
        FoxOperation('POST', '/v1/client/sign_in/passkey', 'region'),
    'client.sign_in.passkey.verify':
        FoxOperation('POST', '/v1/client/sign_in/passkey/verify', 'region'),
    'client.sign_in.sms':
        FoxOperation('POST', '/v1/client/sign_in/sms', 'region'),
    'client.sign_in.sms.verify':
        FoxOperation('POST', '/v1/client/sign_in/sms/verify', 'region'),
    'client.sign_out': FoxOperation('POST', '/v1/client/sign_out', 'region'),
    'client.sign_up': FoxOperation('POST', '/v1/client/sign_up', 'region'),
    'client.sign_up.code':
        FoxOperation('POST', '/v1/client/sign_up/code', 'region'),
    'client.sign_up.complete':
        FoxOperation('POST', '/v1/client/sign_up/complete', 'region'),
    'client.sign_up.start':
        FoxOperation('POST', '/v1/client/sign_up/start', 'region'),
    'client.sign_up.verify':
        FoxOperation('POST', '/v1/client/sign_up/verify', 'region'),
    'client.step_up': FoxOperation('POST', '/v1/client/step_up', 'region'),
    'client.token.refresh': FoxOperation('POST', '/v1/client/token', 'region'),
    'discovery.get': FoxOperation(
        'GET', '/.well-known/foxlogin-configuration', 'management', ['region']),
    'hosted.reset_password':
        FoxOperation('GET', '/hosted/reset-password', 'hosted'),
    'hosted.sign_in': FoxOperation('GET', '/hosted/sign-in', 'hosted'),
    'hosted.sign_out': FoxOperation('GET', '/hosted/sign-out', 'hosted'),
    'hosted.sign_up': FoxOperation('GET', '/hosted/sign-up', 'hosted'),
    'keys.jwks':
        FoxOperation('GET', '/.well-known/jwks.json', 'management', ['region']),
    'oauth.google.start':
        FoxOperation('GET', '/v1/oauth/google/start', 'hosted'),
    'oauth.start': FoxOperation('GET', '/v1/oauth/{provider}/start', 'hosted'),
  };

  /// The operation [operationId] with its path filled in: from the held
  /// document ([doc]) or the built-in table.
  static ({String method, String path, String server}) _opIn(
      FoxDiscoveryDocument? doc,
      String operationId,
      Map<String, String> params) {
    final op = doc?.operations[operationId] ?? builtInOperations[operationId];
    if (op == null) {
      throw FoxLoginException(
        status: 0,
        code: 'unknown_operation',
        message: 'Fox Login has no operation "$operationId".',
        details: {'operation': operationId},
      );
    }
    try {
      return (
        method: op.method,
        path: fillPath(op.path, params),
        server: op.server
      );
    } on ArgumentError catch (e) {
      throw FoxLoginException(
        status: 0,
        code: 'invalid_request',
        message: 'Operation "$operationId" needs the path parameter '
            '"${e.message}".',
        details: {'operation': operationId, 'param': '${e.message}'},
      );
    }
  }

  Future<({String method, String path, String server})> _resolve(
          String operationId,
          [Map<String, String> params = const {}]) async =>
      _opIn(await _discovery.current(), operationId, params);

  /// The entry host: [baseUrl] when passed, a region override, the
  /// document's host of the key's region, or the built-in host.
  Future<String> _entryHost() async {
    await _discovery.current();
    return _entryHostNow();
  }

  String _entryHostNow() {
    if (_explicitBaseUrl) return baseUrl;
    final override = _hostOverrides[_entryRegion];
    if (override != null) return override;
    final known = _discovery.document?.regions[_entryRegion]?.host;
    return known ?? baseUrl;
  }

  /// The discovery document in use: fetched on first use, then cached for
  /// its `max-age` and revalidated in the background with its `ETag`.
  /// `null` while none could be read (the built-in hosts and paths are used
  /// then).
  Future<FoxDiscoveryDocument?> discovery() => _discovery.current();

  /// Reads the discovery document now (joins a read already running).
  /// Resolves to the document in use afterwards.
  Future<FoxDiscoveryDocument?> refreshDiscovery() => _discovery.refresh();

  /// Sends any operation of the discovery document by its `operationId`
  /// (`client.sessions.list`, …), also one newer than this package: method
  /// and path come from the document, [params] fill the path's `{name}`
  /// placeholders, [query] is added to the URL and [body] is sent as JSON.
  /// Signed in, the call goes to the account's region with the access
  /// token; signed out, to the entry host. Resolves to the decoded JSON
  /// answer (`null` for an empty one) and throws [FoxLoginException] like
  /// the typed methods: `unknown_operation` for a name neither the document
  /// nor this package knows, `operation_not_callable` for a page the
  /// browser opens (use [operationUrl]) or a server this client does not
  /// call.
  ///
  /// ```dart
  /// final sessions = await fox.request('client.sessions.list');
  /// await fox.request('client.sessions.revoke', params: {'session_id': id});
  /// ```
  Future<dynamic> request(
    String operationId, {
    Map<String, String> params = const {},
    Map<String, String> query = const {},
    Object? body,
  }) async {
    final op = await _resolve(operationId, params);
    if (op.server != 'region') {
      throw FoxLoginException(
        status: 0,
        code: 'operation_not_callable',
        message: op.server == 'hosted'
            ? 'Operation "$operationId" is a page: open operationUrl() in a browser.'
            : 'Operation "$operationId" is not sent by the client SDK '
                '(server: ${op.server}).',
        details: {'operation': operationId, 'server': op.server},
      );
    }
    final q = query.isEmpty ? '' : '?${Uri(queryParameters: query).query}';
    await _loaded;
    final token = _session != null ? await getToken() : null;
    if (token != null) {
      return _atAccountHost<dynamic>(
        operationId,
        {
          'x-fox-publishable-key': _publishableKey,
          'authorization': 'Bearer $token',
        },
        body,
        (json) => json,
        params: params,
        query: q,
      );
    }
    return _post<dynamic>(operationId, body, (json) => json,
        params: params, query: q);
  }

  /// The full URL of an operation, e.g. a hosted page to open in the
  /// browser: `region` and `hosted` operations at the account's region
  /// (the entry host when signed out), `management` at the Management API,
  /// `callback` at the callback host.
  Future<String> operationUrl(
    String operationId, {
    Map<String, String> params = const {},
    Map<String, String> query = const {},
  }) async {
    final doc = await _discovery.current();
    final op = _opIn(doc, operationId, params);
    final String host;
    switch (op.server) {
      case 'management':
        host = doc?.managementApi ?? 'https://api.foxlogin.app';
      case 'callback':
        host = doc?.callback ?? 'https://callback.foxlogin.app';
      default:
        host = await _sessionHost();
    }
    final url = Uri.parse('$host${op.path}');
    return (query.isEmpty ? url : url.replace(queryParameters: query))
        .toString();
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

  /// Host of a region: an override, the discovery document, the
  /// application's map, or `https://<region>.auth.foxlogin.app`.
  Future<String> _hostOf(String region) async {
    final r = region.toUpperCase();
    final override = _hostOverrides[r];
    if (override != null) return override;
    final fromDocument = (await _discovery.current())?.regions[r]?.host;
    if (fromDocument != null) return fromDocument;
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

  /// Where a sign-up for [country] goes: the host of its region, or the
  /// entry host when the discovery document lists that region with a
  /// status other than `active` (it takes no new sign-ins).
  Future<String> _signUpHost(String country) async {
    final region = (await regionForCountry(country)).toUpperCase();
    final info = (await _discovery.current())?.regions[region];
    if (info != null && !info.isActive && !_hostOverrides.containsKey(region)) {
      return _entryHost();
    }
    return _hostOf(region);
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

  /// Where the user with this [email], [phone] or [username] is stored
  /// (`POST /v1/client/locate`, SDK contract 0.11 adds [username]): the
  /// region and the host to send their calls to. Pass exactly one. Fox Login
  /// answers without telling whether an account exists. The sign-in methods
  /// call it for you; [signIn] locates by `username` when the identifier
  /// has no `@` and [FoxAppConfig.usernameSignIn] is on.
  ///
  /// ```dart
  /// final where = await fox.locate(username: 'ada');
  /// print(where.region); // 'EU'
  /// ```
  Future<FoxLocation> locate(
      {String? email, String? phone, String? username}) async {
    final given = [email, phone, username].where((v) => v != null).length;
    if (given != 1) {
      throw ArgumentError('Pass exactly one of email, phone or username.');
    }
    final body = email != null
        ? {'email': email}
        : phone != null
            ? {'phone': phone}
            : {'username': username};
    final r = await _post<Map<String, dynamic>>(
      'client.locate',
      body,
      (json) => json as Map<String, dynamic>,
    );
    final region = (r['region'] as String? ?? '').toUpperCase();
    final answered = r['host'] as String?;
    final host = _hostOverrides[region] ??
        (answered != null ? _stripSlash(answered) : await _hostOf(region));
    return FoxLocation(region: region, host: host);
  }

  /// The region host for a locate [query], asked once per [cacheKey] and
  /// cached; the entry host when the server can't tell (older servers:
  /// single region).
  Future<String> _locatedHost(
      String cacheKey, Future<FoxLocation> Function() query) async {
    final known = _emailHosts[cacheKey];
    if (known != null) return known;
    FoxLocation where;
    try {
      where = await query();
    } on FoxLoginException catch (e) {
      if (e.code == 'rate_limited' || e.code == 'invalid_publishable_key') {
        rethrow;
      }
      return _entryHost();
    } catch (_) {
      return _entryHost();
    }
    _emailHosts[cacheKey] = where.host;
    return where.host;
  }

  /// The region host where this address signs in (asks Fox Login once per
  /// address and caches it). Fox Login answers without telling whether the
  /// address has an account.
  Future<String> _hostForEmail(String email) =>
      _locatedHost(email.trim().toLowerCase(), () => locate(email: email));

  /// The region host of the user with this phone number (SMS sign-in);
  /// asked once per number and cached, the entry host when the server can't
  /// tell.
  Future<String> _hostForPhone(String phone) => _locatedHost(
      'phone:${normalizePhone(phone) ?? phone.trim()}',
      () => locate(phone: phone));

  /// The region host for a sign-in [identifier] (SDK contract 0.11): an
  /// email (has `@`) is located by `email`; otherwise by `username` when the
  /// application's `sign_in.username` is on, else the entry host.
  Future<String> _hostForIdentifier(String identifier) async {
    if (identifier.contains('@')) return _hostForEmail(identifier);
    FoxAppConfig? cfg;
    try {
      cfg = await getAppConfig();
    } catch (_) {
      cfg = null;
    }
    if (cfg?.usernameSignIn != true) return _entryHost();
    return _locatedHost('username:${identifier.trim().toLowerCase()}',
        () => locate(username: identifier));
  }

  /// Host of the signed-in user's region (the entry host when signed out).
  /// The region the signed-in account lives in: the user's `region`, else
  /// the `rgn` claim of the access token, else the region in the user id
  /// (`usr_tr_…`). `null` when none names one.
  static String? _accountRegion(_StoredSession s) {
    if (s.user.region.trim().isNotEmpty) return s.user.region.toUpperCase();
    final rgn = _rgnOfToken(s.accessToken);
    if (rgn != null) return rgn;
    final m = RegExp(r'^usr_([a-z]{2})_').firstMatch(s.user.id);
    return m?.group(1)?.toUpperCase();
  }

  /// The `rgn` claim of a JWT (read, not verified); `null` when it has none.
  static String? _rgnOfToken(String token) {
    final parts = token.split('.');
    if (parts.length < 2) return null;
    try {
      final claims = jsonDecode(
          utf8.decode(base64Url.decode(base64Url.normalize(parts[1]))));
      final rgn = claims is Map ? claims['rgn'] : null;
      return rgn is String && rgn.trim().isNotEmpty ? rgn.toUpperCase() : null;
    } catch (_) {
      return null;
    }
  }

  /// Host of the region the signed-in account lives in: every call after
  /// sign-in (refresh, sign-out, profile, password, sessions, MFA, step-up,
  /// passkeys, SMS) goes there, whichever host the sign-in went to. The
  /// entry host when signed out.
  Future<String> _sessionHost() async {
    await _loaded;
    final s = _session;
    if (s == null) return _entryHost();
    if (s.host != null && s.hostRegion != null) return s.host!;
    final region = _accountRegion(s);
    if (region == null) return s.host ?? await _entryHost();
    final override = _hostOverrides[region];
    if (override != null) return override;
    // The entry region's host is the entry host (a baseUrl override counts).
    if (region == _entryRegion) return _entryHost();
    return _hostOf(region);
  }

  /// The host of the region the signed-in user's account lives in (the
  /// entry host when signed out). For your own calls to the end-user API
  /// with [getToken].
  Future<String> accountHost() => _sessionHost();

  /// A call after sign-in at the account's host; follows one
  /// `409 wrong_region` and remembers the host it names.
  Future<T> _atAccountHost<T>(
    String operation,
    Map<String, String> headers,
    Object? body,
    T Function(dynamic json) parse, {
    Map<String, String> params = const {},
    String query = '',
  }) async {
    final op = await _resolve(operation, params);
    final method = op.method;
    final path = '${op.path}$query';
    try {
      return await _send<T>(
          method, '${await _sessionHost()}$path', headers, body, parse);
    } on FoxLoginException catch (e) {
      final answered = e.details['host'];
      if (e.code != 'wrong_region' || answered is! String) rethrow;
      final region = (e.details['region'] ?? '').toString().toUpperCase();
      final host = _hostOverrides[region] ?? _stripSlash(answered);
      final s = _session;
      if (s != null) {
        _session =
            s.copyWith(host: host, hostRegion: region.isEmpty ? '?' : region);
        await _storage.set(_storageKey, jsonEncode(_session!.toJson()));
      }
      return _send<T>(method, '$host$path', headers, body, parse);
    }
  }

  /// A call with the publishable key at [host] (the entry host when
  /// `null`). Method and path come from the discovery document.
  Future<T> _post<T>(
    String operation,
    Object? body,
    T Function(dynamic json) parse, {
    String? host,
    Map<String, String> params = const {},
    String query = '',
  }) async {
    final op = await _resolve(operation, params);
    return _send<T>(
      op.method,
      '${host ?? await _entryHost()}${op.path}$query',
      {'x-fox-publishable-key': _publishableKey},
      body,
      parse,
    );
  }

  /// A call with the user's access token (`Authorization: Bearer …`).
  Future<T> _authorized<T>(
    String operation,
    String token,
    Map<String, dynamic>? body,
    T Function(dynamic json) parse,
  ) async {
    return _atAccountHost<T>(
      operation,
      {
        'x-fox-publishable-key': _publishableKey,
        'authorization': 'Bearer $token',
      },
      body,
      parse,
    );
  }

  Future<T> _send<T>(
    String method,
    String url,
    Map<String, String> headers,
    Object? body,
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
    // A new sign-in (host given) drops a host learned from wrong_region.
    _session = _StoredSession(
      host: host ?? _session?.host,
      hostRegion: host == null ? _session?.hostRegion : null,
      user: user,
      refreshToken: tokens.refreshToken,
      accessToken: tokens.accessToken,
      expiresAtMillis:
          DateTime.now().millisecondsSinceEpoch + tokens.expiresIn * 1000,
      sessionId:
          tokens.sessionId.isNotEmpty ? tokens.sessionId : _session?.sessionId,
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
      'client.app',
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
      'client.ip',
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
      'client.check',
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
    var host = await _signUpHost(country);
    try {
      await _post<void>('client.sign_up', body, (_) {}, host: host);
    } on FoxLoginException catch (e) {
      final answered = e.details['host'];
      if (e.code != 'wrong_region' || answered is! String) rethrow;
      final region = (e.details['region'] ?? '').toString().toUpperCase();
      host = _hostOverrides[region] ?? _stripSlash(answered);
      await _post<void>('client.sign_up', body, (_) {}, host: host);
    }
    _emailHosts[email.trim().toLowerCase()] = host;
  }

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
      'publishable_key': _publishableKey,
      'redirect_uri': redirectUri,
      if (state != null && state.isNotEmpty) 'state': state,
      if (country != null && country.isNotEmpty) 'country': country,
    };
    final op =
        _opIn(_discovery.document, 'oauth.start', {'provider': provider});
    return Uri.parse('${_entryHostNow()}${op.path}')
        .replace(queryParameters: query)
        .toString();
  }

  /// Reads the URL a social sign-in or an emailed sign-in link returned to
  /// and finishes what it can: a `fox_code` is exchanged, a `fox_magic`
  /// link signs in ([RedirectCompleted]); a new social user needs the
  /// country ([RedirectCountryRequired]) or profile fields
  /// ([RedirectProfileRequired]). A `fox_error` throws a [FoxLoginException]
  /// with that code (`retryable` is false for `access_denied` and
  /// `email_not_verified`). Returns `null` when [url] is not a Fox Login
  /// return. [expectedState] is checked like in [parseGoogleRedirect].
  Future<FoxRedirectResult?> handleRedirect(Uri url,
      {String? expectedState}) async {
    final r = parseGoogleRedirect(url, expectedState: expectedState);
    if (r == null) return null;
    final magic = r.magicToken;
    if (magic != null) {
      return RedirectCompleted(
          await signInWithMagicLink(token: magic, region: r.region));
    }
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
        region != null && region.isNotEmpty ? await _hostOf(region) : null;
    return _completeSignIn('client.oauth.token', {'code': code}, host: host);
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
    return _completeSignIn('client.oauth.complete', {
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
    final used = host ?? await _entryHost();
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
      final factors =
          ((json['factors'] as List?) ?? const []).whereType<String>().toList();
      return status == 'mfa_required'
          ? MfaRequired(token, factors: factors)
          : MfaSetupRequired(token, factors: factors);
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
        'client.sign_up.verify', {'email': email, 'code': code},
        host: await _hostForEmail(email));
  }

  /// Authenticates a user. Resolves to [SignInSuccess] (the session is
  /// stored) or, when the account has two-factor authentication on,
  /// [MfaRequired] — finish with [verifyMfa].
  ///
  /// Pass [email], or [identifier] (SDK contract 0.11): the email, or the
  /// username where the application's `sign_in.username` is on
  /// ([FoxAppConfig.usernameSignIn]). A wrong or unknown username fails like
  /// a wrong password (`401 invalid_credentials`).
  ///
  /// ```dart
  /// await fox.signIn(identifier: 'ada', password: pw);
  /// ```
  Future<SignInResult> signIn(
      {String? email, String? identifier, required String password}) async {
    if ((email == null) == (identifier == null)) {
      throw ArgumentError('Pass exactly one of email or identifier.');
    }
    if (email != null) {
      return _completeSignIn(
          'client.sign_in', {'email': email, 'password': password},
          host: await _hostForEmail(email));
    }
    return _completeSignIn(
        'client.sign_in', {'identifier': identifier, 'password': password},
        host: await _hostForIdentifier(identifier!));
  }

  /// Finishes a sign-in that returned [MfaRequired]: a 6-digit TOTP code or
  /// a recovery code, or with [factor] `sms` the code from
  /// [sendMfaSmsCode]. Stores the new session and returns the signed-in
  /// user.
  Future<FoxUser> verifyMfa(
      {required String mfaToken, required String code, String? factor}) async {
    final host = _mfaHosts[mfaToken] ?? await _entryHost();
    final session = await _post<FoxSession>(
      'client.sign_in.mfa',
      {
        'mfa_token': mfaToken,
        'code': code,
        if (factor != null && factor.isNotEmpty) 'factor': factor,
      },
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
      'client.mfa.totp.setup',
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
      'client.mfa.totp.enable',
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
      final host = _mfaHosts.remove(mfaToken) ?? await _entryHost();
      final session = FoxSession.fromJson(json);
      await _save(session.user, session.tokens, host: host);
      user = session.user;
    }
    return FoxTotpEnabled(recoveryCodes: codes, user: user);
  }

  /// Turns 2FA off for the signed-in user; needs a current [code] (or a
  /// recovery code).
  Future<void> disableTotp({required String code}) {
    return _mfaCall<void>('client.mfa.totp.disable', {'code': code}, (_) {});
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
          host: _mfaHosts[mfaToken]);
    }
    return _authed<T>(path, body, parse);
  }

  /// A call with the publishable key and the user's access token, at the
  /// session's host. Throws `signed_out` (401) when nobody is signed in.
  Future<T> _authed<T>(
    String operation,
    Map<String, dynamic>? body,
    T Function(dynamic json) parse, {
    Map<String, String> params = const {},
  }) async {
    final token = await _requireToken();
    return _atAccountHost<T>(
      operation,
      {
        'x-fox-publishable-key': _publishableKey,
        'authorization': 'Bearer $token',
      },
      body,
      parse,
      params: params,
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
      'client.sign_in.sms',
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
        'client.sign_in.sms.verify', {'phone': normalized, 'code': code},
        host: await _hostForPhone(normalized));
  }

  /// Emails a one-time sign-in code. Always resolves, also when the address
  /// has no account.
  Future<void> sendSignInCode({required String email}) async {
    await _post<void>(
      'client.sign_in.email_code',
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
        'client.sign_in.email_code.verify', {'email': email, 'code': code},
        host: await _hostForEmail(email));
  }

  /// Emails a password reset code, or — when the application's
  /// [FoxAppConfig.passwordResetMethod] is `link` — a link to your reset
  /// page. Resolves to the status: `code_sent` or `link_sent`, also when
  /// the address has no account. [redirectUrl] picks the reset page (one of
  /// the application's redirect URLs); the link carries a `prt_…` token for
  /// [checkPasswordResetLink] and [confirmPasswordResetLink].
  Future<String> startPasswordReset(
      {required String email, String? redirectUrl}) async {
    return _status(
      'client.password_reset',
      {
        'email': email,
        if (redirectUrl != null && redirectUrl.isNotEmpty)
          'redirect_url': redirectUrl,
      },
      'code_sent',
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
    return _completeSignIn('client.password_reset.confirm',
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
      final tokens = await _atAccountHost<FoxTokenPair>(
        'client.token.refresh',
        {'x-fox-publishable-key': _publishableKey},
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
    final user = await _authorized<FoxUser>('client.profile.get', token, null,
        (json) => FoxUser.fromJson(json as Map<String, dynamic>));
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
      'client.profile.update',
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
    _session = s.copyWith(user: user);
    await _storage.set(_storageKey, jsonEncode(_session!.toJson()));
    _emit();
  }

  // ---- Helpers for the 0.10 calls ----

  /// Posts and reads `{"status": …}`; [fallback] when the body has none.
  Future<String> _status(
      String path, Map<String, dynamic>? body, String fallback,
      {String? host}) {
    return _post<String>(
      path,
      body,
      (json) => json is Map && json['status'] is String
          ? json['status'] as String
          : fallback,
      host: host,
    );
  }

  /// The host a `prt_<region>_…` or `fit_<region>_…` token belongs to (the
  /// entry host for other tokens).
  Future<String> _hostOfToken(String token, String prefix) async {
    final m = _tokenRegionPattern.firstMatch(token);
    if (m == null || m.group(1) != prefix) return _entryHost();
    return _hostOf(m.group(2)!);
  }

  /// The host a `409 wrong_region` answer names, or `null` for any other
  /// error.
  String? _wrongRegionHost(FoxLoginException e) {
    final other = e.details['host'];
    if (e.code != 'wrong_region' || other is! String || other.isEmpty) {
      return null;
    }
    final region = (e.details['region'] ?? '').toString().toUpperCase();
    return _hostOverrides[region] ?? _stripSlash(other);
  }

  void _checkProfilePhone(Map<String, Object?>? profile) {
    final phone = profile?['phone'];
    if (phone is String &&
        phone.trim().isNotEmpty &&
        normalizePhone(phone) == null) {
      throw _invalidPhone;
    }
  }

  // ---- Sign-up in steps ----

  /// Sign-up in steps (email, code, password), step 1: emails a six-digit
  /// code to [email]. No user exists yet. Resolves to `verification_sent`,
  /// also when the address already has an account. Sent to [country]'s
  /// region (following one `wrong_region` answer). [signUp] keeps working;
  /// use either. A malformed [email] throws `invalid_email` (status 0)
  /// before anything is sent.
  Future<String> startSignUp(
      {required String email, required String country}) async {
    if (!isValidEmail(email)) {
      throw const FoxLoginException(
        status: 0,
        code: 'invalid_email',
        message: 'Enter a valid email address.',
        details: {'field': 'email'},
      );
    }
    final body = {'email': email, 'country': country};
    var host = await _signUpHost(country);
    String status;
    try {
      status = await _status('client.sign_up.start', body, 'verification_sent',
          host: host);
    } on FoxLoginException catch (e) {
      final other = _wrongRegionHost(e);
      if (other == null) rethrow;
      host = other;
      status = await _status('client.sign_up.start', body, 'verification_sent',
          host: host);
    }
    _emailHosts[email.trim().toLowerCase()] = host;
    return status;
  }

  /// Step 2: checks the [code] from the email without using it up, so the
  /// form can move on to the password. Resolves to `code_valid`; a wrong
  /// code throws (`invalid_code`).
  Future<String> checkSignUpCode(
      {required String email, required String code}) async {
    return _status(
        'client.sign_up.code', {'email': email, 'code': code}, 'code_valid',
        host: await _hostForEmail(email));
  }

  /// Step 3: creates the account with the [code] and [password] and signs
  /// in. Resolves to [SignInSuccess], [MfaRequired] or [MfaSetupRequired],
  /// like [signIn]. A malformed `phone` in [profile] throws `invalid_field`
  /// (status 0) before anything is sent.
  Future<SignInResult> completeSignUp({
    required String email,
    required String code,
    required String password,
    String? name,
    Map<String, Object?>? profile,
  }) async {
    _checkProfilePhone(profile);
    return _completeSignIn(
      'client.sign_up.complete',
      {
        'email': email,
        'code': code,
        'password': password,
        if (name != null) 'name': name,
        if (profile != null) 'profile': profile,
      },
      host: await _hostForEmail(email),
    );
  }

  // ---- Password reset by link ----

  /// Checks the `prt_…` token from a reset link before showing the form.
  /// Resolves to `valid`; a used or expired link throws.
  Future<String> checkPasswordResetLink({required String token}) async {
    return _status(
        'client.password_reset.link.check', {'token': token}, 'valid',
        host: await _hostOfToken(token, 'prt'));
  }

  /// Sets the new [password] with the token from a reset link, ends the
  /// user's other sessions and signs in. Resolves like [signIn].
  Future<SignInResult> confirmPasswordResetLink(
      {required String token, required String password}) async {
    return _completeSignIn('client.password_reset.link.confirm',
        {'token': token, 'password': password},
        host: await _hostOfToken(token, 'prt'));
  }

  // ---- Step-up ----

  /// The signed-in user proves who they are again, with their [password]
  /// or a two-factor [code] (give exactly one). Your backend asks for this
  /// with `403 step_up_required` before a sensitive action. The stored
  /// access token is replaced by a fresh one (the refresh token stays).
  ///
  /// ```dart
  /// await fox.stepUp(password: password);
  /// final token = await fox.getToken(); // carries the new auth_time
  /// ```
  Future<FoxStepUpResult> stepUp({String? password, String? code}) async {
    final hasPassword = password != null && password.isNotEmpty;
    final hasCode = code != null && code.isNotEmpty;
    if (hasPassword == hasCode) {
      throw FoxLoginException(
        status: 0,
        code: 'invalid_field',
        message: 'Give the password or a code, not both.',
        details: {'field': hasPassword ? 'code' : 'password'},
      );
    }
    final r = await _authed<Map<String, dynamic>>(
      'client.step_up',
      hasPassword ? {'password': password} : {'code': code},
      (json) => json is Map ? Map<String, dynamic>.from(json) : {},
    );
    final s = _session;
    final access = r['access_token'];
    if (s != null && access is String && access.isNotEmpty) {
      final sid = r['session_id'];
      _session = s.copyWith(
        accessToken: access,
        expiresAtMillis: DateTime.now().millisecondsSinceEpoch +
            ((r['expires_in'] as num?)?.toInt() ?? 0) * 1000,
        sessionId: sid is String && sid.isNotEmpty ? sid : null,
      );
      await _storage.set(_storageKey, jsonEncode(_session!.toJson()));
      _emit();
    }
    return FoxStepUpResult(
      authTime: (r['auth_time'] as num?)?.toInt() ?? 0,
      amr: ((r['amr'] as List?) ?? const []).whereType<String>().toList(),
      mfa: r['mfa'] == true,
    );
  }

  // ---- Invitations ----

  /// What an invitation token (`fox_invitation` in the emailed link) stands
  /// for. Changes nothing.
  Future<FoxInvitationInfo> lookupInvitation({required String token}) async {
    final body = {'token': token};
    FoxInvitationInfo parse(dynamic json) =>
        FoxInvitationInfo.fromJson(Map<String, dynamic>.from(json as Map));
    final host = await _hostOfToken(token, 'fit');
    try {
      return await _post('client.invitations.lookup', body, parse, host: host);
    } on FoxLoginException catch (e) {
      final other = _wrongRegionHost(e);
      if (other == null) rethrow;
      return _post('client.invitations.lookup', body, parse, host: other);
    }
  }

  /// Accepts an invitation: creates the invited account and signs it in.
  /// [password] is needed when the lookup says
  /// [FoxInvitationInfo.passwordRequired]; [name] and [profile] carry the
  /// fields the invitation did not set. Resolves like [signIn].
  Future<SignInResult> acceptInvitation({
    required String token,
    String? password,
    String? name,
    Map<String, Object?>? profile,
  }) async {
    _checkProfilePhone(profile);
    final body = {
      'token': token,
      if (password != null) 'password': password,
      if (name != null) 'name': name,
      if (profile != null) 'profile': profile,
    };
    final host = await _hostOfToken(token, 'fit');
    try {
      return await _completeSignIn('client.invitations.accept', body,
          host: host);
    } on FoxLoginException catch (e) {
      final other = _wrongRegionHost(e);
      if (other == null) rethrow;
      return _completeSignIn('client.invitations.accept', body, host: other);
    }
  }

  // ---- Sign-in links ----

  /// Emails a sign-in link that opens [redirectUri] (one of the
  /// application's redirect URLs) with `fox_magic` and `fox_region`; read it
  /// with [handleRedirect]. Resolves to `link_sent`, also when the address
  /// has no account.
  Future<String> sendMagicLink(
      {required String email, required String redirectUri}) async {
    return _status('client.sign_in.magic_link',
        {'email': email, 'redirect_uri': redirectUri}, 'link_sent',
        host: await _hostForEmail(email));
  }

  /// Signs in with the `fox_magic` token of a sign-in link, at the host of
  /// its `fox_region`. Resolves like [signIn].
  Future<SignInResult> signInWithMagicLink(
      {required String token, String? region}) async {
    final host =
        region != null && region.isNotEmpty ? await _hostOf(region) : null;
    return _completeSignIn('client.sign_in.magic_link.verify', {'token': token},
        host: host);
  }

  // ---- SMS two-factor ----

  /// During a sign-in that returned [MfaRequired] with `sms` in its
  /// factors: texts the code. Finish with
  /// `verifyMfa(mfaToken:, code:, factor: 'sms')`. Resolves to `code_sent`.
  Future<String> sendMfaSmsCode({required String mfaToken}) {
    return _status(
        'client.sign_in.mfa.sms', {'mfa_token': mfaToken}, 'code_sent',
        host: _mfaHosts[mfaToken]);
  }

  /// Starts SMS two-factor: texts a code to [phone]. For the signed-in user,
  /// or with [mfaToken] from [MfaSetupRequired]. Not active until
  /// [enableSmsMfa]. A malformed number throws `invalid_field` (status 0)
  /// before anything is sent. Resolves to `code_sent`.
  Future<String> setupSmsMfa({required String phone, String? mfaToken}) {
    final normalized = normalizePhone(phone);
    if (normalized == null) throw _invalidPhone;
    return _mfaCall<String>(
      'client.mfa.sms.setup',
      {'phone': normalized},
      (json) => json is Map && json['status'] is String
          ? json['status'] as String
          : 'code_sent',
      mfaToken: mfaToken,
    );
  }

  /// Turns SMS two-factor on with the texted [code]. With [mfaToken] the
  /// waiting sign-in finishes too: the session is stored and
  /// [FoxSmsMfaEnabled.user] is the signed-in user.
  Future<FoxSmsMfaEnabled> enableSmsMfa(
      {required String code, String? mfaToken}) async {
    final json = await _mfaCall<Map<String, dynamic>>(
      'client.mfa.sms.enable',
      {'code': code},
      (json) => json is Map ? Map<String, dynamic>.from(json) : {},
      mfaToken: mfaToken,
    );
    FoxUser? user;
    if (mfaToken != null &&
        json['user'] is Map &&
        json['access_token'] != null) {
      final host = _mfaHosts.remove(mfaToken) ?? await _entryHost();
      final session = FoxSession.fromJson(json);
      await _save(session.user, session.tokens, host: host);
      user = session.user;
    }
    return FoxSmsMfaEnabled(phone: json['phone'] as String? ?? '', user: user);
  }

  /// Texts a fresh code to the signed-in user's two-factor number (before
  /// [stepUp] or [removeSmsMfa]). Resolves to `code_sent`.
  Future<String> sendSmsMfaCode() {
    return _mfaCall<String>(
      'client.mfa.sms.send',
      {},
      (json) => json is Map && json['status'] is String
          ? json['status'] as String
          : 'code_sent',
    );
  }

  /// Turns SMS two-factor off for the signed-in user; needs a current
  /// [code].
  Future<void> removeSmsMfa({required String code}) {
    return _mfaCall<void>('client.mfa.sms.remove', {'code': code}, (_) {});
  }

  // ---- Passkeys ----
  //
  // Dart has no WebAuthn prompt of its own: hand
  // FoxPasskeyChallenge.options to the platform (a Flutter passkeys plugin,
  // Android Credential Manager, iOS AuthenticationServices) and pass the
  // credential it returns, as a JSON map.

  /// Starts adding a passkey for the signed-in user.
  Future<FoxPasskeyChallenge> startPasskeyRegistration() {
    return _authed<FoxPasskeyChallenge>(
      'client.passkeys.register.start',
      null,
      (json) =>
          FoxPasskeyChallenge.fromJson(Map<String, dynamic>.from(json as Map)),
    );
  }

  /// Saves the passkey the authenticator created ([credential] is its
  /// answer in WebAuthn's JSON form). [name] defaults on the server.
  Future<FoxPasskey> finishPasskeyRegistration({
    required String passkeyToken,
    required Map<String, dynamic> credential,
    String? name,
  }) {
    return _authed<FoxPasskey>(
      'client.passkeys.register.finish',
      {
        'passkey_token': passkeyToken,
        'credential': credential,
        if (name != null && name.isNotEmpty) 'name': name,
      },
      (json) => FoxPasskey.fromJson(Map<String, dynamic>.from(json as Map)),
    );
  }

  /// The signed-in user's passkeys.
  Future<List<FoxPasskey>> listPasskeys() {
    return _authed<List<FoxPasskey>>(
      'client.passkeys.list',
      null,
      (json) => ((json is Map ? json['data'] as List? : null) ?? const [])
          .map((p) => FoxPasskey.fromJson(Map<String, dynamic>.from(p as Map)))
          .toList(),
    );
  }

  /// Renames one of the signed-in user's passkeys.
  Future<FoxPasskey> renamePasskey({required String id, required String name}) {
    return _authed<FoxPasskey>(
      'client.passkeys.update',
      {'name': name},
      (json) => FoxPasskey.fromJson(Map<String, dynamic>.from(json as Map)),
      params: {'passkey_id': id},
    );
  }

  /// Deletes one of the signed-in user's passkeys.
  Future<void> deletePasskey({required String id}) {
    return _authed<void>('client.passkeys.delete', null, (_) {},
        params: {'passkey_id': id});
  }

  /// Sign-in with a passkey, step 1: the challenge for the platform's
  /// passkey prompt (no email needed).
  Future<FoxPasskeyChallenge> startPasskeySignIn() {
    return _post<FoxPasskeyChallenge>(
      'client.sign_in.passkey',
      null,
      (json) =>
          FoxPasskeyChallenge.fromJson(Map<String, dynamic>.from(json as Map)),
    );
  }

  /// Step 2: the authenticator's [credential] signs the user in. Resolves
  /// like [signIn].
  Future<SignInResult> finishPasskeySignIn({
    required String passkeyToken,
    required Map<String, dynamic> credential,
  }) {
    return _completeSignIn('client.sign_in.passkey.verify',
        {'passkey_token': passkeyToken, 'credential': credential});
  }

  /// During a sign-in that returned [MfaRequired] with `passkey` in its
  /// factors: the challenge for the passkey prompt.
  Future<FoxPasskeyChallenge> startPasskeyMfa({required String mfaToken}) {
    return _post<FoxPasskeyChallenge>(
      'client.sign_in.mfa.passkey',
      {'mfa_token': mfaToken},
      (json) =>
          FoxPasskeyChallenge.fromJson(Map<String, dynamic>.from(json as Map)),
      host: _mfaHosts[mfaToken],
    );
  }

  /// Finishes the sign-in with the passkey's answer; stores the session and
  /// returns the signed-in user.
  Future<FoxUser> finishPasskeyMfa({
    required String mfaToken,
    required String passkeyToken,
    required Map<String, dynamic> credential,
  }) async {
    final host = _mfaHosts[mfaToken] ?? await _entryHost();
    final session = await _post<FoxSession>(
      'client.sign_in.mfa.passkey.verify',
      {
        'mfa_token': mfaToken,
        'passkey_token': passkeyToken,
        'credential': credential,
      },
      (json) => FoxSession.fromJson(json as Map<String, dynamic>),
      host: host,
    );
    _mfaHosts.remove(mfaToken);
    await _save(session.user, session.tokens, host: host);
    return session.user;
  }

  // ---- Hosted pages ----

  /// A fresh PKCE pair (S256) for [hostedSignInUrl]: 32 random bytes as
  /// the base64url verifier, its SHA-256 as the challenge.
  static FoxPkce createPkce() {
    final random = Random.secure();
    final bytes = List<int>.generate(32, (_) => random.nextInt(256));
    final verifier = _base64Url(bytes);
    final challenge =
        _base64Url(crypto.sha256.convert(ascii.encode(verifier)).bytes);
    return FoxPkce(verifier: verifier, challenge: challenge);
  }

  static String _base64Url(List<int> bytes) =>
      base64Url.encode(bytes).replaceAll('=', '');

  /// The URL of a hosted page (the sign-in pages Fox Login serves for the
  /// application): [page] is `sign-in`, `sign-up` or `reset-password`.
  /// [state] is a random value you keep and compare on return;
  /// [codeChallenge] comes from [createPkce]. [redirectUri] must be one of
  /// the application's redirect URLs. The page returns there with `code`,
  /// `state` and `fox_region`: finish with [handleHostedRedirect].
  ///
  /// ```dart
  /// final pkce = FoxLoginClient.createPkce();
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
      'publishable_key': _publishableKey,
      'redirect_uri': redirectUri,
      'state': state,
      'code_challenge': codeChallenge,
      'code_challenge_method': 'S256',
      if (locale != null && locale.isNotEmpty) 'locale': locale,
    };
    final op = _opIn(
        _discovery.document, 'hosted.${page.replaceAll('-', '_')}', const {});
    return Uri.parse('${_entryHostNow()}${op.path}')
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
        region != null && region.isNotEmpty ? await _hostOf(region) : null;
    return _completeSignIn(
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

  /// Compares two strings in time that does not depend on where they
  /// differ.
  static bool _sameText(String a, String b) {
    final x = utf8.encode(a);
    final y = utf8.encode(b);
    if (x.length != y.length) return false;
    var diff = 0;
    for (var i = 0; i < x.length; i++) {
      diff |= x[i] ^ y[i];
    }
    return diff == 0;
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
    await _loaded;
    final sessionId = _session?.sessionId;
    if (sessionId == null || sessionId.isEmpty) return null;
    final query = <String, String>{
      'publishable_key': _publishableKey,
      'redirect_uri': redirectUri,
      'session_id': sessionId,
      if (state != null && state.isNotEmpty) 'state': state,
      if (locale != null && locale.isNotEmpty) 'locale': locale,
    };
    final op = _opIn(await _discovery.current(), 'hosted.sign_out', const {});
    return Uri.parse('${await _sessionHost()}${op.path}')
        .replace(queryParameters: query)
        .toString();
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
          'client.sign_out',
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
