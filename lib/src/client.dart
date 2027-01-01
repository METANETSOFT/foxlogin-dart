import 'dart:async';
import 'dart:convert';
import 'package:http/http.dart' as http;

import 'discovery.dart';
import 'env.dart';
import 'errors.dart';
import 'identifier_models.dart';
import 'models.dart';
import 'storage.dart';
import 'validate.dart';

final _pkRegionPattern = RegExp(r'^pk_(?:live|test)_([a-z]{2,8})[0-9]*_');
final _tokenRegionPattern = RegExp(r'^(prt|fit)_([a-z]{2,8})[0-9]*_');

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

/// The frontend core of Fox Login (`package:foxlogin/frontend.dart`):
/// configuration, sign-up (one call and in steps), password and email-code
/// sign-in, password reset (code and link), the second sign-in step with a
/// code ([verifyMfa]), tokens and refresh, profile, sign-out, and
/// locate / availability / IP checks, discovery and [request].
///
/// Every other feature is an extension in its own library, so an app that
/// does not import it does not carry it after compilation:
///
/// ```dart
/// import 'package:foxlogin/frontend.dart';
/// import 'package:foxlogin/frontend/passkeys.dart'; // only if you use passkeys
///
/// final fox = FoxLoginFrontend(publishableKey: 'pk_live_eu_...');
/// await fox.signIn(email: email, password: password);
/// final challenge = await fox.startPasskeyRegistration();
/// ```
///
/// `package:foxlogin/frontend/social.dart`, `magic_link.dart`,
/// `passkeys.dart`, `mfa.dart`, `sms.dart`, `hosted.dart` and
/// `invitations.dart` are the feature libraries. `FoxLoginClient`
/// (`package:foxlogin/foxlogin.dart`) is this client with every feature as a
/// method.
///
/// Users are stored in their country's region; the client sends every call
/// to the right region host by itself.
class FoxLoginFrontend {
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
  final DateTime Function() _clock;

  /// A social sign-in (or link) this client started: used by the social feature. In memory,
  /// because the URL builders cannot await the storage. A link has no verifier.
  ({String state, String? verifier, DateTime at})? socialPending;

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

  /// The open requirements of the last sign-in (`status: "requirements"`)
  /// and the host that issued them; `null` when there are none.
  RequirementsRequired? _requirements;
  String? _requirementsHost;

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
  FoxLoginFrontend({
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
        _entryRegion = (RegExp(r'^pk_(?:live|test)_([a-z]{2,8})[0-9]*_')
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
            'foxlogin:${publishableKey.substring(0, publishableKey.length < 24 ? publishableKey.length : 24)}',
        _clock = clock ?? DateTime.now {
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
    'client.identifiers.list':
        FoxOperation('GET', '/v1/client/identifiers', 'region'),
    'client.identifiers.changes.create':
        FoxOperation('POST', '/v1/client/identifiers/changes', 'region'),
    'client.identifiers.changes.old_code': FoxOperation('POST',
        '/v1/client/identifiers/changes/{change_id}/old_code', 'region'),
    'client.identifiers.changes.passkey.options': FoxOperation('POST',
        '/v1/client/identifiers/changes/{change_id}/passkey/options', 'region'),
    'client.identifiers.changes.factor': FoxOperation(
        'POST', '/v1/client/identifiers/changes/{change_id}/factor', 'region'),
    'client.identifiers.changes.confirm': FoxOperation(
        'POST', '/v1/client/identifiers/changes/{change_id}/confirm', 'region'),
    'client.identifiers.changes.resend': FoxOperation(
        'POST', '/v1/client/identifiers/changes/{change_id}/resend', 'region'),
    'client.identifiers.changes.cancel': FoxOperation(
        'DELETE', '/v1/client/identifiers/changes/{change_id}', 'region'),
    'client.identifiers.primary': FoxOperation(
        'POST', '/v1/client/identifiers/{identifier_id}/primary', 'region'),
    'client.identifiers.dispute':
        FoxOperation('POST', '/v1/client/identifiers/dispute', 'region'),
    'client.identifiers.disputes.restore': FoxOperation('POST',
        '/v1/client/identifiers/disputes/{dispute_id}/restore', 'region'),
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
    'client.oauth.email_code':
        FoxOperation('POST', '/v1/client/oauth/email_code', 'region'),
    'client.oauth.email_code.start':
        FoxOperation('POST', '/v1/client/oauth/email_code/start', 'region'),
    'client.oauth.native':
        FoxOperation('POST', '/v1/client/oauth/native', 'region'),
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
    'client.requirements.complete':
        FoxOperation('POST', '/v1/client/requirements/complete', 'region'),
    'client.sign_in': FoxOperation('POST', '/v1/client/sign_in', 'region'),
    'client.sign_in.code':
        FoxOperation('POST', '/v1/client/sign_in/code', 'region'),
    'client.sign_in.code.verify':
        FoxOperation('POST', '/v1/client/sign_in/code/verify', 'region'),
    'client.sign_in.email_code':
        FoxOperation('POST', '/v1/client/sign_in/email_code', 'region'),
    'client.sign_in.email_code.verify':
        FoxOperation('POST', '/v1/client/sign_in/email_code/verify', 'region'),
    'client.sign_in.magic_link':
        FoxOperation('POST', '/v1/client/sign_in/magic_link', 'region'),
    'client.sign_in.magic_link.code':
        FoxOperation('POST', '/v1/client/sign_in/magic_link/code', 'region'),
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
    'client.social_accounts.delete': FoxOperation(
        'DELETE', '/v1/client/social_accounts/{provider}', 'region'),
    'client.social_accounts.finish':
        FoxOperation('POST', '/v1/client/social_accounts/finish', 'region'),
    'client.social_accounts.list':
        FoxOperation('GET', '/v1/client/social_accounts', 'region'),
    'client.social_accounts.native':
        FoxOperation('POST', '/v1/client/social_accounts/native', 'region'),
    'client.social_accounts.start': FoxOperation(
        'POST', '/v1/client/social_accounts/{provider}/start', 'region'),
    'client.step_up': FoxOperation('POST', '/v1/client/step_up', 'region'),
    'client.step_up.passkey':
        FoxOperation('POST', '/v1/client/step_up/passkey', 'region'),
    'client.step_up.passkey.verify':
        FoxOperation('POST', '/v1/client/step_up/passkey/verify', 'region'),
    'client.password.change':
        FoxOperation('POST', '/v1/client/password', 'region'),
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

  /// Where the user with this [email], [phone], [username] or sign-in box
  /// [identifier] is stored (`POST /v1/client/locate`, SDK contract 0.11
  /// adds [username], flexible identifiers add [identifier]): the region
  /// and the host to send their calls to. Pass exactly one. Fox Login
  /// answers without telling whether an account exists. The sign-in methods
  /// call it for you; [signIn] locates by `username` when the identifier
  /// has no `@` and [FoxAppConfig.usernameSignIn] is on.
  ///
  /// ```dart
  /// final where = await fox.locate(username: 'ada');
  /// print(where.region); // 'EU'
  /// ```
  Future<FoxLocation> locate(
      {String? email,
      String? phone,
      String? username,
      String? identifier}) async {
    final given =
        [email, phone, username, identifier].where((v) => v != null).length;
    if (given != 1) {
      throw ArgumentError(
          'Pass exactly one of email, phone, username or identifier.');
    }
    final body = email != null
        ? {'email': email}
        : phone != null
            ? {'phone': phone}
            : username != null
                ? {'username': username}
                : {'identifier': identifier};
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

  /// The region host for a sign-in box [identifier], read like the server
  /// reads it ([classifyIdentifier] with the application's default calling
  /// code): an email is located by `email`; a phone number by `phone` when
  /// the application takes phone numbers; otherwise by `username` when the
  /// application takes usernames; else the entry host.
  Future<String> _hostForIdentifier(String identifier) async {
    if (identifier.contains('@')) return _hostForEmail(identifier.trim());
    FoxAppConfig? cfg;
    try {
      cfg = await getAppConfig();
    } catch (_) {
      cfg = null;
    }
    final ids = cfg?.identifiers;
    final k = classifyIdentifier(identifier,
        defaultCallingCode: ids?.defaultCallingCode);
    if (k.kind == 'phone' &&
        (cfg?.smsSignIn == true || ids?.enabled('phone') == true)) {
      return _hostForPhone(k.value);
    }
    if (k.kind == 'username' &&
        (cfg?.usernameSignIn == true || ids?.enabled('username') == true)) {
      return _locatedHost(
          'username:${k.value.toLowerCase()}', () => locate(username: k.value));
    }
    return _entryHost();
  }

  /// The body key and host of a call that names the user by exactly one of
  /// [email], [phone] or sign-in box [identifier].
  Future<(Map<String, dynamic>, String)> _addressed(
      {String? email, String? phone, String? identifier}) async {
    final given = [email, phone, identifier].where((v) => v != null).length;
    if (given != 1) {
      throw ArgumentError('Pass exactly one of email, phone or identifier.');
    }
    if (email != null) return ({'email': email}, await _hostForEmail(email));
    if (phone != null) {
      final p = normalizePhone(phone) ?? phone.trim();
      return ({'phone': p}, await _hostForPhone(p));
    }
    return ({'identifier': identifier}, await _hostForIdentifier(identifier!));
  }

  /// Host of the signed-in user's region (the entry host when signed out).
  /// The region the signed-in account lives in: the user's `region`, else
  /// the `rgn` claim of the access token, else the region in the user id
  /// (`usr_tr_…`). `null` when none names one.
  static String? _accountRegion(_StoredSession s) {
    if (s.user.region.trim().isNotEmpty) return s.user.region.toUpperCase();
    final rgn = _rgnOfToken(s.accessToken);
    if (rgn != null) return rgn;
    final m = RegExp(r'^usr_([a-z]{2,8})[0-9]*_').firstMatch(s.user.id);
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

  /// Signs a user up with an [email], a [phone] number and/or a [username]
  /// (at least one; flexible sign-in identifiers). With an email or a phone
  /// number a code is sent (to the email when both are given) and the result
  /// is [FoxSignUpResult.verificationSent] with its `channel`, also when the
  /// value already has an account; finish with [verifySignUp]. With only a
  /// [username] the account is made at once and [FoxSignUpResult.result] is
  /// the sign-in result. [password] may be left out where the application
  /// signs in without one. [profile] holds the values of the application's
  /// user fields (see [getAppConfig]). Labels can't be picked at sign-up
  /// (the server answers `400 labels_not_allowed`); your backend sets them
  /// with the secret key.
  ///
  /// The user is stored in [country]'s region, so the sign-up goes to that
  /// region's host. A malformed [email] (`invalid_email`), [phone]
  /// (`invalid_phone`) or `phone` profile value (`invalid_field`), or no
  /// identifier at all (`missing_identifier`), throws a [FoxLoginException]
  /// with status `0` before anything is sent.
  Future<FoxSignUpResult> signUp({
    String? email,
    String? phone,
    String? username,
    String? password,
    required String country,
    String? name,
    Map<String, Object?>? profile,
  }) async {
    if (email == null && phone == null && username == null) {
      throw const FoxLoginException(
        status: 0,
        code: 'missing_identifier',
        message: 'Enter an email address, a phone number or a username.',
      );
    }
    if (email != null && !isValidEmail(email)) {
      throw const FoxLoginException(
        status: 0,
        code: 'invalid_email',
        message: 'Enter a valid email address.',
        details: {'field': 'email'},
      );
    }
    String? normalizedPhone;
    if (phone != null) {
      normalizedPhone = normalizePhone(phone);
      if (normalizedPhone == null) throw _invalidPhoneIdentifier;
    }
    _checkProfilePhone(profile);
    final body = {
      if (email != null) 'email': email,
      if (normalizedPhone != null) 'phone': normalizedPhone,
      if (username != null) 'username': username,
      if (password != null) 'password': password,
      'country': country,
      if (name != null) 'name': name,
      if (profile != null) 'profile': profile,
    };
    var host = await _signUpHost(country);
    Map<String, dynamic>? json;
    Future<Map<String, dynamic>?> send(String h) =>
        _post<Map<String, dynamic>?>('client.sign_up', body,
            (j) => j is Map ? Map<String, dynamic>.from(j) : null,
            host: h);
    try {
      json = await send(host);
    } on FoxLoginException catch (e) {
      final other = _wrongRegionHost(e);
      if (other == null) rethrow;
      host = other;
      json = await send(host);
    }
    if (email != null) _emailHosts[email.trim().toLowerCase()] = host;
    if (normalizedPhone != null) _emailHosts['phone:$normalizedPhone'] = host;
    final status = json?['status'];
    if (json == null || status == 'verification_sent') {
      return FoxSignUpResult(
        status: 'verification_sent',
        channel: json?['channel'] as String? ??
            (email != null ? 'email' : (phone != null ? 'phone' : null)),
      );
    }
    final result = await _finishSignIn(json, host);
    return FoxSignUpResult(
        status: status is String ? status : 'signed_in', result: result);
  }

  static const _invalidPhoneIdentifier = FoxLoginException(
    status: 0,
    code: 'invalid_phone',
    message: 'Enter an international number such as +905321234567.',
    details: {'field': 'phone'},
  );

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
    return _finishSignIn(json, used);
  }

  /// Reads a sign-in answer that came from [used].
  Future<SignInResult> _finishSignIn(
      Map<String, dynamic> json, String used) async {
    final status = json['status'];
    if (status == 'requirements' ||
        (status == null && json['requirements_token'] is String)) {
      final r = RequirementsRequired.fromJson(json);
      final region = r.user?.region ?? '';
      _requirements = r;
      _requirementsHost = region.isNotEmpty ? await _hostOf(region) : used;
      return r;
    }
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
    _requirements = null;
    _requirementsHost = null;
    await _save(session.user, session.tokens, host: sessionHost);
    return SignInSuccess(session.user);
  }

  /// The open requirements of the last sign-in, or `null`. Its
  /// [RequirementsRequired.requirementsToken] is used by [getProfile],
  /// [updateProfile], the identifier calls and [completeRequirements] while
  /// nobody is fully signed in.
  RequirementsRequired? get pendingRequirements => _requirements;

  /// After the user met the requirements of a [RequirementsRequired]
  /// sign-in (filled in fields with [updateProfile], verified an identifier,
  /// set up 2FA): `POST /v1/client/requirements/complete` with the
  /// requirements token. Resolves to [SignInSuccess] (the full session is
  /// stored), or [RequirementsRequired] again with what is still owed.
  /// Throws `signed_out` (401, status 0 not sent) when there are no open
  /// requirements.
  Future<SignInResult> completeRequirements() async {
    final pending = _requirements;
    if (pending == null) {
      throw const FoxLoginException(
        status: 401,
        code: 'signed_out',
        message: 'There are no requirements to complete; sign in first.',
      );
    }
    final host = _requirementsHost ?? await _entryHost();
    final op = await _resolve('client.requirements.complete', const {});
    try {
      final json = await _send<Map<String, dynamic>>(
        op.method,
        '$host${op.path}',
        {
          'x-fox-publishable-key': _publishableKey,
          'authorization': 'Bearer ${pending.requirementsToken}',
        },
        const <String, dynamic>{},
        (json) => json as Map<String, dynamic>,
      );
      return await _finishSignIn(json, host);
    } on FoxLoginException catch (e) {
      if (e.code != 'requirements_pending') rethrow;
      final d = e.details;
      final next = RequirementsRequired(
        requirements: ((d['requirements'] as List?) ?? pending.requirements)
            .whereType<String>()
            .toList(),
        details: d['details'] is Map
            ? Map<String, dynamic>.from(d['details'] as Map)
            : pending.details,
        requirementsToken: pending.requirementsToken,
        expiresIn: pending.expiresIn,
        user: pending.user,
      );
      _requirements = next;
      return next;
    }
  }

  /// Confirms the verification code sent by [signUp] to the [email] or
  /// [phone] (or the sign-in box [identifier]; pass exactly one). Resolves
  /// to [SignInSuccess] (the session is stored), [MfaRequired] — finish with
  /// [verifyMfa] —, [MfaSetupRequired] or [RequirementsRequired].
  Future<SignInResult> verifySignUp(
      {String? email,
      String? phone,
      String? identifier,
      required String code}) async {
    final (body, host) =
        await _addressed(email: email, phone: phone, identifier: identifier);
    return _completeSignIn('client.sign_up.verify', {...body, 'code': code},
        host: host);
  }

  /// Authenticates a user. Resolves to [SignInSuccess] (the session is
  /// stored) or, when the account has two-factor authentication on,
  /// [MfaRequired] — finish with [verifyMfa].
  ///
  /// Pass [email], or [identifier]: what the user typed in the sign-in box —
  /// an email, a phone number (`+…`, or a national number where the
  /// application sets a default calling code) or a username, read like the
  /// server reads it ([classifyIdentifier]). A wrong or unknown identifier
  /// fails like a wrong password (`401 invalid_credentials`). May also
  /// resolve to [RequirementsRequired].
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
  /// `sendMfaSmsCode` (`package:foxlogin/frontend/mfa.dart`). Stores the new session and returns the signed-in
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

  /// Sends a one-time sign-in code. With [email] the code is emailed
  /// (`POST /v1/client/sign_in/email_code`); with a sign-in box
  /// [identifier] (`POST /v1/client/sign_in/code`) it goes by email or SMS
  /// according to what the identifier is — finish with [verifySignInCode].
  /// Always resolves, also when there is no account.
  Future<void> sendSignInCode({String? email, String? identifier}) async {
    if ((email == null) == (identifier == null)) {
      throw ArgumentError('Pass exactly one of email or identifier.');
    }
    if (email != null) {
      await _post<void>(
        'client.sign_in.email_code',
        {'email': email},
        (_) {},
        host: await _hostForEmail(email),
      );
      return;
    }
    await _post<void>(
      'client.sign_in.code',
      {'identifier': identifier},
      (_) {},
      host: await _hostForIdentifier(identifier!),
    );
  }

  /// Signs in with the code sent by `sendSignInCode(identifier: …)`
  /// (`POST /v1/client/sign_in/code/verify`). Resolves like [signIn].
  Future<SignInResult> verifySignInCode(
      {required String identifier, required String code}) async {
    return _completeSignIn(
        'client.sign_in.code.verify', {'identifier': identifier, 'code': code},
        host: await _hostForIdentifier(identifier));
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
  ///
  /// Pass [email], or a sign-in box [identifier]: an email works as above,
  /// a phone number gets an SMS code.
  Future<String> startPasswordReset(
      {String? email, String? identifier, String? redirectUrl}) async {
    final (body, host) = await _addressed(email: email, identifier: identifier);
    return _status(
      'client.password_reset',
      {
        ...body,
        if (redirectUrl != null && redirectUrl.isNotEmpty)
          'redirect_url': redirectUrl,
      },
      'code_sent',
      host: host,
    );
  }

  /// Sets a new password with the code emailed by [startPasswordReset],
  /// ends all other sessions and signs in. Resolves to [SignInSuccess] or
  /// [MfaRequired], like [signIn].
  Future<SignInResult> confirmPasswordReset(
      {String? email,
      String? identifier,
      required String code,
      required String password}) async {
    final (body, host) = await _addressed(email: email, identifier: identifier);
    return _completeSignIn('client.password_reset.confirm',
        {...body, 'code': code, 'password': password},
        host: host);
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
  ///
  /// While a sign-in waits on [RequirementsRequired] (nobody fully signed
  /// in) it is sent with the requirements token.
  Future<FoxUser> getProfile() async {
    final user = await _restricted<FoxUser>('client.profile.get', null,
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
  ///
  /// An email, phone or username can't be changed here
  /// (`409 identifier_change_2fa_required`, with `details['field']`,
  /// `details['factors']` — the strong factors the account has, empty means
  /// set one up first — and `details['steps']`: `factor`, `new_code`): use
  /// the identifier calls of `package:foxlogin/frontend/identifiers.dart`.
  /// Works with the requirements token like [getProfile].
  Future<FoxUser> updateProfile(
      {String? name, Map<String, Object?>? profile}) async {
    final user = await _restricted<FoxUser>(
      'client.profile.update',
      {
        if (name != null) 'name': name,
        if (profile != null) 'profile': profile,
      },
      (json) => FoxUser.fromJson(json as Map<String, dynamic>),
    );
    await _updateStoredUser(user);
    return user;
  }

  /// A call with the session's access token, or — when nobody is signed
  /// in and a sign-in waits on requirements — with the requirements token at
  /// the host that issued it.
  Future<T> _restricted<T>(
    String operation,
    Map<String, dynamic>? body,
    T Function(dynamic json) parse, {
    Map<String, String> params = const {},
  }) async {
    final token = await getToken();
    final pending = _requirements;
    if (token == null && pending != null) {
      final op = await _resolve(operation, params);
      return _send<T>(
        op.method,
        '${_requirementsHost ?? await _entryHost()}${op.path}',
        {
          'x-fox-publishable-key': _publishableKey,
          'authorization': 'Bearer ${pending.requirementsToken}',
        },
        body,
        parse,
      );
    }
    return _authed<T>(operation, body, parse, params: params);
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

  /// Sign-up in steps (email or phone, code, password), step 1: sends a
  /// six-digit code to [email] or [phone] (or the sign-in box [identifier];
  /// pass exactly one). No user exists yet. Resolves to
  /// `verification_sent`, also when the value already has an account. Sent
  /// to [country]'s region (following one `wrong_region` answer). [signUp]
  /// keeps working; use either. A malformed [email] throws `invalid_email`
  /// (status 0) before anything is sent.
  Future<String> startSignUp(
      {String? email,
      String? phone,
      String? identifier,
      required String country}) async {
    final given = [email, phone, identifier].where((v) => v != null).length;
    if (given != 1) {
      throw ArgumentError('Pass exactly one of email, phone or identifier.');
    }
    if (email != null && !isValidEmail(email)) {
      throw const FoxLoginException(
        status: 0,
        code: 'invalid_email',
        message: 'Enter a valid email address.',
        details: {'field': 'email'},
      );
    }
    String? p;
    if (phone != null) {
      p = normalizePhone(phone);
      if (p == null) throw _invalidPhoneIdentifier;
    }
    final body = {
      if (email != null) 'email': email,
      if (p != null) 'phone': p,
      if (identifier != null) 'identifier': identifier,
      'country': country,
    };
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
    if (email != null) _emailHosts[email.trim().toLowerCase()] = host;
    if (p != null) _emailHosts['phone:$p'] = host;
    if (identifier != null) {
      final k = classifyIdentifier(identifier);
      if (k.kind == 'email') _emailHosts[k.value.toLowerCase()] = host;
      if (k.kind == 'phone') _emailHosts['phone:${k.value}'] = host;
    }
    return status;
  }

  /// Step 2: checks the [code] without using it up, so the form can move on
  /// to the password. Resolves to `code_valid`; a wrong code throws
  /// (`invalid_code`).
  Future<String> checkSignUpCode(
      {String? email,
      String? phone,
      String? identifier,
      required String code}) async {
    final (body, host) =
        await _addressed(email: email, phone: phone, identifier: identifier);
    return _status('client.sign_up.code', {...body, 'code': code}, 'code_valid',
        host: host);
  }

  /// Step 3: creates the account with the [code] and [password] and signs
  /// in. Resolves to [SignInSuccess], [MfaRequired], [MfaSetupRequired] or
  /// [RequirementsRequired], like [signIn]. For a username-only account
  /// pass no [email] / [phone] / [identifier], no [code], the [username] and
  /// the [country]. A malformed `phone` in [profile] throws `invalid_field`
  /// (status 0) before anything is sent.
  Future<SignInResult> completeSignUp({
    String? email,
    String? phone,
    String? identifier,
    String? code,
    String? password,
    String? username,
    String? country,
    String? name,
    Map<String, Object?>? profile,
  }) async {
    _checkProfilePhone(profile);
    final named = [email, phone, identifier].any((v) => v != null);
    final Map<String, dynamic> body;
    final String host;
    if (named) {
      (body, host) =
          await _addressed(email: email, phone: phone, identifier: identifier);
    } else {
      if (username == null || country == null) {
        throw ArgumentError(
            'Pass email, phone or identifier, or username and country.');
      }
      body = const {};
      host = await _signUpHost(country);
    }
    return _completeSignIn(
      'client.sign_up.complete',
      {
        ...body,
        if (code != null) 'code': code,
        if (password != null) 'password': password,
        if (username != null) 'username': username,
        if (country != null) 'country': country,
        if (name != null) 'name': name,
        if (profile != null) 'profile': profile,
      },
      host: host,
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

  /// Ends the session on the server and locally.
  Future<void> signOut() async {
    await _loaded;
    final session = _session;
    final host = await _sessionHost();
    _requirements = null;
    _requirementsHost = null;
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

/// What the feature libraries (`package:foxlogin/frontend/*.dart`) need of
/// the core. Not part of the public API: the public libraries export
/// `src/client.dart` without it.
extension FoxLoginInternal on FoxLoginFrontend {
  String get publishableKey => _publishableKey;
  FoxDiscovery get foxDiscovery => _discovery;
  Future<void> get loaded => _loaded;
  SessionStorage get storage => _storage;
  String get storageKey => _storageKey;
  DateTime now() => _clock();

  /// The `ses_…` id of the stored session; `null` when signed out.
  String? get storedSessionId => _session?.sessionId;

  /// MFA token → host that issued it.
  Map<String, String> get mfaHosts => _mfaHosts;

  FoxLoginException get invalidPhoneError => FoxLoginFrontend._invalidPhone;

  ({String method, String path, String server}) opIn(FoxDiscoveryDocument? doc,
          String operationId, Map<String, String> params) =>
      FoxLoginFrontend._opIn(doc, operationId, params);

  String entryHostNow() => _entryHostNow();
  Future<String> entryHost() => _entryHost();
  Future<String> hostOf(String region) => _hostOf(region);
  Future<String> hostForEmail(String email) => _hostForEmail(email);
  Future<String> hostForPhone(String phone) => _hostForPhone(phone);
  Future<String> hostOfToken(String token, String prefix) =>
      _hostOfToken(token, prefix);
  String? wrongRegionHost(FoxLoginException e) => _wrongRegionHost(e);
  void checkProfilePhone(Map<String, Object?>? profile) =>
      _checkProfilePhone(profile);

  Future<T> postOp<T>(
    String operation,
    Map<String, dynamic>? body,
    T Function(dynamic json) parse, {
    String? host,
  }) =>
      _post<T>(operation, body, parse, host: host);

  Future<T> authedOp<T>(
    String operation,
    Map<String, dynamic>? body,
    T Function(dynamic json) parse, {
    Map<String, String> params = const {},
  }) =>
      _authed<T>(operation, body, parse, params: params);

  /// A call with the access token, or the requirements token while a
  /// sign-in waits on requirements.
  Future<T> restrictedOp<T>(
    String operation,
    Map<String, dynamic>? body,
    T Function(dynamic json) parse, {
    Map<String, String> params = const {},
  }) =>
      _restricted<T>(operation, body, parse, params: params);

  Future<String> hostForIdentifier(String identifier) =>
      _hostForIdentifier(identifier);

  Future<T> mfaCallOp<T>(
    String operation,
    Map<String, dynamic> body,
    T Function(dynamic json) parse, {
    String? mfaToken,
  }) =>
      _mfaCall<T>(operation, body, parse, mfaToken: mfaToken);

  Future<String> statusOp(
          String operation, Map<String, dynamic>? body, String fallback,
          {String? host}) =>
      _status(operation, body, fallback, host: host);

  Future<SignInResult> completeSignIn(
          String operation, Map<String, dynamic>? body,
          {String? host}) =>
      _completeSignIn(operation, body, host: host);

  /// Reads a sign-in answer that came from [host] (stores a session).
  Future<SignInResult> finishSignInJson(
          Map<String, dynamic> json, String host) =>
      _finishSignIn(json, host);

  Future<void> saveSession(FoxUser user, FoxTokenPair tokens, {String? host}) =>
      _save(user, tokens, host: host);

  /// Replaces the stored access token (after a step-up); the refresh token
  /// stays.
  Future<void> replaceAccessToken(String access,
      {required int expiresInSeconds, String? sessionId}) async {
    final s = _session;
    if (s == null) return;
    _session = s.copyWith(
      accessToken: access,
      expiresAtMillis:
          DateTime.now().millisecondsSinceEpoch + expiresInSeconds * 1000,
      sessionId: sessionId,
    );
    await _storage.set(_storageKey, jsonEncode(_session!.toJson()));
    _emit();
  }
}
