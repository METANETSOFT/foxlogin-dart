/// The deployment's discovery document (`/.well-known/foxlogin-configuration`):
/// which servers exist and which server answers which operation.
library;

import 'dart:async';
import 'dart:convert';

import 'package:http/http.dart' as http;

import 'storage.dart';

/// Path of the discovery document on every Fox Login host.
const discoveryPath = '/.well-known/foxlogin-configuration';

/// One operation of the Fox Login API, by its `operationId`.
class FoxOperation {
  /// `GET`, `POST`, `PUT`, `PATCH` or `DELETE`.
  final String method;

  /// Full path with `{name}` placeholders, e.g. `/v1/client/passkeys/{passkey_id}`.
  final String path;

  /// Kind of server: `management`, `region`, `hosted` or `callback`.
  final String server;

  /// Other kinds of server that answer the same path.
  final List<String> also;

  const FoxOperation(this.method, this.path, this.server,
      [this.also = const []]);
}

/// One region of the deployment.
class FoxRegionInfo {
  /// Base URL of the region, e.g. `https://eu.auth.foxlogin.app`.
  final String host;

  /// The region's key set.
  final String? jwksUri;

  /// `active` today; a status this SDK does not know gets no new sign-ins.
  final String status;

  const FoxRegionInfo(
      {required this.host, this.jwksUri, this.status = 'active'});

  bool get isActive => status == 'active';
}

/// A parsed and checked discovery document (format `version` 1).
class FoxDiscoveryDocument {
  final int version;
  final String issuer;
  final String managementApi;
  final String? callback;
  final String? defaultRegion;

  /// Region code (upper case) → region.
  final Map<String, FoxRegionInfo> regions;
  final List<String> jwksUris;

  /// `operationId` → operation.
  final Map<String, FoxOperation> operations;

  const FoxDiscoveryDocument({
    required this.version,
    required this.issuer,
    required this.managementApi,
    this.callback,
    this.defaultRegion,
    required this.regions,
    required this.jwksUris,
    required this.operations,
  });

  static const _methods = {'GET', 'POST', 'PUT', 'PATCH', 'DELETE'};

  /// Parses [json]; `null` when it is not a document of a version this SDK
  /// knows. Unknown fields are ignored.
  static FoxDiscoveryDocument? tryParse(Object? json) {
    if (json is! Map) return null;
    if (json['version'] != 1) return null;
    final management = json['management_api'];
    final regionsJson = json['regions'];
    final opsJson = json['operations'];
    if (management is! String || regionsJson is! Map || opsJson is! Map) {
      return null;
    }
    final regions = <String, FoxRegionInfo>{};
    for (final e in regionsJson.entries) {
      final v = e.value;
      if (e.key is! String || v is! Map || v['host'] is! String) return null;
      final jwks = v['jwks_uri'];
      final status = v['status'];
      regions[(e.key as String).toUpperCase()] = FoxRegionInfo(
        host: _trim(v['host'] as String),
        jwksUri: jwks is String ? jwks : null,
        status: status is String ? status : 'active',
      );
    }
    final ops = <String, FoxOperation>{};
    for (final e in opsJson.entries) {
      final v = e.value;
      if (e.key is! String || v is! Map) return null;
      final method = v['method'];
      final path = v['path'];
      final server = v['server'];
      if (method is! String ||
          !_methods.contains(method.toUpperCase()) ||
          path is! String ||
          !path.startsWith('/') ||
          server is! String) {
        return null;
      }
      final also = v['also'];
      ops[e.key as String] = FoxOperation(
        method.toUpperCase(),
        path,
        server,
        also is List ? also.whereType<String>().toList() : const [],
      );
    }
    final jwksJson = json['jwks_uris'];
    final jwksUris = jwksJson is List
        ? jwksJson.whereType<String>().toList()
        : [
            for (final r in regions.values)
              if (r.jwksUri != null) r.jwksUri!
          ];
    final issuer = json['issuer'];
    final callback = json['callback'];
    final defaultRegion = json['default_region'];
    return FoxDiscoveryDocument(
      version: 1,
      issuer: issuer is String ? issuer : 'https://api.foxlogin.app',
      managementApi: _trim(management),
      callback: callback is String ? _trim(callback) : null,
      defaultRegion:
          defaultRegion is String ? defaultRegion.toUpperCase() : null,
      regions: regions,
      jwksUris: jwksUris,
      operations: ops,
    );
  }

  /// Every URL the SDK would send something to: the Management API, the
  /// region hosts and the key sets.
  Iterable<String> get checkedUrls sync* {
    yield managementApi;
    for (final r in regions.values) {
      yield r.host;
      if (r.jwksUri != null) yield r.jwksUri!;
    }
    yield* jwksUris;
  }

  static String _trim(String url) => url.replaceAll(RegExp(r'/+$'), '');
}

/// Which hosts a discovery document may name: `https` under `foxlogin.app`,
/// plus the entries the developer trusted explicitly.
class FoxHostPolicy {
  final List<({String scheme, String host})> _entries;

  /// [trusted] entries are `host` (https) or `scheme://host[:port]`; a name
  /// under an entry's host matches too, the port is ignored.
  FoxHostPolicy(Iterable<String> trusted)
      : _entries = [
          for (final t in trusted)
            if (_entry(t) case final e?) e
        ];

  static ({String scheme, String host})? _entry(String raw) {
    final text = raw.trim();
    if (text.isEmpty) return null;
    final uri = Uri.tryParse(text.contains('://') ? text : 'https://$text');
    if (uri == null || uri.host.isEmpty) return null;
    return (scheme: uri.scheme.toLowerCase(), host: uri.host.toLowerCase());
  }

  /// Whether [url] may be used.
  bool allows(String url) {
    final uri = Uri.tryParse(url);
    if (uri == null || uri.host.isEmpty || uri.userInfo.isNotEmpty) {
      return false;
    }
    final scheme = uri.scheme.toLowerCase();
    final host = uri.host.toLowerCase();
    if (scheme == 'https' &&
        (host == 'foxlogin.app' || host.endsWith('.foxlogin.app'))) {
      return true;
    }
    if (scheme == 'http' && host != 'localhost' && host != '127.0.0.1') {
      return false;
    }
    if (scheme != 'http' && scheme != 'https') return false;
    return _entries.any((e) =>
        e.scheme == scheme && (host == e.host || host.endsWith('.${e.host}')));
  }

  /// Whether every host [doc] names passes.
  bool allowsDocument(FoxDiscoveryDocument doc) =>
      doc.checkedUrls.every(allows);
}

/// Fetches, checks and caches the discovery document of one client.
///
/// A failed fetch never fails a call: the last good copy is used, and
/// without one the caller's built-in defaults (`null` here).
class FoxDiscovery {
  /// The document's URL.
  final String url;
  final http.Client _http;
  final SessionStorage? _storage;
  final FoxHostPolicy policy;
  final DateTime Function() _now;

  /// No new fetch this long after a failed one.
  static const failureCooldown = Duration(seconds: 30);

  /// A fetch that takes longer fails.
  static const fetchTimeout = Duration(seconds: 5);

  /// `max-age` when the answer names none.
  static const defaultMaxAge = Duration(seconds: 300);

  FoxDiscoveryDocument? _doc;
  String? _etag;
  DateTime? _fetchedAt;
  Duration _maxAge = defaultMaxAge;
  DateTime? _failedAt;
  Future<FoxDiscoveryDocument?>? _inflight;
  Future<void>? _storedLoad;

  FoxDiscovery({
    required this.url,
    required http.Client httpClient,
    required this.policy,
    SessionStorage? storage,
    DateTime Function()? clock,
  })  : _http = httpClient,
        _storage = storage,
        _now = clock ?? DateTime.now;

  String get _storageKey => 'foxlogin:discovery:$url';

  /// The copy held right now (no fetch); `null` when there is none.
  FoxDiscoveryDocument? get document => _doc;

  bool get _coolingDown =>
      _failedAt != null && _now().difference(_failedAt!) < failureCooldown;

  /// The document to use for a call: a fresh copy as is; a stale copy as is
  /// while it is revalidated in the background; without a copy, the result
  /// of one fetch (`null` when it failed: use the built-ins).
  Future<FoxDiscoveryDocument?> current() async {
    await (_storedLoad ??= _loadStored());
    final doc = _doc;
    if (doc != null) {
      if (_now().isAfter(_fetchedAt!.add(_maxAge)) && !_coolingDown) {
        unawaited(refresh());
      }
      return doc;
    }
    if (_coolingDown) return null;
    return refresh();
  }

  /// Fetches the document now (joins a fetch already running). Resolves to
  /// the copy in use afterwards.
  Future<FoxDiscoveryDocument?> refresh() {
    return _inflight ??= _fetch().whenComplete(() => _inflight = null);
  }

  Future<FoxDiscoveryDocument?> _fetch() async {
    try {
      final request = http.Request('GET', Uri.parse(url))
        ..headers['accept'] = 'application/json';
      if (_doc != null && _etag != null) {
        request.headers['if-none-match'] = _etag!;
      }
      final res = await http.Response.fromStream(
              await _http.send(request).timeout(fetchTimeout))
          .timeout(fetchTimeout);
      if (res.statusCode == 304 && _doc != null) {
        _fetchedAt = _now();
        final cc = res.headers['cache-control'];
        if (cc != null) _maxAge = _maxAgeOf(cc);
        _failedAt = null;
        await _persist();
        return _doc;
      }
      if (res.statusCode != 200) throw StateError('HTTP ${res.statusCode}');
      final doc = FoxDiscoveryDocument.tryParse(jsonDecode(res.body));
      if (doc == null || !policy.allowsDocument(doc)) {
        throw StateError('not a usable discovery document');
      }
      _doc = doc;
      _etag = res.headers['etag'];
      _fetchedAt = _now();
      _maxAge = _maxAgeOf(res.headers['cache-control']);
      _failedAt = null;
      await _persist();
    } catch (_) {
      _failedAt = _now();
    }
    return _doc;
  }

  static Duration _maxAgeOf(String? cacheControl) {
    if (cacheControl == null) return defaultMaxAge;
    final cc = cacheControl.toLowerCase();
    if (cc.contains('no-store') || cc.contains('no-cache')) {
      return Duration.zero;
    }
    final m = RegExp(r'max-age\s*=\s*(\d+)').firstMatch(cc);
    return m == null
        ? defaultMaxAge
        : Duration(seconds: int.parse(m.group(1)!));
  }

  Future<void> _persist() async {
    final storage = _storage;
    final doc = _doc;
    if (storage == null || doc == null) return;
    try {
      await storage.set(
          _storageKey,
          jsonEncode({
            'etag': _etag,
            'fetched_at_ms': _fetchedAt!.millisecondsSinceEpoch,
            'max_age': _maxAge.inSeconds,
            'document': _raw(doc),
          }));
    } catch (_) {
      // A copy that cannot be stored is still used from memory.
    }
  }

  Future<void> _loadStored() async {
    final storage = _storage;
    if (storage == null || _doc != null) return;
    try {
      final raw = await storage.get(_storageKey);
      if (raw == null) return;
      final stored = jsonDecode(raw) as Map<String, dynamic>;
      final doc = FoxDiscoveryDocument.tryParse(stored['document']);
      if (doc == null || !policy.allowsDocument(doc)) return;
      _doc = doc;
      _etag = stored['etag'] as String?;
      _fetchedAt = DateTime.fromMillisecondsSinceEpoch(
          (stored['fetched_at_ms'] as num).toInt());
      _maxAge = Duration(seconds: (stored['max_age'] as num).toInt());
    } catch (_) {
      // An unreadable stored copy is ignored.
    }
  }

  static Map<String, dynamic> _raw(FoxDiscoveryDocument d) => {
        'version': d.version,
        'issuer': d.issuer,
        'management_api': d.managementApi,
        if (d.callback != null) 'callback': d.callback,
        if (d.defaultRegion != null) 'default_region': d.defaultRegion,
        'regions': {
          for (final e in d.regions.entries)
            e.key: {
              'host': e.value.host,
              if (e.value.jwksUri != null) 'jwks_uri': e.value.jwksUri,
              'status': e.value.status,
            }
        },
        'jwks_uris': d.jwksUris,
        'operations': {
          for (final e in d.operations.entries)
            e.key: {
              'method': e.value.method,
              'path': e.value.path,
              'server': e.value.server,
              if (e.value.also.isNotEmpty) 'also': e.value.also,
            }
        },
      };
}

/// Fills `{name}` placeholders of [path] with [params], each value
/// percent-encoded as one path segment. Throws [ArgumentError] naming a
/// missing parameter.
String fillPath(String path, Map<String, String> params) {
  return path.replaceAllMapped(RegExp(r'\{([^}]+)\}'), (m) {
    final value = params[m.group(1)!];
    if (value == null) throw ArgumentError(m.group(1));
    return _encodeSegment(value);
  });
}

String _encodeSegment(String value) {
  final out = StringBuffer();
  for (final b in utf8.encode(value)) {
    final c = String.fromCharCode(b);
    if (RegExp(r'[A-Za-z0-9\-._~]').hasMatch(c)) {
      out.write(c);
    } else {
      out.write('%${b.toRadixString(16).toUpperCase().padLeft(2, '0')}');
    }
  }
  return out.toString();
}
