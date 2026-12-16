/// Server-side verification of Fox Login session tokens (SDK contract 0.10,
/// section 2). Import `package:foxlogin/server.dart` on your backend.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart' as c;
import 'package:http/http.dart' as http;

import 'discovery.dart' show FoxDiscovery, FoxHostPolicy, discoveryPath;
import 'env.dart';
import 'errors.dart';
import 'third_party/pqcrypto/algos/dilithium/dsa.dart' show MlDsa;
import 'third_party/pqcrypto/algos/dilithium/params.dart' show DilithiumParams;

/// The issuer of Fox Login session tokens.
const foxLoginIssuer = 'https://api.foxlogin.app';

/// The built-in JSON Web Key Set of the Management API.
const foxLoginJwksUrl = '$foxLoginIssuer/.well-known/jwks.json';

const _cacheTtl = Duration(hours: 1);
const _unknownKidCooldown = Duration(seconds: 30);
const _leewaySeconds = 60;
const _ed25519KeyBytes = 32;
const _ed25519SignatureBytes = 64;
const _mlDsa44KeyBytes = 1312;
const _mlDsa44SignatureBytes = 2420;

/// A public key that verifies Fox Login session tokens, with the algorithm it
/// was published for: [edDsaAlg] (Ed25519, 32 bytes, JWK `OKP`/`Ed25519`/`x`) or
/// [mlDsa44Alg] (FIPS 204, 1312 bytes, JWK `AKP`/`ML-DSA-44`/`pub`). A token is
/// only checked with a key of its own `alg`.
class FoxVerificationKey {
  /// The `alg` of Ed25519 tokens.
  static const edDsaAlg = 'EdDSA';

  /// The `alg` of ML-DSA-44 tokens (RFC 9964).
  static const mlDsa44Alg = 'ML-DSA-44';

  /// [edDsaAlg] or [mlDsa44Alg].
  final String algorithm;

  /// The raw public key bytes.
  final Uint8List publicKey;

  FoxVerificationKey._(this.algorithm, List<int> bytes)
      : publicKey = Uint8List.fromList(bytes);

  /// An Ed25519 key from its 32 raw bytes (the JWK `x`).
  factory FoxVerificationKey.ed25519(List<int> raw) {
    if (raw.length != _ed25519KeyBytes) {
      throw ArgumentError('An Ed25519 public key has 32 bytes.');
    }
    return FoxVerificationKey._(edDsaAlg, raw);
  }

  /// An ML-DSA-44 key from its 1312-byte encoding (the JWK `pub`).
  factory FoxVerificationKey.mlDsa44(List<int> encoded) {
    if (encoded.length != _mlDsa44KeyBytes) {
      throw ArgumentError('An ML-DSA-44 public key has 1312 bytes.');
    }
    return FoxVerificationKey._(mlDsa44Alg, encoded);
  }

  @override
  String toString() =>
      'FoxVerificationKey($algorithm, ${publicKey.length} bytes)';
}

/// The claims of a verified Fox Login session token.
class FoxSessionClaims {
  final String iss;

  /// The user id.
  final String sub;

  /// The user's region (`EU`, `TR`, ...).
  final String? rgn;

  /// The application id.
  final String? app;

  /// The intended audience (the application id), present on tokens issued
  /// after fox-operations#3960. Falls back to [app] for tokens issued before
  /// `aud` existed.
  final String? aud;

  /// The session id.
  final String? sid;

  /// Each value is a [String] or a `List<String>`.
  final Map<String, dynamic> labels;
  final int? iat;
  final int exp;

  /// How the user signed in (`pwd`, `otp`, `totp`, `passkey`, ...).
  final List<String> amr;

  /// When the user last signed in or stepped up (Unix seconds).
  final int? authTime;

  /// Whether a second factor was used.
  final bool mfa;
  final int? mfaTime;

  /// Absent when the user has no email address.
  final String? email;
  final bool? emailVerified;

  /// The primary phone number (`phone_number`, opt-in identifier claims).
  final String? phoneNumber;
  final bool? phoneNumberVerified;

  /// The username (`preferred_username`, opt-in identifier claims).
  final String? preferredUsername;

  /// The open requirements of a restricted (requirements) token; empty on a
  /// session token. [FoxTokenVerifier.verify] refuses a token with any.
  final List<String> req;

  /// Every claim as sent.
  final Map<String, dynamic> raw;

  const FoxSessionClaims({
    required this.iss,
    required this.sub,
    required this.rgn,
    required this.app,
    required this.aud,
    required this.sid,
    required this.labels,
    required this.iat,
    required this.exp,
    required this.amr,
    required this.authTime,
    required this.mfa,
    required this.mfaTime,
    required this.email,
    required this.emailVerified,
    this.phoneNumber,
    this.phoneNumberVerified,
    this.preferredUsername,
    this.req = const [],
    required this.raw,
  });
}

class _Cached {
  final Map<String, FoxVerificationKey> keys;
  final DateTime fetchedAt;
  _Cached(this.keys, this.fetchedAt);
}

/// Verifies Fox Login session tokens on a Dart backend (shelf, dart_frog,
/// Serverpod, ...). Mirrors `verifyToken` of the TypeScript reference SDK.
///
/// The key is picked by the token's `kid` from the key sets ([jwksUrls] of
/// [verify]; each cached for an hour, an unknown `kid` fetches them again at
/// most every 30 seconds). The token is refused unless its `alg` is the
/// algorithm that key was published with: EdDSA (Ed25519, checked with
/// `package:cryptography`) or ML-DSA-44 (FIPS 204, RFC 9964: pure ML-DSA with
/// an empty context over `base64url(header).base64url(payload)`, checked with
/// a vendored copy of `package:pqcrypto`, see `lib/src/third_party/pqcrypto`).
/// A token never chooses its algorithm: `none`, `HS256`, `RS256` and anything
/// else is refused before a signature is examined. Then issuer, expiry and
/// not-before (60 s leeway), subject and optionally the application are
/// checked. Failures throw [FoxLoginException] with status 401 and code
/// `invalid_token` (or `wrong_application`), or `jwks_fetch_failed`. A
/// requirements token (a non-empty `req` claim: the sign-in still owes data,
/// a verification or 2FA setup) throws status 403 `requirements_pending`; it
/// is never a signed-in user.
///
/// It only uses public keys: no secret key is needed or accepted.
class FoxTokenVerifier {
  final http.Client _http;
  final DateTime Function() _clock;
  final _cache = <String, _Cached>{};

  /// Where the discovery document is read when [verify] gets no `jwksUrls`
  /// or `keys`; `null` when none is (the built-in key set and issuer).
  final FoxDiscovery? _discovery;

  /// [httpClient] fetches the key sets; [clock] is for tests.
  ///
  /// [discoveryUrl] (a host or the document's full URL) names where the
  /// discovery document (`/.well-known/foxlogin-configuration`) is read: its
  /// `issuer` and `jwks_uris` are then used when [verify] is called without
  /// `jwksUrls`, `keys` or `issuer`. Default: the `FOXLOGIN_BASE_URL`
  /// environment variable (the deployment root, e.g.
  /// `https://api-staging.foxlogin.app`), else none: the built-in
  /// [foxLoginJwksUrl] and [foxLoginIssuer]. The document's host is trusted;
  /// [allowedHosts] adds hosts the document may name besides `foxlogin.app`.
  /// Without a readable document the built-ins are used.
  FoxTokenVerifier({
    http.Client? httpClient,
    DateTime Function()? clock,
    String? discoveryUrl,
    List<String> allowedHosts = const [],
  })  : _http = httpClient ?? http.Client(),
        _clock = clock ?? DateTime.now,
        _discovery = _discoveryFor(
            discoveryUrl ?? foxLoginEnvBaseUrl(), httpClient, allowedHosts);

  static FoxDiscovery? _discoveryFor(
      String? base, http.Client? client, List<String> allowedHosts) {
    if (base == null) return null;
    final u = base.trim().replaceAll(RegExp(r'/+$'), '');
    if (u.isEmpty) return null;
    return FoxDiscovery(
      url: u.endsWith(discoveryPath) ? u : '$u$discoveryPath',
      httpClient: client ?? http.Client(),
      policy: FoxHostPolicy([...allowedHosts, u]),
    );
  }

  /// Verifies [token] and returns its claims, or throws [FoxLoginException].
  ///
  /// [applicationId]: the token's audience (`aud`, or `app` on a token
  /// issued before `aud` existed) must equal it; otherwise refused with
  /// `wrong_application` (401). Every application in a region signs with
  /// the same region key, so without this check a valid signature alone
  /// never says which application issued the token (fox-operations#3960):
  /// a free account in a different application could otherwise produce a
  /// token your backend would accept as one of your own users.
  /// [multiApp]: set `true` instead of [applicationId] only when this
  /// backend deliberately serves more than one Fox Login application and
  /// checks `claims.aud` itself afterward. Neither [applicationId] nor
  /// [multiApp] throws `missing_application_id` (401): a backend must say
  /// explicitly which application(s) it trusts.
  /// [keys]: keys by `kid` instead of fetching a key set (tests, pinned keys).
  /// [algorithm]: `EdDSA` or `ML-DSA-44`; tokens of the other one are refused.
  /// [jwksUrls] and [issuer] default to the discovery document's (see the
  /// constructor), else [foxLoginJwksUrl] and [foxLoginIssuer].
  Future<FoxSessionClaims> verify(
    String token, {
    String? applicationId,
    bool multiApp = false,
    List<String>? jwksUrls,
    Map<String, FoxVerificationKey>? keys,
    String? issuer,
    String? algorithm,
  }) async {
    if (algorithm != null &&
        algorithm != FoxVerificationKey.edDsaAlg &&
        algorithm != FoxVerificationKey.mlDsa44Alg) {
      throw const FoxLoginException(
        status: 0,
        code: 'invalid_option',
        message: 'algorithm must be EdDSA or ML-DSA-44.',
        details: {'field': 'algorithm'},
      );
    }
    final parts = token.split('.');
    if (parts.length != 3) throw _invalid('Malformed token.');

    final header = _parseObject(parts[0], 'header');
    final alg = header['alg'];
    if (alg != FoxVerificationKey.edDsaAlg &&
        alg != FoxVerificationKey.mlDsa44Alg) {
      // Refused before any signature is examined, including alg: none.
      throw _invalid(
          "The token's algorithm is not accepted (EdDSA or ML-DSA-44 only).");
    }
    if (header.containsKey('crit') || header.containsKey('b64')) {
      throw _invalid('The token uses an extension that is not supported.');
    }
    final kid = header['kid'];
    if (kid is! String || kid.isEmpty) {
      throw _invalid('The token has no key id.');
    }
    if (algorithm != null && algorithm != alg) {
      throw _invalid(
          "The application's tokens are signed with $algorithm; this token uses $alg.");
    }

    // Explicit key sets win; then the discovery document; then the built-ins.
    final doc =
        jwksUrls == null && keys == null ? await _discovery?.current() : null;
    final urls = jwksUrls ??
        (doc != null && doc.jwksUris.isNotEmpty
            ? doc.jwksUris
            : const [foxLoginJwksUrl]);
    final trustedIssuer = issuer ?? doc?.issuer ?? foxLoginIssuer;

    final key = await _findKey(kid, keys, urls);
    if (key.algorithm != alg) {
      throw _invalid("The token's algorithm is not the algorithm of its key.");
    }

    final signature = _decodePart(parts[2], 'signature');
    final input = Uint8List.fromList(ascii.encode('${parts[0]}.${parts[1]}'));
    final ok = key.algorithm == FoxVerificationKey.edDsaAlg
        ? await verifyEd25519(key.publicKey, input, signature)
        : verifyMlDsa44(key.publicKey, input, signature);
    if (!ok) throw _invalid('Signature verification failed.');

    final claims =
        _checkClaims(_parseObject(parts[1], 'payload'), trustedIssuer);
    if (applicationId != null) {
      if (applicationId != (claims.aud ?? claims.app)) {
        throw const FoxLoginException(
          status: 401,
          code: 'wrong_application',
          message: 'The token belongs to another application.',
        );
      }
    } else if (!multiApp) {
      // Every application in a region signs with the same region key:
      // without an applicationId (or an explicit multiApp opt-in) a valid
      // signature alone never says which application issued the token
      // (fox-operations#3960).
      throw const FoxLoginException(
        status: 401,
        code: FoxErrorCodes.missingApplicationId,
        message:
            'verify() needs applicationId (or multiApp: true) to know which application\'s tokens to accept.',
      );
    }
    return claims;
  }

  /// Forgets the cached key sets.
  void clearCache() => _cache.clear();

  Future<FoxVerificationKey> _findKey(String kid,
      Map<String, FoxVerificationKey>? keys, List<String> urls) async {
    if (keys != null) {
      return keys[kid] ?? (throw _invalid('Unknown key id.'));
    }
    final now = _clock();
    var fetchable = false;
    for (final url in urls) {
      final cached = _cache[url];
      if (cached != null && now.difference(cached.fetchedAt) < _cacheTtl) {
        final known = cached.keys[kid];
        if (known != null) return known;
      }
      // An unknown kid fetches the set again, but not more often than every
      // 30 seconds: made-up key ids must not make us hammer the endpoint.
      if (cached == null ||
          now.difference(cached.fetchedAt) >= _unknownKidCooldown) {
        fetchable = true;
      }
    }
    if (!fetchable) throw _invalid('Unknown key id.');
    FoxLoginException? failure;
    var answered = false;
    FoxVerificationKey? found;
    for (final url in urls) {
      final cached = _cache[url];
      Map<String, FoxVerificationKey> set;
      if (cached != null &&
          _clock().difference(cached.fetchedAt) < _unknownKidCooldown) {
        set = cached.keys;
      } else {
        try {
          set = await _fetchJwks(url);
        } on FoxLoginException catch (e) {
          failure = e;
          continue;
        }
        _cache[url] = _Cached(set, _clock());
      }
      answered = true;
      found ??= set[kid];
    }
    if (found != null) return found;
    if (!answered && failure != null) throw failure;
    throw _invalid('Unknown key id.');
  }

  Future<Map<String, FoxVerificationKey>> _fetchJwks(String url) async {
    http.Response res;
    try {
      res = await _http
          .get(Uri.parse(url), headers: {'accept': 'application/json'});
    } catch (cause) {
      throw FoxLoginException(
        status: 0,
        code: 'jwks_fetch_failed',
        message: 'Could not fetch the JSON Web Key Set: $cause',
        retryable: true,
      );
    }
    if (res.statusCode != 200) {
      throw FoxLoginException(
        status: res.statusCode,
        code: 'jwks_fetch_failed',
        message: 'The JWKS endpoint returned HTTP ${res.statusCode}.',
        retryable: res.statusCode >= 500,
      );
    }
    return parseJwksKeys(res.body);
  }

  /// Parses a JSON Web Key Set into verification keys by `kid`: Ed25519
  /// (`kty` `OKP`, `crv` `Ed25519`, `x`) and ML-DSA-44 (`kty` `AKP`, `alg`
  /// `ML-DSA-44`, `pub`). Other, non-signing and malformed keys are left out.
  static Map<String, FoxVerificationKey> parseJwksKeys(String jwksJson) {
    Object? root;
    try {
      root = jsonDecode(jwksJson);
    } catch (_) {
      root = null;
    }
    if (root is! Map) {
      throw const FoxLoginException(
        status: 0,
        code: 'jwks_fetch_failed',
        message: 'The JSON Web Key Set is not valid JSON.',
      );
    }
    final result = <String, FoxVerificationKey>{};
    final keys = root['keys'];
    if (keys is! List) return result;
    for (final jwk in keys) {
      if (jwk is! Map) continue;
      final kid = jwk['kid'];
      if (kid is! String || kid.isEmpty) continue;
      if (jwk.containsKey('use') && jwk['use'] != 'sig') continue;
      final alg = jwk['alg'];
      try {
        if (jwk['kty'] == 'OKP' &&
            jwk['crv'] == 'Ed25519' &&
            (!jwk.containsKey('alg') ||
                alg == FoxVerificationKey.edDsaAlg ||
                alg == 'Ed25519')) {
          final x = _base64Url(jwk['x']);
          if (x != null) result[kid] = FoxVerificationKey.ed25519(x);
        } else if (jwk['kty'] == 'AKP' &&
            alg == FoxVerificationKey.mlDsa44Alg) {
          final pub = _base64Url(jwk['pub']);
          if (pub != null) result[kid] = FoxVerificationKey.mlDsa44(pub);
        }
      } on ArgumentError {
        // A malformed key is left out; a token naming it is an unknown key.
      }
    }
    return result;
  }

  /// Ed25519 (RFC 8032) over [signingInput].
  static Future<bool> verifyEd25519(
      List<int> key, List<int> signingInput, List<int> signature) async {
    if (key.length != _ed25519KeyBytes ||
        signature.length != _ed25519SignatureBytes) {
      return false;
    }
    try {
      return await c.Ed25519().verify(
        signingInput,
        signature: c.Signature(signature,
            publicKey: c.SimplePublicKey(key, type: c.KeyPairType.ed25519)),
      );
    } catch (_) {
      return false;
    }
  }

  /// RFC 9964: pure ML-DSA-44 with an empty context over
  /// `base64url(header).base64url(payload)`.
  static bool verifyMlDsa44(
      List<int> key, List<int> signingInput, List<int> signature) {
    if (key.length != _mlDsa44KeyBytes) {
      throw _invalid('The ML-DSA-44 key has the wrong length.');
    }
    if (signature.length != _mlDsa44SignatureBytes) {
      throw _invalid('The signature has the wrong length.');
    }
    try {
      return MlDsa.verify(
        Uint8List.fromList(key),
        Uint8List.fromList(signingInput),
        Uint8List.fromList(signature),
        DilithiumParams.mlDsa44,
        ctx: Uint8List(0),
      );
    } catch (_) {
      return false;
    }
  }

  /// Before a sensitive action: throws [FoxLoginException] `step_up_required`
  /// (403, `details['factor']` `password` or `mfa`) unless [claims] show a
  /// recent and strong enough sign-in. A token without `auth_time` is not
  /// fresh.
  static void requireFreshAuth(
    FoxSessionClaims claims, {
    Duration? maxAge,
    bool mfa = false,
    Duration? mfaMaxAge,
    DateTime? now,
  }) {
    final t = (now ?? DateTime.now()).millisecondsSinceEpoch ~/ 1000;
    bool recent(int? at, Duration limit) =>
        at != null && at > 0 && t - at <= limit.inSeconds;
    if (maxAge != null && !recent(claims.authTime, maxAge)) {
      throw _stepUp('password', 'Confirm it is you to continue.');
    }
    if (mfa || mfaMaxAge != null) {
      if (!claims.mfa) {
        throw _stepUp('mfa', 'This action needs two-factor authentication.');
      }
      if (mfaMaxAge != null && !recent(claims.mfaTime, mfaMaxAge)) {
        throw _stepUp('mfa', 'Confirm your two-factor code to continue.');
      }
    }
  }

  static FoxLoginException _stepUp(String factor, String message) =>
      FoxLoginException(
        status: 403,
        code: 'step_up_required',
        message: message,
        details: {'factor': factor},
      );

  FoxSessionClaims _checkClaims(Map<String, dynamic> p, String issuer) {
    final now = _clock().millisecondsSinceEpoch ~/ 1000;
    final iss = p['iss'];
    if (iss is! String || iss != issuer) throw _invalid('Unexpected issuer.');
    final exp = p['exp'];
    if (exp is! int) throw _invalid('The token has no expiry.');
    if (now - _leewaySeconds >= exp) throw _invalid('Token has expired.');
    if (p.containsKey('nbf')) {
      final nbf = p['nbf'];
      if (nbf is! int || nbf - _leewaySeconds > now) {
        throw _invalid('The token is not valid yet.');
      }
    }
    final sub = p['sub'];
    if (sub is! String || sub.isEmpty) {
      throw _invalid('The token has no subject.');
    }
    String? str(String k) => p[k] is String ? p[k] as String : null;
    int? integer(String k) => p[k] is int ? p[k] as int : null;
    final labels = <String, dynamic>{};
    final rawLabels = p['labels'];
    if (rawLabels is Map) {
      rawLabels.forEach((k, v) {
        if (k is! String) return;
        if (v is String) {
          labels[k] = v;
        } else if (v is List) {
          labels[k] = List<String>.unmodifiable(v.whereType<String>());
        }
      });
    }
    final amr = p['amr'];
    final rawReq = p['req'];
    final req = rawReq is List
        ? List<String>.unmodifiable(rawReq.whereType<String>())
        : const <String>[];
    if (req.isNotEmpty || (rawReq is List && rawReq.isNotEmpty)) {
      // A sign-in that still has requirements: never a signed-in user.
      throw FoxLoginException(
        status: 403,
        code: 'requirements_pending',
        message:
            'This sign-in still has requirements to meet; the token only works for meeting them.',
        details: {'requirements': req},
      );
    }
    return FoxSessionClaims(
      iss: iss,
      sub: sub,
      rgn: str('rgn'),
      app: str('app'),
      aud: str('aud'),
      sid: str('sid'),
      labels: Map.unmodifiable(labels),
      iat: integer('iat'),
      exp: exp,
      amr: amr is List ? List.unmodifiable(amr.whereType<String>()) : const [],
      authTime: integer('auth_time'),
      mfa: p['mfa'] == true,
      mfaTime: integer('mfa_time'),
      email: str('email'),
      emailVerified:
          p['email_verified'] is bool ? p['email_verified'] as bool : null,
      phoneNumber: str('phone_number'),
      phoneNumberVerified: p['phone_number_verified'] is bool
          ? p['phone_number_verified'] as bool
          : null,
      preferredUsername: str('preferred_username'),
      req: req,
      raw: Map.unmodifiable(p),
    );
  }
}

Map<String, dynamic> _parseObject(String part, String what) {
  final bytes = _decodePart(part, what);
  Object? node;
  try {
    node = jsonDecode(utf8.decode(bytes));
  } catch (_) {
    node = null;
  }
  if (node is! Map<String, dynamic>) throw _invalid('Malformed token $what.');
  return node;
}

final _base64UrlChars = RegExp(r'^[A-Za-z0-9_-]+$');

Uint8List? _base64Url(Object? s) {
  if (s is! String || !_base64UrlChars.hasMatch(s)) return null;
  try {
    return base64Url.decode(base64Url.normalize(s));
  } on FormatException {
    return null;
  }
}

Uint8List _decodePart(String part, String what) =>
    _base64Url(part) ?? (throw _invalid('Malformed token $what.'));

FoxLoginException _invalid(String message) =>
    FoxLoginException(status: 401, code: 'invalid_token', message: message);
