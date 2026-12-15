import 'dart:convert';

import 'errors.dart';
import 'server.dart';

/// The cookie [FoxRequestAuth] reads the access token from when a request has
/// no `Authorization: Bearer` header.
const foxLoginDefaultCookie = 'foxlogin_token';

final _bearer =
    RegExp(r'^Bearer[ \t]+([A-Za-z0-9._~+/-]+=*)[ \t]*$', caseSensitive: false);

/// Reads and verifies the Fox Login access token of an incoming request, for
/// any server framework. It is the core of `package:foxlogin_shelf` and
/// imports no framework itself.
///
/// ```dart
/// final auth = FoxRequestAuth(applicationId: 'app_123');
/// final claims = await auth.authenticate(
///     authorization: request.headers['authorization'],
///     cookie: request.headers['cookie']);
/// ```
///
/// The token is read from `Authorization: Bearer …`, else from the
/// `foxlogin_token` cookie. A missing token throws [FoxLoginException]
/// `401 signed_out`; a bad one the verifier's error (`401 invalid_token`,
/// `wrong_application`, `403 requirements_pending`); a key set that cannot be
/// read is `503`.
class FoxRequestAuth {
  /// The application whose tokens are accepted (`aud`, else `app`).
  final String? applicationId;

  /// Accept tokens of any of your applications and check `claims.aud`
  /// yourself (see [FoxTokenVerifier.verify]).
  final bool multiApp;

  /// The cookie to read the token from without an `Authorization` header;
  /// `null` reads the header only.
  final String? cookieName;

  /// Verifies tokens and caches the key sets; share one per process.
  final FoxTokenVerifier verifier;

  final Map<String, FoxVerificationKey>? _keys;
  final List<String>? _jwksUrls;
  final String? _issuer;
  final String? _algorithm;

  /// [keys], [jwksUrls], [issuer] and [algorithm] are passed to
  /// [FoxTokenVerifier.verify].
  FoxRequestAuth({
    this.applicationId,
    this.multiApp = false,
    this.cookieName = foxLoginDefaultCookie,
    FoxTokenVerifier? verifier,
    Map<String, FoxVerificationKey>? keys,
    List<String>? jwksUrls,
    String? issuer,
    String? algorithm,
  })  : verifier = verifier ?? FoxTokenVerifier(),
        _keys = keys,
        _jwksUrls = jwksUrls,
        _issuer = issuer,
        _algorithm = algorithm;

  /// The access token of a request, from its `Authorization` and `Cookie`
  /// header values: the bearer token first, then the cookie.
  String? tokenOf({String? authorization, String? cookie}) {
    final m = _bearer.firstMatch(authorization ?? '');
    if (m != null) return m.group(1);
    final name = cookieName;
    if (cookie == null || name == null) return null;
    for (final part in cookie.split(';')) {
      final i = part.indexOf('=');
      if (i < 0 || part.substring(0, i).trim() != name) continue;
      var v = part.substring(i + 1).trim();
      if (v.length >= 2 && v.startsWith('"') && v.endsWith('"')) {
        v = v.substring(1, v.length - 1);
      }
      try {
        final decoded = Uri.decodeComponent(v);
        return decoded.isEmpty ? null : decoded;
      } on ArgumentError {
        return null;
      }
    }
    return null;
  }

  /// The verified claims of a request's token, or throws [FoxLoginException]
  /// with the status to answer with (see the class description).
  Future<FoxSessionClaims> authenticate(
      {String? authorization, String? cookie}) async {
    final token = tokenOf(authorization: authorization, cookie: cookie);
    if (token == null) throw signedOut;
    try {
      return await verifier.verify(
        token,
        applicationId: applicationId,
        multiApp: multiApp,
        keys: _keys,
        jwksUrls: _jwksUrls,
        issuer: _issuer,
        algorithm: _algorithm,
      );
    } on FoxLoginException catch (e) {
      if (e.status == 401 || e.status == 403) rethrow;
      // The key set could not be read: not the user's fault.
      throw FoxLoginException(
          status: 503,
          code: e.code,
          message: e.message,
          retryable: true,
          details: e.details);
    } on FormatException {
      throw const FoxLoginException(
          status: 401, code: 'invalid_token', message: 'Invalid token.');
    }
  }

  /// `401 signed_out`: the request has no token.
  static const signedOut = FoxLoginException(
      status: 401, code: 'signed_out', message: 'Sign in first.');

  /// `403 forbidden`: the claims lack [role].
  static FoxLoginException forbidden(String role) => FoxLoginException(
      status: 403, code: 'forbidden', message: 'This needs the "$role" role.');

  /// The JSON body of an error answer, in the shape of Fox Login's own
  /// errors: `{"error": {"code": …, "message": …}}`.
  static String errorBody(FoxLoginException e) => jsonEncode({
        'error': {'code': e.code, 'message': e.message}
      });
}

/// Role checks on verified claims.
extension FoxSessionClaimsRoles on FoxSessionClaims {
  /// Whether the claims carry [role] in their `roles` or `role` label (a
  /// string or a list of strings). Labels are set by your backend with the
  /// Management API; users cannot pick them.
  bool hasRole(String role) {
    for (final key in const ['roles', 'role']) {
      final v = labels[key];
      if (v == role || (v is List && v.contains(role))) return true;
    }
    return false;
  }
}
