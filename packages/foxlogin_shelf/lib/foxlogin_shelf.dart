/// Shelf middleware for Fox Login. A separate package, so `package:foxlogin`
/// users who do not use shelf never depend on it.
///
/// ```dart
/// import 'package:foxlogin/server.dart';
/// import 'package:foxlogin_shelf/foxlogin_shelf.dart';
///
/// final auth = FoxRequestAuth(applicationId: 'app_123');
/// final handler = const Pipeline()
///     .addMiddleware(requireAuth(auth))
///     .addHandler((request) => Response.ok(request.foxUser!.sub));
/// final admin = const Pipeline()
///     .addMiddleware(requireAuth(auth))
///     .addMiddleware(requireRole('admin'))
///     .addHandler(adminHandler);
/// ```
///
/// The token is read from `Authorization: Bearer …`, else from the
/// `foxlogin_token` cookie. Without a valid token the answer is `401` with
/// `{"error": {"code", "message"}}`; without the role, `403` (`forbidden`).
library;

import 'package:foxlogin/server.dart';
import 'package:shelf/shelf.dart';

export 'package:foxlogin/server.dart'
    show
        FoxRequestAuth,
        FoxSessionClaims,
        FoxSessionClaimsRoles,
        FoxLoginException;

/// The key of the verified claims in `request.context`.
const foxUserContextKey = 'foxlogin.user';

/// The verified claims on a request.
extension FoxShelfRequest on Request {
  /// The claims verified by [requireAuth] or [optionalAuth], or `null`
  /// (signed out, or no middleware).
  FoxSessionClaims? get foxUser =>
      context[foxUserContextKey] as FoxSessionClaims?;
}

Response _answer(FoxLoginException e) => Response(
      e.status >= 400 && e.status < 600 ? e.status : 500,
      body: FoxRequestAuth.errorBody(e),
      headers: {'content-type': 'application/json'},
    );

Middleware _middleware(FoxRequestAuth auth, bool optional) =>
    (Handler inner) => (Request request) async {
          FoxSessionClaims? claims;
          try {
            claims = await auth.authenticate(
                authorization: request.headers['authorization'],
                cookie: request.headers['cookie']);
          } on FoxLoginException catch (e) {
            if (!optional || (e.status != 401 && e.status != 403)) {
              return _answer(e);
            }
          }
          return inner(request.change(context: {foxUserContextKey: claims}));
        };

/// Answers `401` (`{"error": {"code", "message"}}`) without a valid token;
/// else sets `request.foxUser` and goes on.
Middleware requireAuth(FoxRequestAuth auth) => _middleware(auth, false);

/// Sets `request.foxUser` to the claims, or to `null` without a valid token,
/// and always goes on.
Middleware optionalAuth(FoxRequestAuth auth) => _middleware(auth, true);

/// Put after [requireAuth] or [optionalAuth]: answers `401` without verified
/// claims and `403` (`forbidden`) unless they have [role]
/// ([FoxSessionClaimsRoles.hasRole]: the `roles` or `role` label).
Middleware requireRole(String role) => (Handler inner) => (Request request) {
      final claims = request.foxUser;
      if (claims == null) return _answer(FoxRequestAuth.signedOut);
      if (!claims.hasRole(role)) return _answer(FoxRequestAuth.forbidden(role));
      return inner(request);
    };
