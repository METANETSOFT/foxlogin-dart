# foxlogin_shelf

[Shelf](https://pub.dev/packages/shelf) middleware for [Fox Login](https://foxlogin.app):
verifies the access token of each request and gives handlers the verified claims. It is a
separate package so that `package:foxlogin` users who do not use shelf never depend on it.

```dart
import 'package:foxlogin/server.dart';
import 'package:foxlogin_shelf/foxlogin_shelf.dart';
import 'package:shelf/shelf.dart';

final auth = FoxRequestAuth(applicationId: 'app_123');

final api = const Pipeline()
    .addMiddleware(requireAuth(auth)) // 401 without a valid token
    .addHandler((request) => Response.ok(request.foxUser!.sub));

final admin = const Pipeline()
    .addMiddleware(requireAuth(auth))
    .addMiddleware(requireRole('admin')) // 403 without the "admin" role
    .addHandler((request) => Response.ok('hi'));
```

The token is read from `Authorization: Bearer …`, else from the `foxlogin_token` cookie
(`FoxRequestAuth(cookieName: null)` reads the header only). Errors are answered as
`{"error": {"code", "message"}}`: `401 signed_out`, `401 invalid_token`,
`401 wrong_application`, `403 requirements_pending`, `403 forbidden`. `optionalAuth` goes on
signed out with `request.foxUser == null`. A role is a value of the user's `roles` (or `role`)
label, which your backend sets with the Management API.
