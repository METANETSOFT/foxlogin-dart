/// Fox Login, frontend side: the core client for apps (Flutter, web,
/// desktop) with the publishable key (`pk_live_…`).
///
/// ```dart
/// import 'package:foxlogin/frontend.dart';
///
/// final fox = FoxLoginFrontend(publishableKey: 'pk_live_eu_...');
/// ```
///
/// [FoxLoginFrontend] has sign-up (one call and in steps), password and
/// email-code sign-in, password reset, the second sign-in step with a code,
/// tokens, profile and sign-out. Every other feature is its own library of
/// extension methods on it, so an app that does not import a feature does
/// not carry it after compilation:
///
/// | Library | Feature |
/// |---|---|
/// | `package:foxlogin/frontend/social.dart` | Google, Microsoft, GitHub, Apple; the social return page |
/// | `package:foxlogin/frontend/magic_link.dart` | sign-in links by email |
/// | `package:foxlogin/frontend/passkeys.dart` | passkeys |
/// | `package:foxlogin/frontend/mfa.dart` | authenticator app, SMS second factor, step-up |
/// | `package:foxlogin/frontend/sms.dart` | sign-in with an SMS code |
/// | `package:foxlogin/frontend/hosted.dart` | the hosted sign-in pages |
/// | `package:foxlogin/frontend/invitations.dart` | invitation links |
/// | `package:foxlogin/frontend/identifiers.dart` | add / change / delete a user's email, phone, username |
///
/// `FoxLoginClient` from `package:foxlogin/foxlogin.dart` is the same client
/// with every feature as a method. Server code (token verification) is in
/// `package:foxlogin/server.dart`.
library foxlogin.frontend;

export 'src/client.dart' hide FoxLoginInternal;
export 'src/discovery.dart';
export 'src/env.dart';
export 'src/errors.dart';
export 'src/identifier_models.dart';
export 'src/models.dart';
export 'src/storage.dart';
export 'src/validate.dart';
