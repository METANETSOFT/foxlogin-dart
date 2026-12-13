/// Official Fox Login client SDK: sign up, sign in, sessions and an
/// observable auth state for Dart and Flutter apps.
///
/// This library is the all-in-one frontend: [FoxLoginClient] with every
/// feature as a method. For a smaller app import
/// `package:foxlogin/frontend.dart` ([FoxLoginFrontend]) and only the
/// feature libraries you use (`package:foxlogin/frontend/<feature>.dart`).
library foxlogin;

export 'frontend.dart';
export 'frontend/hosted.dart';
export 'frontend/identifiers.dart';
export 'frontend/invitations.dart';
export 'frontend/magic_link.dart';
export 'frontend/mfa.dart';
export 'frontend/passkeys.dart';
export 'frontend/sms.dart';
export 'frontend/social.dart';
export 'src/full.dart';
