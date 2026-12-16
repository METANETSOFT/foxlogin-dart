/// Fox Login frontend feature: sign-in with a code sent by SMS.
///
/// ```dart
/// import 'package:foxlogin/frontend.dart';
/// import 'package:foxlogin/frontend/sms.dart';
///
/// await fox.sendSmsCode(phone: '+905321234567');
/// await fox.signInWithSms(phone: '+905321234567', code: code);
/// ```
library foxlogin.frontend.sms;

import '../src/client.dart';
import '../src/models.dart';
import '../src/validate.dart';

/// SMS sign-in on [FoxLoginFrontend].
extension FoxSms on FoxLoginFrontend {
  /// SMS sign-in, step 1: sends a 6-digit code to the user with this
  /// [phone] number (international format, e.g. `+905321234567`). Always
  /// resolves, also when no account has the number. Needs SMS sign-in
  /// turned on for the application. A malformed number throws
  /// `invalid_field` (status 0) before anything is sent.
  Future<void> sendSmsCode({required String phone}) async {
    final normalized = normalizePhone(phone);
    if (normalized == null) throw invalidPhoneError;
    await postOp<void>(
      'client.sign_in.sms',
      {'phone': normalized},
      (_) {},
      host: await hostForPhone(normalized),
    );
  }

  /// SMS sign-in, step 2: the [code] from the SMS signs the user in.
  /// Resolves to [SignInSuccess], [MfaRequired] or [MfaSetupRequired], like
  /// [signIn].
  Future<SignInResult> signInWithSms(
      {required String phone, required String code}) async {
    final normalized = normalizePhone(phone) ?? phone;
    return completeSignIn(
        'client.sign_in.sms.verify', {'phone': normalized, 'code': code},
        host: await hostForPhone(normalized));
  }
}
