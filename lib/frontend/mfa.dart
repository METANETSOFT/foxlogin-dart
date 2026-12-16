/// Fox Login frontend feature: two-factor authentication — the
/// authenticator app (TOTP), SMS as a second factor, and step-up.
///
/// ```dart
/// import 'package:foxlogin/frontend.dart';
/// import 'package:foxlogin/frontend/mfa.dart';
///
/// final setup = await fox.setupTotp();
/// ```
///
/// The second sign-in step with a code (`verifyMfa`) is in the core.
library foxlogin.frontend.mfa;

import '../src/client.dart';
import '../src/errors.dart';
import '../src/models.dart';
import '../src/validate.dart';

/// Two-factor setup, SMS second factor and step-up on [FoxLoginFrontend].
extension FoxMfa on FoxLoginFrontend {
  /// Starts two-factor setup: returns the secret and an `otpauth://` URL to
  /// show as a QR code. For the signed-in user, or with [mfaToken] from
  /// [MfaSetupRequired] during a sign-in in an application that requires
  /// 2FA. Not active until [enableTotp].
  Future<FoxTotpSetup> setupTotp({String? mfaToken}) {
    return mfaCallOp<FoxTotpSetup>(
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
    final json = await mfaCallOp<Map<String, dynamic>>(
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
      final host = mfaHosts.remove(mfaToken) ?? await entryHost();
      final session = FoxSession.fromJson(json);
      await saveSession(session.user, session.tokens, host: host);
      user = session.user;
    }
    return FoxTotpEnabled(recoveryCodes: codes, user: user);
  }

  /// Turns 2FA off for the signed-in user; needs a current [code] (or a
  /// recovery code).
  Future<void> disableTotp({required String code}) {
    return mfaCallOp<void>('client.mfa.totp.disable', {'code': code}, (_) {});
  }

  /// During a sign-in that returned [MfaRequired] with `sms` in its
  /// factors: texts the code. Finish with
  /// `verifyMfa(mfaToken:, code:, factor: 'sms')`. Resolves to `code_sent`.
  Future<String> sendMfaSmsCode({required String mfaToken}) {
    return statusOp(
        'client.sign_in.mfa.sms', {'mfa_token': mfaToken}, 'code_sent',
        host: mfaHosts[mfaToken]);
  }

  /// Starts SMS two-factor: texts a code to [phone]. For the signed-in user,
  /// or with [mfaToken] from [MfaSetupRequired]. Not active until
  /// [enableSmsMfa]. A malformed number throws `invalid_field` (status 0)
  /// before anything is sent. Resolves to `code_sent`.
  Future<String> setupSmsMfa({required String phone, String? mfaToken}) {
    final normalized = normalizePhone(phone);
    if (normalized == null) throw invalidPhoneError;
    return mfaCallOp<String>(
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
    final json = await mfaCallOp<Map<String, dynamic>>(
      'client.mfa.sms.enable',
      {'code': code},
      (json) => json is Map ? Map<String, dynamic>.from(json) : {},
      mfaToken: mfaToken,
    );
    FoxUser? user;
    if (mfaToken != null &&
        json['user'] is Map &&
        json['access_token'] != null) {
      final host = mfaHosts.remove(mfaToken) ?? await entryHost();
      final session = FoxSession.fromJson(json);
      await saveSession(session.user, session.tokens, host: host);
      user = session.user;
    }
    return FoxSmsMfaEnabled(phone: json['phone'] as String? ?? '', user: user);
  }

  /// Texts a fresh code to the signed-in user's two-factor number (before
  /// [stepUp] or [removeSmsMfa]). Resolves to `code_sent`.
  Future<String> sendSmsMfaCode() {
    return mfaCallOp<String>(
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
    return mfaCallOp<void>('client.mfa.sms.remove', {'code': code}, (_) {});
  }

  /// The signed-in user proves who they are again, with their [password]
  /// or a two-factor [code] (give exactly one). A [code] is from the
  /// authenticator app or a recovery code; with [factor] `'sms'` the code
  /// [sendSmsMfaCode] texted, `'email'` the emailed code, `'recovery_code'`
  /// a recovery code (used up). [factor] is sent only with a code. A passkey
  /// uses [startPasskeyStepUp] and [stepUpWithPasskey]. Your backend asks
  /// for this with `403 step_up_required` before a sensitive action, and Fox
  /// Login with `403 reauthentication_required` (for example before
  /// [changePassword]; `details['factors']` lists what the user can use).
  /// The stored access token is replaced by a fresh one (the refresh token
  /// stays).
  ///
  /// ```dart
  /// await fox.stepUp(password: password);
  /// final token = await fox.getToken(); // carries the new auth_time
  /// ```
  Future<FoxStepUpResult> stepUp(
      {String? password, String? code, String? factor}) async {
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
    final r = await authedOp<Map<String, dynamic>>(
      'client.step_up',
      hasPassword
          ? {'password': password}
          : {
              'code': code,
              if (factor != null && factor.isNotEmpty) 'factor': factor,
            },
      (json) => json is Map ? Map<String, dynamic>.from(json) : {},
    );
    return _keepStepUp(r);
  }

  /// Step-up with a passkey, step 1: the challenge for the passkey prompt,
  /// with the signed-in user's passkeys. Throws `no_passkey` (400) when the
  /// user has none.
  Future<FoxPasskeyChallenge> startPasskeyStepUp() {
    return authedOp<FoxPasskeyChallenge>(
      'client.step_up.passkey',
      null,
      (json) =>
          FoxPasskeyChallenge.fromJson(Map<String, dynamic>.from(json as Map)),
    );
  }

  /// Step 2: the authenticator's [credential] proves the user again, like
  /// [stepUp] with a code: the stored access token is replaced by a fresh
  /// one with `mfa` set. A passkey that does not verify throws
  /// `invalid_passkey` (401); an expired challenge `invalid_passkey_token`.
  Future<FoxStepUpResult> stepUpWithPasskey({
    required String passkeyToken,
    required Map<String, dynamic> credential,
  }) async {
    final r = await authedOp<Map<String, dynamic>>(
      'client.step_up.passkey.verify',
      {'passkey_token': passkeyToken, 'credential': credential},
      (json) => json is Map ? Map<String, dynamic>.from(json) : {},
    );
    return _keepStepUp(r);
  }

  /// The signed-in user changes their password (`POST /v1/client/password`).
  /// An account that has a password sends it as [currentPassword]; an
  /// account without one leaves it out and sets its first password. An
  /// account with a second factor must also have passed one of them in the
  /// last 10 minutes, otherwise `reauthentication_required` (403) with
  /// `details['factors']`: call [stepUp] or [stepUpWithPasskey], then
  /// repeat. Every other session of the user ends; resolves to how many.
  /// Errors: `invalid_credentials` (401), `current_password_required`,
  /// `weak_password`, `password_leaked` (400).
  Future<int> changePassword(
      {String? currentPassword, required String newPassword}) {
    return authedOp<int>(
      'client.password.change',
      {
        if (currentPassword != null && currentPassword.isNotEmpty)
          'current_password': currentPassword,
        'new_password': newPassword,
      },
      (json) => json is Map && json['sessions_revoked'] is num
          ? (json['sessions_revoked'] as num).toInt()
          : 0,
    );
  }

  Future<FoxStepUpResult> _keepStepUp(Map<String, dynamic> r) async {
    final access = r['access_token'];
    if (access is String && access.isNotEmpty) {
      final sid = r['session_id'];
      await replaceAccessToken(
        access,
        expiresInSeconds: (r['expires_in'] as num?)?.toInt() ?? 0,
        sessionId: sid is String && sid.isNotEmpty ? sid : null,
      );
    }
    return FoxStepUpResult(
      authTime: (r['auth_time'] as num?)?.toInt() ?? 0,
      amr: ((r['amr'] as List?) ?? const []).whereType<String>().toList(),
      mfa: r['mfa'] == true,
    );
  }
}
