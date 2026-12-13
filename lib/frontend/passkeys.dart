/// Fox Login frontend feature: passkeys — add, list, rename and delete
/// them, sign in with one, and use one as the second factor.
///
/// Dart has no WebAuthn prompt of its own: hand the challenge to the
/// platform's passkey API (a Flutter passkeys plugin, Android Credential
/// Manager, Apple AuthenticationServices) and pass the credential it returns
/// as a JSON map.
///
/// ```dart
/// import 'package:foxlogin/frontend.dart';
/// import 'package:foxlogin/frontend/passkeys.dart';
///
/// final c = await fox.startPasskeyRegistration();
/// ```
library foxlogin.frontend.passkeys;

import '../src/client.dart';
import '../src/models.dart';

/// Passkeys on [FoxLoginFrontend].
extension FoxPasskeys on FoxLoginFrontend {
  //
  // Dart has no WebAuthn prompt of its own: hand
  // FoxPasskeyChallenge.options to the platform (a Flutter passkeys plugin,
  // Android Credential Manager, iOS AuthenticationServices) and pass the
  // credential it returns, as a JSON map.

  /// Starts adding a passkey for the signed-in user.
  Future<FoxPasskeyChallenge> startPasskeyRegistration() {
    return authedOp<FoxPasskeyChallenge>(
      'client.passkeys.register.start',
      null,
      (json) =>
          FoxPasskeyChallenge.fromJson(Map<String, dynamic>.from(json as Map)),
    );
  }

  /// Saves the passkey the authenticator created ([credential] is its
  /// answer in WebAuthn's JSON form). [name] defaults on the server.
  Future<FoxPasskey> finishPasskeyRegistration({
    required String passkeyToken,
    required Map<String, dynamic> credential,
    String? name,
  }) {
    return authedOp<FoxPasskey>(
      'client.passkeys.register.finish',
      {
        'passkey_token': passkeyToken,
        'credential': credential,
        if (name != null && name.isNotEmpty) 'name': name,
      },
      (json) => FoxPasskey.fromJson(Map<String, dynamic>.from(json as Map)),
    );
  }

  /// The signed-in user's passkeys.
  Future<List<FoxPasskey>> listPasskeys() {
    return authedOp<List<FoxPasskey>>(
      'client.passkeys.list',
      null,
      (json) => ((json is Map ? json['data'] as List? : null) ?? const [])
          .map((p) => FoxPasskey.fromJson(Map<String, dynamic>.from(p as Map)))
          .toList(),
    );
  }

  /// Renames one of the signed-in user's passkeys.
  Future<FoxPasskey> renamePasskey({required String id, required String name}) {
    return authedOp<FoxPasskey>(
      'client.passkeys.update',
      {'name': name},
      (json) => FoxPasskey.fromJson(Map<String, dynamic>.from(json as Map)),
      params: {'passkey_id': id},
    );
  }

  /// Deletes one of the signed-in user's passkeys.
  Future<void> deletePasskey({required String id}) {
    return authedOp<void>('client.passkeys.delete', null, (_) {},
        params: {'passkey_id': id});
  }

  /// Sign-in with a passkey, step 1: the challenge for the platform's
  /// passkey prompt (no email needed).
  Future<FoxPasskeyChallenge> startPasskeySignIn() {
    return postOp<FoxPasskeyChallenge>(
      'client.sign_in.passkey',
      null,
      (json) =>
          FoxPasskeyChallenge.fromJson(Map<String, dynamic>.from(json as Map)),
    );
  }

  /// Step 2: the authenticator's [credential] signs the user in. Resolves
  /// like [signIn].
  Future<SignInResult> finishPasskeySignIn({
    required String passkeyToken,
    required Map<String, dynamic> credential,
  }) {
    return completeSignIn('client.sign_in.passkey.verify',
        {'passkey_token': passkeyToken, 'credential': credential});
  }

  /// During a sign-in that returned [MfaRequired] with `passkey` in its
  /// factors: the challenge for the passkey prompt.
  Future<FoxPasskeyChallenge> startPasskeyMfa({required String mfaToken}) {
    return postOp<FoxPasskeyChallenge>(
      'client.sign_in.mfa.passkey',
      {'mfa_token': mfaToken},
      (json) =>
          FoxPasskeyChallenge.fromJson(Map<String, dynamic>.from(json as Map)),
      host: mfaHosts[mfaToken],
    );
  }

  /// Finishes the sign-in with the passkey's answer; stores the session and
  /// returns the signed-in user.
  Future<FoxUser> finishPasskeyMfa({
    required String mfaToken,
    required String passkeyToken,
    required Map<String, dynamic> credential,
  }) async {
    final host = mfaHosts[mfaToken] ?? await entryHost();
    final session = await postOp<FoxSession>(
      'client.sign_in.mfa.passkey.verify',
      {
        'mfa_token': mfaToken,
        'passkey_token': passkeyToken,
        'credential': credential,
      },
      (json) => FoxSession.fromJson(json as Map<String, dynamic>),
      host: host,
    );
    mfaHosts.remove(mfaToken);
    await saveSession(session.user, session.tokens, host: host);
    return session.user;
  }
}
