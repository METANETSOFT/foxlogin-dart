import '../frontend/hosted.dart';
import '../frontend/hosted.dart' as hosted show createPkce;
import '../frontend/identifiers.dart';
import '../frontend/invitations.dart';
import '../frontend/magic_link.dart';
import '../frontend/mfa.dart';
import '../frontend/passkeys.dart';
import '../frontend/social.dart';
import '../frontend/sms.dart';
import 'client.dart';
import 'discovery.dart';
import 'errors.dart';
import 'identifier_models.dart';
import 'models.dart';

/// End-user client for Fox Login with every feature: sign-up, sign-in,
/// sessions, social sign-in, sign-in links, passkeys, two-factor
/// authentication, SMS sign-in, hosted pages and invitations.
///
/// It is [FoxLoginFrontend] (the core, `package:foxlogin/frontend.dart`)
/// plus every feature library as methods. For a smaller app, use
/// [FoxLoginFrontend] and import only the features you use from
/// `package:foxlogin/frontend/<feature>.dart`.
///
/// One instance per application:
///
/// ```dart
/// final fox = FoxLoginClient(publishableKey: 'pk_live_eu_...');
/// await fox.signUp(email: email, password: password, country: 'TR');
/// switch (await fox.verifySignUp(email: email, code: code)) {
///   case SignInSuccess(user: final user):
///     print('signed in as ${user.email}');
///   case MfaRequired(mfaToken: final mfaToken):
///     await fox.verifyMfa(mfaToken: mfaToken, code: totpCode);
///   case MfaSetupRequired(mfaToken: final mfaToken):
///     await fox.setupTotp(mfaToken: mfaToken); // show the QR code
///     await fox.enableTotp(code: totpCode, mfaToken: mfaToken);
///   case RequirementsRequired():
///     // fill in fields / verify an identifier, then:
///     await fox.completeRequirements();
/// }
/// final token = await fox.getToken(); // send to your backend as Bearer
/// ```
///
/// Users are stored in their country's region; the client sends every call
/// to the right region host by itself.
class FoxLoginClient extends FoxLoginFrontend {
  /// Creates a client for the application behind [publishableKey]; the
  /// options are those of [FoxLoginFrontend.new].
  FoxLoginClient({
    required super.publishableKey,
    super.baseUrl,
    super.regionHosts,
    super.storage,
    super.httpClient,
    super.discoveryUrl,
    super.allowedHosts,
    super.clock,
  });

  /// The operations this SDK wraps, used when no discovery document is
  /// available and for operations a document does not list.
  static const Map<String, FoxOperation> builtInOperations =
      FoxLoginFrontend.builtInOperations;

  /// A fresh PKCE pair (S256) for [hostedSignInUrl]: 32 random bytes as
  /// the base64url verifier, its SHA-256 as the challenge. Same as
  /// the top-level `createPkce()` of `package:foxlogin/frontend/hosted.dart`.
  static FoxPkce createPkce() => hosted.createPkce();

  // ---- social (package:foxlogin/frontend/social.dart) ----

  /// The URL that starts Google sign-in; open it in a browser (for example
  /// with `flutter_web_auth_2`). [redirectUri] must be one of the
  /// application's redirect URLs. Fox Login picks the Google app itself (its
  /// own, or the application's own when set up in the dashboard), so the URL
  /// is the same in both modes. Read the return with [handleRedirect] or
  /// [parseGoogleRedirect]. Same as `oauthSignInUrl(provider: 'google', …)`.
  String googleSignInUrl({
    required String redirectUri,
    String? state,
    String? country,
    String? codeChallenge,
  }) =>
      FoxSocial(this).googleSignInUrl(
          redirectUri: redirectUri,
          state: state,
          country: country,
          codeChallenge: codeChallenge);

  /// The URL that starts a social sign-in with [provider]: `google`,
  /// `microsoft`, `github` or `apple` (any other throws `invalid_provider`,
  /// status 0). The return is read like Google's: [handleRedirect] or
  /// [parseGoogleRedirect], then [exchangeGoogleCode] /
  /// [completeGoogleSignUp], which work for every provider.
  ///
  /// ```dart
  /// final url = fox.oauthSignInUrl(
  ///     provider: 'github', redirectUri: 'myapp://auth', state: state);
  /// ```
  String oauthSignInUrl({
    required String provider,
    required String redirectUri,
    String? state,
    String? country,
    String? codeChallenge,
  }) =>
      FoxSocial(this).oauthSignInUrl(
          provider: provider,
          redirectUri: redirectUri,
          state: state,
          country: country,
          codeChallenge: codeChallenge);

  /// Reads the URL a social sign-in or an emailed sign-in link returned to
  /// and finishes what it can: a `fox_code` is exchanged, a `fox_magic`
  /// link signs in ([RedirectCompleted]); a new social user needs the
  /// country ([RedirectCountryRequired]) or profile fields
  /// ([RedirectProfileRequired]); an unverified provider email needs a code
  /// ([RedirectEmailCodeRequired]); a link of a social account to the
  /// signed-in user is ready to finish ([RedirectSocialLinkReady]). A
  /// `fox_error` throws a [FoxLoginException]
  /// with that code (`retryable` is false for `access_denied` and
  /// `email_not_verified`). Returns `null` when [url] is not a Fox Login
  /// return. [expectedState] is checked like in [parseGoogleRedirect]; a
  /// sign-in link carries no state, it needs the verifier [sendMagicLink] kept
  /// (`link_other_browser` without it).
  ///
  /// Does both `handleRedirect` of `package:foxlogin/frontend/social.dart`
  /// (social returns only) and `handleMagicLinkRedirect` of
  /// `package:foxlogin/frontend/magic_link.dart`.
  Future<FoxRedirectResult?> handleRedirect(Uri url,
      {String? expectedState, String? codeVerifier}) async {
    final r = parseGoogleRedirect(url);
    if (r == null) return null;
    final magic = r.magicToken;
    if (magic != null) {
      return RedirectCompleted(
          await signInWithMagicLink(token: magic, region: r.region));
    }
    return FoxSocial(this).handleRedirect(url,
        expectedState: expectedState, codeVerifier: codeVerifier);
  }

  /// Exchanges the `fox_code` from the Google sign-in return for a session.
  /// Pass [GoogleRedirect.region] as [region]: the code is exchanged at the
  /// region that issued it. Resolves to [SignInSuccess] or [MfaRequired],
  /// like [signIn].
  Future<SignInResult> exchangeGoogleCode(String code,
          {String? region, String? codeVerifier}) =>
      FoxSocial(this)
          .exchangeGoogleCode(code, region: region, codeVerifier: codeVerifier);

  /// New Google user ([GoogleRedirect.countryRequired] or
  /// [GoogleRedirect.profileRequired]): creates the account and signs in.
  /// [country] is needed unless the redirect carried one
  /// ([GoogleRedirect.country]); [profile] holds the required fields from
  /// [GoogleRedirect.fields] (and optional ones). Field errors
  /// (`missing_field`, `invalid_field`, `field_taken`) can be fixed and sent
  /// again with the same ticket. A malformed `phone` in [profile] throws
  /// `invalid_field` (status 0) before anything is sent.
  Future<SignInResult> completeGoogleSignUp({
    required String ticket,
    String? country,
    Map<String, Object?>? profile,
  }) =>
      FoxSocial(this).completeGoogleSignUp(
          ticket: ticket, country: country, profile: profile);

  /// The provider did not verify the email ([RedirectEmailCodeRequired] or
  /// [NativeEmailCodeRequired]): emails a six-digit code to the provider's
  /// address, at the ticket's [region].
  Future<FoxSocialEmailCodeSent> startSocialEmailCode(
          {required String ticket, String? region}) =>
      FoxSocial(this).startSocialEmailCode(ticket: ticket, region: region);

  /// Finishes [startSocialEmailCode] with the emailed [code]: signs in
  /// ([NativeSignInCompleted]), or [NativeCountryRequired] /
  /// [NativeLinkRequired]. Wrong code or ticket: `invalid_code`.
  Future<NativeSignInResult> finishSocialEmailCode({
    required String ticket,
    required String code,
    String? country,
    String? region,
  }) =>
      FoxSocial(this).finishSocialEmailCode(
          ticket: ticket, code: code, country: country, region: region);

  /// The social accounts linked to the signed-in user.
  Future<List<FoxSocialAccount>> listSocialAccounts() =>
      FoxSocial(this).listSocialAccounts();

  /// Starts linking a [provider] account to the signed-in user: send the
  /// browser to [FoxSocialLinkStart.url]; it comes back with
  /// [RedirectSocialLinkReady]. Needs a fresh proof
  /// (`reauthentication_required`, then [stepUp]).
  Future<FoxSocialLinkStart> startSocialLink({
    required String provider,
    required String redirectUri,
    String? state,
  }) =>
      FoxSocial(this).startSocialLink(
          provider: provider, redirectUri: redirectUri, state: state);

  /// Finishes linking with the ticket of [RedirectSocialLinkReady].
  Future<FoxSocialAccount> finishSocialLink(
          {required String ticket, String? region}) =>
      FoxSocial(this).finishSocialLink(ticket: ticket, region: region);

  /// Links a `google` or `apple` account to the signed-in user with an ID
  /// token got on the device ([nonce] is [NativeNonce.raw]).
  Future<FoxSocialAccount> linkSocialNative({
    required String provider,
    required String idToken,
    required String nonce,
  }) =>
      FoxSocial(this)
          .linkSocialNative(provider: provider, idToken: idToken, nonce: nonce);

  /// Unlinks the signed-in user's [provider] account
  /// (`last_sign_in_method` when it is the only way to sign in).
  Future<void> unlinkSocialAccount({required String provider}) =>
      FoxSocial(this).unlinkSocialAccount(provider: provider);

  // ---- magic_link (package:foxlogin/frontend/magic_link.dart) ----

  /// Emails a sign-in link that opens [redirectUri] (one of the
  /// application's redirect URLs) with `fox_magic` and `fox_region`; read it
  /// with [handleMagicLinkRedirect] or [handleRedirect]. Resolves to
  /// `link_sent`, also when the address has no account.
  ///
  /// The link works once, for 15 minutes, and only for the client that asked:
  /// the SDK makes a PKCE verifier, keeps it in the session storage and sends
  /// its challenge. Asking again keeps the verifier, so an earlier link still
  /// works. [codeChallenge] is for an app that keeps the verifier itself
  /// ([createPkce]); nothing is stored then.
  Future<String> sendMagicLink(
          {required String email,
          required String redirectUri,
          String? codeChallenge}) =>
      FoxMagicLink(this).sendMagicLink(
          email: email, redirectUri: redirectUri, codeChallenge: codeChallenge);

  /// Signs in with the `fox_magic` token of a sign-in link, at the host of
  /// its `fox_region`, with the verifier [sendMagicLink] kept (or
  /// [codeVerifier]). Resolves like [signIn]. A client that did not ask for
  /// the link gets `link_other_browser`: nobody is signed in and the link
  /// stays usable.
  Future<SignInResult> signInWithMagicLink(
          {required String token, String? region, String? codeVerifier}) =>
      FoxMagicLink(this).signInWithMagicLink(
          token: token, region: region, codeVerifier: codeVerifier);

  /// The email was opened on another device: signs in with the six-digit
  /// [code] of the same email, typed into the app that asked for the link.
  /// Throws `magic_link_not_started` (status 0, nothing is sent) when this
  /// client has no live verifier. Resolves like [signIn].
  Future<SignInResult> signInWithMagicLinkCode(
          {required String email,
          required String code,
          String? codeVerifier}) =>
      FoxMagicLink(this).signInWithMagicLinkCode(
          email: email, code: code, codeVerifier: codeVerifier);

  /// Call with the URL a sign-in link returned to. Resolves to `null` when
  /// [url] carries no `fox_magic`; otherwise signs in like
  /// [signInWithMagicLink] at the host of its `fox_region`. Social sign-in
  /// returns are handled by `handleRedirect`
  /// (`package:foxlogin/frontend/social.dart`); `FoxLoginClient.handleRedirect`
  /// handles both.
  Future<SignInResult?> handleMagicLinkRedirect(Uri url,
          {String? codeVerifier}) =>
      FoxMagicLink(this)
          .handleMagicLinkRedirect(url, codeVerifier: codeVerifier);

  // ---- passkeys (package:foxlogin/frontend/passkeys.dart) ----

  /// Starts adding a passkey for the signed-in user.
  Future<FoxPasskeyChallenge> startPasskeyRegistration() =>
      FoxPasskeys(this).startPasskeyRegistration();

  /// Saves the passkey the authenticator created ([credential] is its
  /// answer in WebAuthn's JSON form). [name] defaults on the server.
  Future<FoxPasskey> finishPasskeyRegistration({
    required String passkeyToken,
    required Map<String, dynamic> credential,
    String? name,
  }) =>
      FoxPasskeys(this).finishPasskeyRegistration(
          passkeyToken: passkeyToken, credential: credential, name: name);

  /// The signed-in user's passkeys.
  Future<List<FoxPasskey>> listPasskeys() => FoxPasskeys(this).listPasskeys();

  /// Renames one of the signed-in user's passkeys.
  Future<FoxPasskey> renamePasskey(
          {required String id, required String name}) =>
      FoxPasskeys(this).renamePasskey(id: id, name: name);

  /// Deletes one of the signed-in user's passkeys.
  Future<void> deletePasskey({required String id}) =>
      FoxPasskeys(this).deletePasskey(id: id);

  /// Sign-in with a passkey, step 1: the challenge for the platform's
  /// passkey prompt (no email needed).
  Future<FoxPasskeyChallenge> startPasskeySignIn() =>
      FoxPasskeys(this).startPasskeySignIn();

  /// Step 2: the authenticator's [credential] signs the user in. Resolves
  /// like [signIn].
  Future<SignInResult> finishPasskeySignIn({
    required String passkeyToken,
    required Map<String, dynamic> credential,
  }) =>
      FoxPasskeys(this).finishPasskeySignIn(
          passkeyToken: passkeyToken, credential: credential);

  /// During a sign-in that returned [MfaRequired] with `passkey` in its
  /// factors: the challenge for the passkey prompt.
  Future<FoxPasskeyChallenge> startPasskeyMfa({required String mfaToken}) =>
      FoxPasskeys(this).startPasskeyMfa(mfaToken: mfaToken);

  /// Finishes the sign-in with the passkey's answer; stores the session and
  /// returns the signed-in user.
  Future<FoxUser> finishPasskeyMfa({
    required String mfaToken,
    required String passkeyToken,
    required Map<String, dynamic> credential,
  }) =>
      FoxPasskeys(this).finishPasskeyMfa(
          mfaToken: mfaToken,
          passkeyToken: passkeyToken,
          credential: credential);

  // ---- mfa (package:foxlogin/frontend/mfa.dart) ----

  /// Starts two-factor setup: returns the secret and an `otpauth://` URL to
  /// show as a QR code. For the signed-in user, or with [mfaToken] from
  /// [MfaSetupRequired] during a sign-in in an application that requires
  /// 2FA. Not active until [enableTotp].
  Future<FoxTotpSetup> setupTotp({String? mfaToken}) =>
      FoxMfa(this).setupTotp(mfaToken: mfaToken);

  /// Turns 2FA on with the first [code] from the authenticator app. Returns
  /// the one-time recovery codes (empty when the application turned them
  /// off) — show them once. With [mfaToken] the waiting sign-in finishes
  /// too: the session is stored and [FoxTotpEnabled.user] is the signed-in
  /// user.
  Future<FoxTotpEnabled> enableTotp({required String code, String? mfaToken}) =>
      FoxMfa(this).enableTotp(code: code, mfaToken: mfaToken);

  /// Turns 2FA off for the signed-in user; needs a current [code] (or a
  /// recovery code).
  Future<void> disableTotp({required String code}) =>
      FoxMfa(this).disableTotp(code: code);

  /// During a sign-in that returned [MfaRequired] with `sms` in its
  /// factors: texts the code. Finish with
  /// `verifyMfa(mfaToken:, code:, factor: 'sms')`. Resolves to `code_sent`.
  Future<String> sendMfaSmsCode({required String mfaToken}) =>
      FoxMfa(this).sendMfaSmsCode(mfaToken: mfaToken);

  /// Starts SMS two-factor: texts a code to [phone]. For the signed-in user,
  /// or with [mfaToken] from [MfaSetupRequired]. Not active until
  /// [enableSmsMfa]. A malformed number throws `invalid_field` (status 0)
  /// before anything is sent. Resolves to `code_sent`.
  Future<String> setupSmsMfa({required String phone, String? mfaToken}) =>
      FoxMfa(this).setupSmsMfa(phone: phone, mfaToken: mfaToken);

  /// Turns SMS two-factor on with the texted [code]. With [mfaToken] the
  /// waiting sign-in finishes too: the session is stored and
  /// [FoxSmsMfaEnabled.user] is the signed-in user.
  Future<FoxSmsMfaEnabled> enableSmsMfa(
          {required String code, String? mfaToken}) =>
      FoxMfa(this).enableSmsMfa(code: code, mfaToken: mfaToken);

  /// Texts a fresh code to the signed-in user's two-factor number (before
  /// [stepUp] or [removeSmsMfa]). Resolves to `code_sent`.
  Future<String> sendSmsMfaCode() => FoxMfa(this).sendSmsMfaCode();

  /// Turns SMS two-factor off for the signed-in user; needs a current
  /// [code].
  Future<void> removeSmsMfa({required String code}) =>
      FoxMfa(this).removeSmsMfa(code: code);

  /// The signed-in user proves who they are again, with their [password]
  /// or a two-factor [code] (give exactly one). Your backend asks for this
  /// with `403 step_up_required` before a sensitive action. The stored
  /// access token is replaced by a fresh one (the refresh token stays).
  ///
  /// ```dart
  /// await fox.stepUp(password: password);
  /// final token = await fox.getToken(); // carries the new auth_time
  /// ```
  Future<FoxStepUpResult> stepUp(
          {String? password, String? code, String? factor}) =>
      FoxMfa(this).stepUp(password: password, code: code, factor: factor);

  /// Step-up with a passkey, step 1: the challenge for the passkey prompt.
  Future<FoxPasskeyChallenge> startPasskeyStepUp() =>
      FoxMfa(this).startPasskeyStepUp();

  /// Step 2: the authenticator's [credential] proves the user again; the
  /// stored access token is replaced by a fresh one.
  Future<FoxStepUpResult> stepUpWithPasskey({
    required String passkeyToken,
    required Map<String, dynamic> credential,
  }) =>
      FoxMfa(this).stepUpWithPasskey(
          passkeyToken: passkeyToken, credential: credential);

  /// The signed-in user changes their password. With a second factor on the
  /// account, one of them must have been passed in the last 10 minutes
  /// ([stepUp], [stepUpWithPasskey]), otherwise `reauthentication_required`
  /// (403). Resolves to how many other sessions ended.
  Future<int> changePassword(
          {String? currentPassword, required String newPassword}) =>
      FoxMfa(this).changePassword(
          currentPassword: currentPassword, newPassword: newPassword);

  // ---- sms (package:foxlogin/frontend/sms.dart) ----

  /// SMS sign-in, step 1: sends a 6-digit code to the user with this
  /// [phone] number (international format, e.g. `+905321234567`). Always
  /// resolves, also when no account has the number. Needs SMS sign-in
  /// turned on for the application. A malformed number throws
  /// `invalid_field` (status 0) before anything is sent.
  Future<void> sendSmsCode({required String phone}) =>
      FoxSms(this).sendSmsCode(phone: phone);

  /// SMS sign-in, step 2: the [code] from the SMS signs the user in.
  /// Resolves to [SignInSuccess], [MfaRequired] or [MfaSetupRequired], like
  /// [signIn].
  Future<SignInResult> signInWithSms(
          {required String phone, required String code}) =>
      FoxSms(this).signInWithSms(phone: phone, code: code);

  // ---- hosted (package:foxlogin/frontend/hosted.dart) ----

  /// The URL of a hosted page (the sign-in pages Fox Login serves for the
  /// application): [page] is `sign-in`, `sign-up` or `reset-password`.
  /// [state] is a random value you keep and compare on return;
  /// [codeChallenge] comes from [createPkce]. [redirectUri] must be one of
  /// the application's redirect URLs. The page returns there with `code`,
  /// `state` and `fox_region`: finish with [handleHostedRedirect].
  ///
  /// ```dart
  /// final pkce = createPkce();
  /// final url = fox.hostedSignInUrl(
  ///     redirectUri: 'myapp://auth', state: state,
  ///     codeChallenge: pkce.challenge);
  /// ```
  String hostedSignInUrl({
    required String redirectUri,
    required String state,
    required String codeChallenge,
    String page = 'sign-in',
    String? locale,
  }) =>
      FoxHosted(this).hostedSignInUrl(
          redirectUri: redirectUri,
          state: state,
          codeChallenge: codeChallenge,
          page: page,
          locale: locale);

  /// Exchanges the one-time [code] of a hosted page for the session, at
  /// the host of the [region] (`fox_region`) that came with it. Compare
  /// `state` yourself first, or use [handleHostedRedirect]. A refusal is
  /// `invalid_grant` (`details['reason']`). Resolves like [signIn].
  Future<SignInResult> exchangeHostedCode({
    required String code,
    required String codeVerifier,
    required String redirectUri,
    String? region,
  }) =>
      FoxHosted(this).exchangeHostedCode(
          code: code,
          codeVerifier: codeVerifier,
          redirectUri: redirectUri,
          region: region);

  /// Call with the URL a hosted page returned to. Resolves to `null` when
  /// [url] carries no `code`; otherwise compares its `state` with [state]
  /// (a mismatch throws `invalid_state` and nothing is sent) and exchanges
  /// the code with [codeVerifier] at the `fox_region` host.
  Future<SignInResult?> handleHostedRedirect(
    Uri url, {
    required String state,
    required String codeVerifier,
    required String redirectUri,
  }) =>
      FoxHosted(this).handleHostedRedirect(url,
          state: state, codeVerifier: codeVerifier, redirectUri: redirectUri);

  /// The URL of the hosted sign-out page for the current session, on the
  /// host of the user's region. The browser comes back to [redirectUri]
  /// with `fox_status=signed_out` or `cancelled`; call [signOut] there to
  /// forget the session locally. `null` when signed out (or the session was
  /// stored by an older version without its id).
  Future<String?> hostedSignOutUrl({
    required String redirectUri,
    String? state,
    String? locale,
  }) =>
      FoxHosted(this).hostedSignOutUrl(
          redirectUri: redirectUri, state: state, locale: locale);

  // ---- invitations (package:foxlogin/frontend/invitations.dart) ----

  /// What an invitation token (`fox_invitation` in the emailed link) stands
  /// for. Changes nothing.
  Future<FoxInvitationInfo> lookupInvitation({required String token}) =>
      FoxInvitations(this).lookupInvitation(token: token);

  /// Accepts an invitation: creates the invited account and signs it in.
  /// [password] is needed when the lookup says
  /// [FoxInvitationInfo.passwordRequired]; [name] and [profile] carry the
  /// fields the invitation did not set. Resolves like [signIn].
  Future<SignInResult> acceptInvitation({
    required String token,
    String? password,
    String? name,
    Map<String, Object?>? profile,
  }) =>
      FoxInvitations(this).acceptInvitation(
          token: token, password: password, name: name, profile: profile);

  // ---- identifiers (package:foxlogin/frontend/identifiers.dart) ----

  /// The user's identifiers, strong factors and frozen state.
  Future<FoxIdentifierList> listIdentifiers() =>
      FoxIdentifiers(this).listIdentifiers();

  /// Starts adding, changing or deleting an email, phone or username.
  Future<FoxIdentifierChange> startIdentifierChange({
    required String action,
    required String kind,
    String? identifierId,
    String? value,
  }) =>
      FoxIdentifiers(this).startIdentifierChange(
          action: action, kind: kind, identifierId: identifierId, value: value);

  /// The code sent to the old value (legacy `old_code` step).
  @Deprecated('No code goes to the old value any more; only changes started '
      'before 2026-12-15 carry an old_code step.')
  Future<FoxIdentifierChange> submitOldCode(String changeId,
          {required String code}) =>
      // ignore: deprecated_member_use_from_same_package
      FoxIdentifiers(this).submitOldCode(changeId, code: code);

  /// A passkey challenge for the change's factor step.
  Future<FoxPasskeyChallenge> passkeyOptionsForChange(String changeId) =>
      FoxIdentifiers(this).passkeyOptionsForChange(changeId);

  /// The strong factor step (TOTP, recovery code or passkey).
  Future<FoxIdentifierChange> submitFactor(
    String changeId, {
    String? totp,
    String? recoveryCode,
    String? passkeyToken,
    Map<String, dynamic>? credential,
  }) =>
      FoxIdentifiers(this).submitFactor(changeId,
          totp: totp,
          recoveryCode: recoveryCode,
          passkeyToken: passkeyToken,
          credential: credential);

  /// Applies the change with the new value's code.
  Future<FoxIdentifierChangeResult> confirmIdentifierChange(String changeId,
          {String? code}) =>
      FoxIdentifiers(this).confirmIdentifierChange(changeId, code: code);

  /// Sends the pending code again.
  Future<void> resendIdentifierChangeCode(String changeId) =>
      FoxIdentifiers(this).resendIdentifierChangeCode(changeId);

  /// Drops the change.
  Future<void> cancelIdentifierChange(String changeId) =>
      FoxIdentifiers(this).cancelIdentifierChange(changeId);

  /// Makes a verified extra identifier the primary one.
  Future<FoxIdentifierList> makeIdentifierPrimary(String identifierId) =>
      FoxIdentifiers(this).makeIdentifierPrimary(identifierId);

  /// Disputes a change from the notice link's [token].
  Future<Map<String, dynamic>> disputeIdentifierChange(
          {required String token}) =>
      FoxIdentifiers(this).disputeIdentifierChange(token: token);

  /// Restores a disputed change with a strong factor.
  Future<Map<String, dynamic>> restoreIdentifierDispute(
    String disputeId, {
    String? totp,
    String? recoveryCode,
    String? passkeyToken,
    Map<String, dynamic>? credential,
  }) =>
      FoxIdentifiers(this).restoreIdentifierDispute(disputeId,
          totp: totp,
          recoveryCode: recoveryCode,
          passkeyToken: passkeyToken,
          credential: credential);
}
