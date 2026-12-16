/// Fox Login frontend feature: the signed-in user adds, changes or deletes
/// an email address, a phone number or a username (flexible sign-in
/// identifiers).
///
/// ```dart
/// import 'package:foxlogin/frontend.dart';
/// import 'package:foxlogin/frontend/identifiers.dart';
///
/// final change = await fox.startIdentifierChange(
///     action: 'change', kind: 'email', identifierId: id, value: newEmail);
/// // change.steps: factor, new_code (email / phone); factor only for a
/// // delete or a username. No code goes to the old value.
/// await fox.submitFactor(change.id, totp: totpCode);
/// await fox.confirmIdentifierChange(change.id, code: codeFromNewEmail);
/// ```
///
/// Every change needs a strong second factor enrolled (an authenticator
/// app, a passkey or recovery codes), else `403 strong_factor_required`;
/// SMS and email codes never count. Exempt (`new_code` only, nothing for a
/// username): the first email or phone of an account with no verified
/// channel, or a kind the application requires and the account lacks.
library foxlogin.frontend.identifiers;

import '../src/client.dart';
import '../src/errors.dart';
import '../src/identifier_models.dart';
import '../src/models.dart';

Map<String, dynamic> _obj(dynamic json) =>
    json is Map ? Map<String, dynamic>.from(json) : <String, dynamic>{};

/// The answer of [FoxIdentifiers.confirmIdentifierChange]: the user and
/// their identifiers after the change.
class FoxIdentifierChangeResult {
  final FoxUser? user;
  final List<FoxIdentifier> identifiers;

  const FoxIdentifierChangeResult({this.user, this.identifiers = const []});

  factory FoxIdentifierChangeResult.fromJson(Map<String, dynamic> json) =>
      FoxIdentifierChangeResult(
        user: json['user'] is Map
            ? FoxUser.fromJson(Map<String, dynamic>.from(json['user'] as Map))
            : null,
        identifiers: parseIdentifiers(json['identifiers']),
      );
}

/// Identifier management on [FoxLoginFrontend]. The calls use the access
/// token, or the requirements token while a sign-in waits on
/// [RequirementsRequired] (adding / verifying an identifier).
extension FoxIdentifiers on FoxLoginFrontend {
  /// The user's identifiers, strong factors and whether the identifiers are
  /// frozen (`GET /v1/client/identifiers`).
  Future<FoxIdentifierList> listIdentifiers() => restrictedOp(
      'client.identifiers.list',
      null,
      (json) => FoxIdentifierList.fromJson(_obj(json)));

  /// Starts adding ([action] `add`, with [value]), changing (`change`, with
  /// [identifierId] and [value]) or deleting (`delete`, with
  /// [identifierId]) an identifier of [kind] (`email`, `phone`,
  /// `username`). Steps: `factor` then `new_code` for an email or phone
  /// add / change, `factor` only for a delete or a username.
  /// Errors: `strong_factor_required` (403), `identifiers_frozen` (423),
  /// `last_identifier` / `required_identifier` / `identifier_taken` (409),
  /// `plan_limit` (402), `invalid_phone` / `invalid_username` (400).
  Future<FoxIdentifierChange> startIdentifierChange({
    required String action,
    required String kind,
    String? identifierId,
    String? value,
  }) =>
      restrictedOp(
          'client.identifiers.changes.create',
          {
            'action': action,
            'kind': kind,
            if (identifierId != null) 'identifier_id': identifierId,
            if (value != null) 'value': value,
          },
          (json) => FoxIdentifierChange.fromJson(_obj(json)));

  /// The code sent to the old value (legacy `old_code` step,
  /// `client.identifiers.changes.old_code`).
  @Deprecated('No code goes to the old value any more; only changes started '
      'before 2026-12-15 carry an old_code step.')
  Future<FoxIdentifierChange> submitOldCode(String changeId,
          {required String code}) =>
      restrictedOp('client.identifiers.changes.old_code', {'code': code},
          (json) => _changeOr(json, changeId),
          params: {'change_id': changeId});

  /// A passkey challenge for the `factor` step; answer it with
  /// [submitFactor] (`passkeyToken` + `credential`).
  Future<FoxPasskeyChallenge> passkeyOptionsForChange(String changeId) =>
      restrictedOp(
          'client.identifiers.changes.passkey.options',
          const <String, dynamic>{},
          (json) => FoxPasskeyChallenge.fromJson(_obj(json)),
          params: {'change_id': changeId});

  /// The strong factor step: a [totp] code, a [recoveryCode], or a passkey
  /// answer ([passkeyToken] + [credential]). SMS and email codes never
  /// count. When the factor is done the server sends the code to the new value
  /// (email / phone).
  Future<FoxIdentifierChange> submitFactor(
    String changeId, {
    String? totp,
    String? recoveryCode,
    String? passkeyToken,
    Map<String, dynamic>? credential,
  }) =>
      restrictedOp(
          'client.identifiers.changes.factor',
          {
            if (totp != null) 'totp': totp,
            if (recoveryCode != null) 'recovery_code': recoveryCode,
            if (passkeyToken != null) 'passkey_token': passkeyToken,
            if (credential != null) 'credential': credential,
          },
          (json) => _changeOr(json, changeId),
          params: {'change_id': changeId});

  /// Applies the change, with the [code] sent to the new value (none for a
  /// username or a delete).
  Future<FoxIdentifierChangeResult> confirmIdentifierChange(String changeId,
          {String? code}) =>
      restrictedOp(
          'client.identifiers.changes.confirm',
          {if (code != null) 'code': code},
          (json) => FoxIdentifierChangeResult.fromJson(_obj(json)),
          params: {'change_id': changeId});

  /// Sends the pending code of the change again.
  Future<void> resendIdentifierChangeCode(String changeId) => restrictedOp(
      'client.identifiers.changes.resend', const <String, dynamic>{}, (_) {},
      params: {'change_id': changeId});

  /// Drops the change.
  Future<void> cancelIdentifierChange(String changeId) =>
      restrictedOp('client.identifiers.changes.cancel', null, (_) {},
          params: {'change_id': changeId});

  /// Makes a verified extra identifier the primary one of its kind.
  Future<FoxIdentifierList> makeIdentifierPrimary(String identifierId) =>
      restrictedOp('client.identifiers.primary', const <String, dynamic>{},
          (json) => FoxIdentifierList.fromJson(_obj(json)),
          params: {'identifier_id': identifierId});

  /// "This wasn't me" from the notice sent to the old value: the [token] of
  /// its link. Freezes the account's identifiers. No sign-in needed.
  Future<Map<String, dynamic>> disputeIdentifierChange(
      {required String token}) async {
    try {
      return await postOp('client.identifiers.dispute', {'token': token}, _obj,
          host: await entryHost());
    } on FoxLoginException catch (e) {
      final other = wrongRegionHost(e);
      if (other == null) rethrow;
      return postOp('client.identifiers.dispute', {'token': token}, _obj,
          host: other);
    }
  }

  /// Restores the old value of a disputed change and unfreezes the account,
  /// with a strong factor the user had before the change.
  Future<Map<String, dynamic>> restoreIdentifierDispute(
    String disputeId, {
    String? totp,
    String? recoveryCode,
    String? passkeyToken,
    Map<String, dynamic>? credential,
  }) =>
      restrictedOp(
          'client.identifiers.disputes.restore',
          {
            if (totp != null) 'totp': totp,
            if (recoveryCode != null) 'recovery_code': recoveryCode,
            if (passkeyToken != null) 'passkey_token': passkeyToken,
            if (credential != null) 'credential': credential,
          },
          _obj,
          params: {'dispute_id': disputeId});

  FoxIdentifierChange _changeOr(dynamic json, String changeId) {
    final m = _obj(json);
    if (m['change'] is Map || m['id'] is String) {
      return FoxIdentifierChange.fromJson(m);
    }
    return FoxIdentifierChange(
        id: changeId,
        action: '',
        kind: '',
        steps: const [],
        factors: const [],
        raw: m);
  }
}
