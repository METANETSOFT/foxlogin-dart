/// Error type thrown by every failing Fox Login call.
library;

/// Every failed Fox Login call throws this.
///
/// [code] is stable and meant for programs; [message] is for people.
class FoxLoginException implements Exception {
  /// HTTP status code, or `0` for a transport-level failure (no response).
  final int status;

  /// A stable machine-readable error code, e.g. `invalid_publishable_key`.
  final String code;

  /// A human-readable description of what went wrong.
  final String message;

  /// Whether retrying the same call might succeed.
  final bool retryable;

  /// Seconds to wait before retrying, from the `Retry-After` header.
  final int? retryAfter;

  /// The region the error came from, when known.
  final String? region;

  /// Extra machine-readable context, e.g. `{"user_id": "usr_..."}`.
  final Map<String, dynamic> details;

  const FoxLoginException({
    required this.status,
    required this.code,
    required this.message,
    this.retryable = false,
    this.retryAfter,
    this.region,
    this.details = const {},
  });

  @override
  String toString() => 'FoxLoginException($status, $code, $message)';
}

/// Stable error codes of flexible sign-in identifiers, for comparing with
/// [FoxLoginException.code].
abstract final class FoxErrorCodes {
  /// 403: add / change / delete an identifier needs an authenticator app, a
  /// passkey or recovery codes first (`details['factors']`).
  static const strongFactorRequired = 'strong_factor_required';

  /// 410: the link was made for a value the account no longer has.
  static const linkStale = 'link_stale';

  /// 403: a requirements token (`req` claim) was used where a full session
  /// is needed.
  static const requirementsPending = 'requirements_pending';

  /// 409: another account holds the value.
  static const identifierTaken = 'identifier_taken';

  /// 409 (Management API, `PATCH /v1/applications/{app}/users/{user}`):
  /// email / phone / username change through the owner identifier
  /// endpoints, not a user update. The end-user profile update answers
  /// [identifierChange2faRequired] instead.
  static const identifierChangeRequired = 'identifier_change_required';

  /// 409 (end-user `updateProfile`): email / phone / username change through
  /// the identifier calls with a strong second factor. `details['field']`
  /// (`email`, `phone`, `username`), `details['factors']` (the strong
  /// factors the account has: `totp`, `passkey`, `recovery_code`; empty
  /// means set one up first) and `details['steps']` (`factor`, `new_code`).
  static const identifierChange2faRequired = 'identifier_change_2fa_required';

  /// 409: the account's last identifier can't be deleted.
  static const lastIdentifier = 'last_identifier';

  /// 409: the last identifier of a required kind can't be deleted.
  static const requiredIdentifier = 'required_identifier';

  /// 423: a disputed change froze the identifiers.
  static const identifiersFrozen = 'identifiers_frozen';

  /// 400: users can't pick labels at sign-up.
  static const labelsNotAllowed = 'labels_not_allowed';

  /// 400: no email, phone or username was given.
  static const missingIdentifier = 'missing_identifier';

  /// 402: the plan does not include this (several values of a kind).
  static const planLimit = 'plan_limit';

  /// 422: a custom field must be off for 30 days before it is deleted.
  static const customFieldNotDeletable = 'custom_field_not_deletable';

  /// 400: not an international phone number.
  static const invalidPhone = 'invalid_phone';

  /// 400: a username is 3 to 32 letters, digits, `_`, `.` and `-`.
  static const invalidUsername = 'invalid_username';

  /// 401: `applicationId` (or `multiApp`) was not given to
  /// [FoxTokenVerifier.verify]. Every application in a region signs with the
  /// same region key, so a valid signature alone never says which
  /// application issued a token (fox-operations#3960).
  static const missingApplicationId = 'missing_application_id';

  /// 422: the username is reserved (`details['field'] == 'username'`).
  static const usernameReserved = 'username_reserved';

  /// 409: that social account is linked to another user of the application
  /// (also as `fox_error` on the link return).
  static const socialAccountInUse = 'social_account_in_use';

  /// 409: the social account is the account's only way to sign in, so it
  /// can't be unlinked.
  static const lastSignInMethod = 'last_sign_in_method';

  /// 422: Apple sign-in of this application works only in its iOS app
  /// (native sign-in with an ID token).
  static const appleNativeOnly = 'apple_native_only';

  /// The provider did not verify the email: a code must prove it
  /// (`fox_status` / native `status` `email_code_required`).
  static const emailCodeRequired = 'email_code_required';
}
