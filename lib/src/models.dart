/// Data models returned by the Fox Login client API.
library;

import 'dart:convert';

import 'identifier_models.dart';

/// Reads a JSON `labels` object. Each value is a [String] or a `List<String>`
/// (a label group with `selection: multiple` holds a list); a value of any
/// other shape, which the server does not send, is left out.
Map<String, dynamic> _labelsFromJson(Object? raw) {
  if (raw is! Map) return const {};
  final out = <String, dynamic>{};
  raw.forEach((key, value) {
    if (key is! String) return;
    if (value is String) {
      out[key] = value;
    } else if (value is List) {
      out[key] = List<String>.unmodifiable(value.whereType<String>());
    }
  });
  return out;
}

/// A Fox Login end user.
class FoxUser {
  final String id;
  final String region;

  /// The primary email address; `null` for an account without one (signed
  /// up with a phone number or a username).
  final String? email;
  final bool emailVerified;

  /// The primary phone number (E.164), or `null`.
  final String? phone;

  /// Whether [phone] is verified.
  final bool phoneVerified;

  /// The username, or `null`.
  final String? username;

  /// Every sign-in identifier of the user, when the server sends them.
  final List<FoxIdentifier> identifiers;

  /// The identifiers are frozen after a disputed change (management and
  /// identifier views); `false` when not sent.
  final bool frozen;

  /// A pending identifier change (management user object), as sent.
  final Map<String, dynamic>? identifierChange;
  final String? name;
  final String country;
  final String status;

  /// The user's labels. Each value is a [String] or a `List<String>` (a label
  /// group with `selection: multiple` holds a list); see [label] and
  /// [labelValues] for typed reads.
  final Map<String, dynamic> labels;
  final String createdAt;
  final String? lastSignInAt;

  /// Values of the application's user fields (username, phone, custom
  /// fields…), or `null` when the user has none.
  final Map<String, dynamic>? profile;

  const FoxUser({
    required this.id,
    required this.region,
    required this.email,
    required this.emailVerified,
    this.phone,
    this.phoneVerified = false,
    this.username,
    this.identifiers = const [],
    this.frozen = false,
    this.identifierChange,
    required this.name,
    required this.country,
    required this.status,
    required this.labels,
    required this.createdAt,
    required this.lastSignInAt,
    this.profile,
  });

  factory FoxUser.fromJson(Map<String, dynamic> json) {
    return FoxUser(
      id: json['id'] as String,
      region: json['region'] as String,
      email: json['email'] as String?,
      emailVerified: json['email_verified'] == true,
      phone: json['phone'] as String?,
      phoneVerified: json['phone_verified'] == true,
      username: json['username'] as String?,
      identifiers: parseIdentifiers(json['identifiers']),
      frozen: json['frozen'] == true,
      identifierChange: json['identifier_change'] is Map
          ? Map<String, dynamic>.from(json['identifier_change'] as Map)
          : null,
      name: json['name'] as String?,
      country: json['country'] as String,
      status: json['status'] as String,
      labels: _labelsFromJson(json['labels']),
      createdAt: json['created_at'] as String,
      lastSignInAt: json['last_sign_in_at'] as String?,
      profile: json['profile'] is Map
          ? Map<String, dynamic>.from(json['profile'] as Map)
          : null,
    );
  }

  /// The label [key] when it has a single value; `null` when the user does
  /// not have it or it is a list.
  String? label(String key) {
    final value = labels[key];
    return value is String ? value : null;
  }

  /// Every value of the label [key]: one element for a single value, the
  /// elements of a list, nothing when the user does not have it.
  List<String> labelValues(String key) {
    final value = labels[key];
    if (value is String) return [value];
    if (value is Iterable) return value.whereType<String>().toList();
    return const [];
  }

  Map<String, dynamic> toJson() => {
        'id': id,
        'region': region,
        'email': email,
        'email_verified': emailVerified,
        if (phone != null) 'phone': phone,
        'phone_verified': phoneVerified,
        if (username != null) 'username': username,
        if (identifiers.isNotEmpty)
          'identifiers': [for (final i in identifiers) i.toJson()],
        if (frozen) 'frozen': true,
        if (identifierChange != null) 'identifier_change': identifierChange,
        'name': name,
        'country': country,
        'status': status,
        'labels': labels,
        'created_at': createdAt,
        'last_sign_in_at': lastSignInAt,
        if (profile != null) 'profile': profile,
      };
}

/// An access/refresh token pair.
class FoxTokenPair {
  final String sessionId;
  final String accessToken;
  final String refreshToken;
  final String tokenType;
  final int expiresIn;

  const FoxTokenPair({
    required this.sessionId,
    required this.accessToken,
    required this.refreshToken,
    required this.tokenType,
    required this.expiresIn,
  });

  factory FoxTokenPair.fromJson(Map<String, dynamic> json) => FoxTokenPair(
        sessionId: json['session_id'] as String,
        accessToken: json['access_token'] as String,
        refreshToken: json['refresh_token'] as String,
        tokenType: json['token_type'] as String,
        expiresIn: json['expires_in'] as int,
      );

  Map<String, dynamic> toJson() => {
        'session_id': sessionId,
        'access_token': accessToken,
        'refresh_token': refreshToken,
        'token_type': tokenType,
        'expires_in': expiresIn,
      };
}

/// A fresh session: a [FoxTokenPair] plus the signed-in [user].
class FoxSession {
  final FoxUser user;
  final FoxTokenPair tokens;

  const FoxSession({required this.user, required this.tokens});

  /// Reads `{"user": {...}, ...token pair}`, the API's session shape. A
  /// flat body (user fields next to the tokens) is accepted too.
  factory FoxSession.fromJson(Map<String, dynamic> json) => FoxSession(
        user: FoxUser.fromJson(json['user'] is Map
            ? Map<String, dynamic>.from(json['user'] as Map)
            : json),
        tokens: FoxTokenPair.fromJson(json),
      );
}

/// The signed-in/signed-out state of a [FoxLoginClient], delivered on
/// [FoxLoginClient.changes].
sealed class AuthState {
  const AuthState();
}

/// Someone is signed in.
class SignedIn extends AuthState {
  final FoxUser user;
  const SignedIn(this.user);

  @override
  bool operator ==(Object other) =>
      other is SignedIn && other.user.id == user.id;

  @override
  int get hashCode => Object.hash(SignedIn, user.id);

  @override
  String toString() => 'SignedIn(${user.id})';
}

/// Nobody is signed in.
class SignedOut extends AuthState {
  const SignedOut();

  @override
  bool operator ==(Object other) => other is SignedOut;

  @override
  int get hashCode => 0;

  @override
  String toString() => 'SignedOut()';
}

/// The result of a sign-in step ([FoxLoginClient.signIn],
/// [FoxLoginClient.verifySignUp], [FoxLoginClient.signInWithCode],
/// [FoxLoginClient.signInWithSms], [FoxLoginClient.confirmPasswordReset]):
///
/// - [SignInSuccess]: done, the session is stored.
/// - [MfaRequired]: the account has two-factor authentication on; ask for
///   the 6-digit (or recovery) code, then [FoxLoginClient.verifyMfa].
/// - [MfaSetupRequired]: the application requires 2FA and this user has
///   none yet; show the QR from `setupTotp(mfaToken: …)`, then
///   `enableTotp(code: …, mfaToken: …)` signs in.
///
/// - [RequirementsRequired]: the password (or code) was right but the
///   account owes something first (missing fields, an identifier to verify,
///   2FA to set up). Nothing is stored as signed in; meet them with
///   `getProfile` / `updateProfile` / the identifier calls, then
///   [FoxLoginClient.completeRequirements].
///
/// Nothing is stored for [MfaRequired], [MfaSetupRequired] or
/// [RequirementsRequired].
sealed class SignInResult {
  const SignInResult();
}

/// The user is signed in; the session has been stored.
class SignInSuccess extends SignInResult {
  final FoxUser user;
  const SignInSuccess(this.user);

  @override
  bool operator ==(Object other) =>
      other is SignInSuccess && other.user.id == user.id;

  @override
  int get hashCode => Object.hash(SignInSuccess, user.id);

  @override
  String toString() => 'SignInSuccess(${user.id})';
}

/// The account has two-factor authentication on. Nothing was stored; call
/// [FoxLoginClient.verifyMfa] with [mfaToken] and the user's code.
class MfaRequired extends SignInResult {
  final String mfaToken;

  /// The second factors the user can finish with: `totp`, `sms`, `passkey`
  /// (empty when the server did not say).
  final List<String> factors;

  const MfaRequired(this.mfaToken, {this.factors = const []});

  @override
  bool operator ==(Object other) =>
      other is MfaRequired && other.mfaToken == mfaToken;

  @override
  int get hashCode => Object.hash(MfaRequired, mfaToken);

  @override
  String toString() => 'MfaRequired($mfaToken)';
}

/// The application requires two-factor authentication and this user has
/// none yet. Nothing was stored; call [FoxLoginClient.setupTotp] and then
/// [FoxLoginClient.enableTotp] (or [FoxLoginClient.setupSmsMfa] and
/// [FoxLoginClient.enableSmsMfa]) with [mfaToken] to finish the sign-in.
class MfaSetupRequired extends SignInResult {
  final String mfaToken;

  /// The factors the application lets the user set up, e.g. `totp`, `sms`
  /// (empty when the server did not say).
  final List<String> factors;

  const MfaSetupRequired(this.mfaToken, {this.factors = const []});

  @override
  bool operator ==(Object other) =>
      other is MfaSetupRequired && other.mfaToken == mfaToken;

  @override
  int get hashCode => Object.hash(MfaSetupRequired, mfaToken);

  @override
  String toString() => 'MfaSetupRequired($mfaToken)';
}

/// `status: "requirements"`: the sign-in is restricted until the account
/// meets [requirements]. [requirementsToken] works only for
/// `GET`/`PATCH /v1/client/profile`, identifier changes and
/// `POST /v1/client/requirements/complete`; the client keeps it and uses it
/// for those calls ([FoxLoginClient.completeRequirements]).
class RequirementsRequired extends SignInResult {
  /// `data_required`, `mfa_setup_required`, `verification_required`.
  final List<String> requirements;

  /// What the forms need: `fields` (missing user fields), `identifiers`
  /// (missing identifier kinds), `verify` (`{id, kind, value}` to verify).
  final Map<String, dynamic> details;

  /// The restricted token (a JWT with a `req` claim).
  final String requirementsToken;

  /// Seconds the token is valid for.
  final int expiresIn;

  /// The user, when the server sent it.
  final FoxUser? user;

  const RequirementsRequired({
    required this.requirements,
    required this.details,
    required this.requirementsToken,
    required this.expiresIn,
    this.user,
  });

  /// Reads a `status: "requirements"` sign-in answer.
  factory RequirementsRequired.fromJson(Map<String, dynamic> json) {
    return RequirementsRequired(
      requirements: ((json['requirements'] as List?) ?? const [])
          .whereType<String>()
          .toList(),
      details: json['details'] is Map
          ? Map<String, dynamic>.from(json['details'] as Map)
          : const {},
      requirementsToken:
          (json['requirements_token'] ?? json['access_token'] ?? '') as String,
      expiresIn: json['expires_in'] as int? ?? 0,
      user: json['user'] is Map
          ? FoxUser.fromJson(Map<String, dynamic>.from(json['user'] as Map))
          : null,
    );
  }

  /// Missing user fields must be filled in (`details['fields']`).
  bool get dataRequired => requirements.contains('data_required');

  /// An identifier must be added or verified (`details['identifiers']`,
  /// `details['verify']`).
  bool get verificationRequired =>
      requirements.contains('verification_required');

  /// Two-factor authentication must be set up.
  bool get mfaSetupRequired => requirements.contains('mfa_setup_required');

  /// The missing field keys.
  List<String> get missingFields =>
      ((details['fields'] as List?) ?? const []).whereType<String>().toList();

  /// The missing identifier kinds.
  List<String> get missingIdentifiers =>
      ((details['identifiers'] as List?) ?? const [])
          .whereType<String>()
          .toList();

  @override
  bool operator ==(Object other) =>
      other is RequirementsRequired &&
      other.requirementsToken == requirementsToken;

  @override
  int get hashCode => Object.hash(RequirementsRequired, requirementsToken);

  @override
  String toString() => 'RequirementsRequired($requirements)';
}

/// The answer of [FoxLoginClient.setupTotp]: show [otpauthUrl] as a QR code
/// (or [secret] for manual entry).
class FoxTotpSetup {
  final String secret;
  final String otpauthUrl;

  const FoxTotpSetup({required this.secret, required this.otpauthUrl});

  factory FoxTotpSetup.fromJson(Map<String, dynamic> json) => FoxTotpSetup(
        secret: json['secret'] as String,
        otpauthUrl: json['otpauth_url'] as String,
      );
}

/// The answer of [FoxLoginClient.enableTotp].
class FoxTotpEnabled {
  /// One-time recovery codes; show them once. Empty when the application
  /// turned recovery codes off.
  final List<String> recoveryCodes;

  /// The signed-in user when `enableTotp` finished a sign-in (with an
  /// `mfaToken`), otherwise `null`.
  final FoxUser? user;

  const FoxTotpEnabled({required this.recoveryCodes, this.user});
}

/// The answer of [FoxLoginClient.checkIp]: the visitor's IP country and
/// whether the application lets them sign up / sign in from there.
class FoxIpCheck {
  /// ISO country code of the visitor's IP, or `null` when unknown.
  final String? country;
  final bool signUpAllowed;
  final bool signInAllowed;

  /// The application checks the IP country (only-listed-countries mode).
  final bool ipCheck;

  const FoxIpCheck({
    required this.country,
    required this.signUpAllowed,
    required this.signInAllowed,
    required this.ipCheck,
  });

  factory FoxIpCheck.fromJson(Map<String, dynamic> json) => FoxIpCheck(
        country: json['country'] as String?,
        signUpAllowed: json['sign_up_allowed'] == true,
        signInAllowed: json['sign_in_allowed'] == true,
        ipCheck: json['ip_check'] == true,
      );
}

/// Whether a user field is shown at sign-up: `off`, `optional` or
/// `required`, and whether the user may change it later.
class FoxFieldRule {
  final String mode;
  final bool editable;

  const FoxFieldRule({required this.mode, required this.editable});

  factory FoxFieldRule.fromJson(Map<String, dynamic> json) => FoxFieldRule(
        mode: _modeOf(json['mode']),
        editable: json['editable'] as bool? ?? false,
      );
}

/// A field mode; `on` is read as `optional`.
String _modeOf(Object? raw) {
  final mode = raw is String ? raw : 'off';
  return mode == 'on' ? 'optional' : mode;
}

/// An application-defined user field. [type] is `text`, `number`, `date`,
/// `boolean`, `select` or `url`; [options] is set for `select`.
class FoxCustomField {
  final String key;
  final String label;
  final String type;
  final String mode;
  final bool editable;
  final List<String>? options;

  /// When the field was turned off (RFC 3339), `null` while it is on. A
  /// custom field can be deleted once it has been off for 30 days.
  final String? offSince;

  const FoxCustomField({
    required this.key,
    required this.label,
    required this.type,
    required this.mode,
    required this.editable,
    this.options,
    this.offSince,
  });

  factory FoxCustomField.fromJson(Map<String, dynamic> json) => FoxCustomField(
        key: json['key'] as String,
        label: json['label'] as String? ?? json['key'] as String,
        type: json['type'] as String? ?? 'text',
        mode: _modeOf(json['mode']),
        editable: json['editable'] as bool? ?? false,
        options: (json['options'] as List?)?.cast<String>(),
        offSince: json['off_since'] as String?,
      );
}

/// The public configuration of an application, from
/// [FoxLoginClient.getAppConfig]: which sign-in methods are on, the
/// providers and the user fields the sign-up form should show.
class FoxAppConfig {
  final String id;
  final String name;
  final String region;

  /// Password sign-in is on.
  final bool passwordSignIn;

  /// Sign-in with an emailed code is on.
  final bool emailCodeSignIn;

  /// "Sign in with Google" is on.
  final bool googleEnabled;

  /// Sign-in with an emailed link is on ([FoxLoginClient.sendMagicLink]).
  final bool magicLinkSignIn;

  /// Users can sign in with their username instead of the email
  /// (`sign_in.username`, SDK contract 0.11): pass it as
  /// `FoxLoginClient.signIn(identifier: ...)`.
  final bool usernameSignIn;

  /// SMS sign-in is on (`sign_in.sms`); the phone identifier is on with it.
  final bool smsSignIn;

  /// The social providers that are on: `google`, `microsoft`, `github`,
  /// `apple` (see [FoxLoginClient.oauthSignInUrl]).
  final List<String> enabledProviders;

  /// Apple sign-in of this application works only in its iOS app
  /// (`providers.apple.native_only`): hide the Apple button on web pages and
  /// use [FoxSocial.signInWithIdToken] on the device. The web sign-in URL
  /// answers `apple_native_only`.
  final bool appleNativeOnly;

  /// `public`, or `invitation_only`: hide the sign-up form; people join
  /// with [FoxLoginClient.acceptInvitation].
  final String signUpMode;

  /// `code`, or `link`: [FoxLoginClient.startPasswordReset] emails a link to
  /// your reset page instead of a code.
  final String passwordResetMethod;

  /// Passkeys are on for the application.
  final bool passkeysEnabled;

  /// The WebAuthn relying party id of the passkeys, when sent.
  final String? passkeyRpId;

  /// Built-in user fields keyed by name (`username`, `phone`, …).
  final Map<String, FoxFieldRule> fields;

  /// The application's custom fields.
  final List<FoxCustomField> customFields;

  /// `all` or `only_listed`.
  final String countryRestrictionMode;

  /// The allowed countries when [countryRestrictionMode] is `only_listed`.
  final List<String> countries;

  /// Where users are stored: hosts per region and the country → region map.
  /// `null` on servers that do not send it.
  final FoxRegions? regions;

  /// Which identifiers sign-up and sign-in take (email / phone / username
  /// modes, the default calling code). `null` on servers that do not
  /// send it (email only).
  final FoxIdentifierSettings? identifiers;

  const FoxAppConfig({
    required this.id,
    required this.name,
    required this.region,
    required this.passwordSignIn,
    required this.emailCodeSignIn,
    required this.googleEnabled,
    this.magicLinkSignIn = false,
    this.usernameSignIn = false,
    this.smsSignIn = false,
    this.enabledProviders = const [],
    this.appleNativeOnly = false,
    this.signUpMode = 'public',
    this.passwordResetMethod = 'code',
    this.passkeysEnabled = false,
    this.passkeyRpId,
    required this.fields,
    required this.customFields,
    required this.countryRestrictionMode,
    required this.countries,
    this.regions,
    this.identifiers,
  });

  factory FoxAppConfig.fromJson(Map<String, dynamic> json) {
    final signIn = (json['sign_in'] as Map?) ?? const {};
    final providers = (json['providers'] as Map?) ?? const {};
    final google = (providers['google'] as Map?) ?? const {};
    final passkeys = (json['passkeys'] as Map?) ?? const {};
    final userFields = (json['user_fields'] as Map?) ?? const {};
    final restriction = (json['country_restriction'] as Map?) ?? const {};
    return FoxAppConfig(
      id: json['id'] as String,
      name: json['name'] as String? ?? '',
      region: json['region'] as String? ?? '',
      passwordSignIn: signIn['password'] == true,
      emailCodeSignIn: signIn['email_code'] == true,
      googleEnabled: google['enabled'] == true,
      magicLinkSignIn: signIn['magic_link'] == true,
      usernameSignIn: signIn['username'] == true,
      smsSignIn: signIn['sms'] == true,
      enabledProviders: [
        for (final p in socialProviders)
          if ((providers[p] as Map?)?['enabled'] == true) p,
      ],
      appleNativeOnly: (providers['apple'] as Map?)?['native_only'] == true,
      signUpMode: (json['sign_up'] as Map?)?['mode'] as String? ?? 'public',
      passwordResetMethod:
          (json['password_reset'] as Map?)?['method'] as String? ?? 'code',
      passkeysEnabled: passkeys['enabled'] == true,
      passkeyRpId: passkeys['rp_id'] as String?,
      fields: ((userFields['fields'] as Map?) ?? const {}).map((k, v) =>
          MapEntry(k as String,
              FoxFieldRule.fromJson(Map<String, dynamic>.from(v as Map)))),
      customFields: ((userFields['custom'] as List?) ?? const [])
          .map((f) =>
              FoxCustomField.fromJson(Map<String, dynamic>.from(f as Map)))
          .toList(),
      countryRestrictionMode: restriction['mode'] as String? ?? 'all',
      countries: ((restriction['countries'] as List?) ?? const [])
          .cast<String>()
          .toList(),
      regions: json['regions'] is Map
          ? FoxRegions.fromJson(
              Map<String, dynamic>.from(json['regions'] as Map))
          : null,
      identifiers: json['identifiers'] is Map
          ? FoxIdentifierSettings.fromJson(
              Map<String, dynamic>.from(json['identifiers'] as Map))
          : null,
    );
  }

  /// `off`, `optional` or `required` for a built-in or custom field; `off`
  /// when the application does not know the field.
  String fieldMode(String key) {
    final rule = fields[key];
    if (rule != null) return rule.mode;
    for (final field in customFields) {
      if (field.key == key) return field.mode;
    }
    return 'off';
  }
}

/// Where a user is stored, from [FoxLoginClient.locate].
class FoxLocation {
  /// The region, e.g. `EU` or `TR`.
  final String region;

  /// The host to send that user's calls to, e.g.
  /// `https://eu.auth.foxlogin.app` (no trailing slash).
  final String host;

  const FoxLocation({required this.region, required this.host});

  @override
  String toString() => 'FoxLocation($region, $host)';
}

/// Users live in their country's region: the host of each region, which
/// country is stored where, and the region of every other country.
class FoxRegions {
  /// Region → host, e.g. `{"EU": "https://eu.auth.foxlogin.app"}`.
  final Map<String, String> hosts;

  /// Country → region for countries not stored in [defaultRegion], e.g.
  /// `{"TR": "TR"}`.
  final Map<String, String> countries;

  /// The region of every country not in [countries], e.g. `EU`.
  final String defaultRegion;

  const FoxRegions({
    required this.hosts,
    required this.countries,
    required this.defaultRegion,
  });

  factory FoxRegions.fromJson(Map<String, dynamic> json) => FoxRegions(
        hosts: ((json['hosts'] as Map?) ?? const {})
            .map((k, v) => MapEntry(k as String, v as String)),
        countries: ((json['countries'] as Map?) ?? const {})
            .map((k, v) => MapEntry(k as String, v as String)),
        defaultRegion: json['default'] as String? ?? 'EU',
      );
}

/// The answer of [FoxLoginClient.checkAvailability].
class FoxAvailability {
  /// `username` or `phone`.
  final String field;

  /// The value as Fox Login stores it (a phone number in E.164 form).
  final String value;

  /// Valid and not taken by another user of the application.
  final bool available;

  const FoxAvailability({
    required this.field,
    required this.value,
    required this.available,
  });

  factory FoxAvailability.fromJson(Map<String, dynamic> json) =>
      FoxAvailability(
        field: json['field'] as String,
        value: json['value'] as String,
        available: json['available'] == true,
      );
}

/// The query of the page Google sign-in returns to, read by
/// [parseGoogleRedirect]. Exactly one of [code], [ticket] (with
/// [countryRequired] or [profileRequired]) or [error] is set.
class GoogleRedirect {
  /// `fox_code`: pass to [FoxLoginClient.exchangeGoogleCode].
  final String? code;

  /// `fox_ticket` when [countryRequired] or [profileRequired]: ask the user
  /// for the missing details, then call
  /// [FoxLoginClient.completeGoogleSignUp].
  final String? ticket;

  /// `fox_fields` when [profileRequired]: the application's required fields
  /// Google does not give, e.g. `['username']`.
  final List<String>? fields;

  /// `fox_country` when [profileRequired]: the country Fox Login already
  /// knows, or `null` when it must be asked too.
  final String? country;

  /// `fox_error`, e.g. `access_denied`: the sign-in did not finish.
  final String? error;

  /// The `state` passed to [FoxLoginClient.googleSignInUrl], unchanged.
  final String? state;

  /// `fox_region` (e.g. `tr`): the region that issued [code] (or
  /// [magicToken]). Pass it to [FoxLoginClient.exchangeGoogleCode] so the
  /// code is exchanged there.
  final String? region;

  /// `fox_magic`: the token of an emailed sign-in link; pass it to
  /// [FoxLoginClient.signInWithMagicLink] with [region].
  final String? magicToken;

  /// `fox_status` as sent, e.g. `email_code_required` or
  /// `social_link_ready`; `null` when the return carried none.
  final String? status;

  const GoogleRedirect({
    this.magicToken,
    this.status,
    this.code,
    this.ticket,
    this.error,
    this.state,
    this.region,
    this.fields,
    this.country,
  });

  /// `fox_status=country_required`: a new user whose country is needed.
  bool get countryRequired =>
      ticket != null &&
      fields == null &&
      !emailCodeRequired &&
      !socialLinkReady;

  /// `fox_status=email_code_required`: the provider did not verify the
  /// email. Send a code with [FoxSocial.startSocialEmailCode] ([ticket],
  /// [region]) and finish with [FoxSocial.finishSocialEmailCode].
  bool get emailCodeRequired =>
      ticket != null && status == 'email_code_required';

  /// `fox_status=social_link_ready`: the signed-in user came back from
  /// linking a social account; finish with [FoxSocial.finishSocialLink]
  /// ([ticket], [region]).
  bool get socialLinkReady => ticket != null && status == 'social_link_ready';

  /// `fox_status=profile_required`: a new user who must fill in [fields]
  /// (and the country when [country] is `null`).
  bool get profileRequired => ticket != null && fields != null;

  /// The return of an emailed sign-in link (`fox_magic`).
  bool get isMagicLink => magicToken != null;
}

/// The social sign-in providers [FoxLoginClient.oauthSignInUrl] accepts.
const socialProviders = ['google', 'microsoft', 'github', 'apple'];

/// The hosted pages [FoxLoginClient.hostedSignInUrl] can open.
const hostedPages = ['sign-in', 'sign-up', 'reset-password'];

/// What [FoxLoginClient.handleRedirect] found in a return URL.
///
/// - [RedirectCompleted]: a code or sign-in link was exchanged; see
///   [RedirectCompleted.result].
/// - [RedirectCountryRequired]: a new social user; ask for the country, then
///   [FoxLoginClient.completeGoogleSignUp].
/// - [RedirectProfileRequired]: a new social user who must fill in
///   [RedirectProfileRequired.fields] first.
/// - [RedirectEmailCodeRequired]: the provider did not verify the email;
///   [FoxSocial.startSocialEmailCode], then [FoxSocial.finishSocialEmailCode].
/// - [RedirectSocialLinkReady]: a signed-in user linked a social account;
///   finish with [FoxSocial.finishSocialLink].
sealed class FoxRedirectResult {
  const FoxRedirectResult();
}

/// The return was exchanged for a sign-in result.
class RedirectCompleted extends FoxRedirectResult {
  final SignInResult result;
  const RedirectCompleted(this.result);
}

/// A new social user whose country is needed.
class RedirectCountryRequired extends FoxRedirectResult {
  final String ticket;
  const RedirectCountryRequired(this.ticket);
}

/// A new social user who must fill in [fields] (and the country when
/// [country] is `null`).
class RedirectProfileRequired extends FoxRedirectResult {
  final String ticket;
  final List<String> fields;
  final String? country;
  const RedirectProfileRequired(this.ticket, this.fields, this.country);
}

/// The provider did not verify the email (`fox_status=email_code_required`):
/// call [FoxSocial.startSocialEmailCode] with [ticket] and [region], then
/// [FoxSocial.finishSocialEmailCode] with the code the person got. The
/// ticket lives 15 minutes.
class RedirectEmailCodeRequired extends FoxRedirectResult {
  final String ticket;
  final String? region;
  const RedirectEmailCodeRequired(this.ticket, this.region);
}

/// A signed-in user came back from linking a social account
/// (`fox_status=social_link_ready`): call [FoxSocial.finishSocialLink] with
/// [ticket] and [region] while signed in as the same user.
class RedirectSocialLinkReady extends FoxRedirectResult {
  final String ticket;
  final String? region;
  const RedirectSocialLinkReady(this.ticket, this.region);
}

/// The answer of [FoxLoginClient.stepUp]: when the user last proved who they
/// are and how. The stored access token now carries these claims.
class FoxStepUpResult {
  /// Seconds since the epoch.
  final int authTime;

  /// How the user signed in, e.g. `['pwd']` or `['pwd', 'otp']`.
  final List<String> amr;

  /// Whether a second factor was used.
  final bool mfa;

  const FoxStepUpResult(
      {required this.authTime, required this.amr, required this.mfa});
}

/// The answer of [FoxLoginClient.enableSmsMfa].
class FoxSmsMfaEnabled {
  /// The number codes go to, as Fox Login stores it.
  final String phone;

  /// The signed-in user when `enableSmsMfa` finished a sign-in (with an
  /// `mfaToken`), otherwise `null`.
  final FoxUser? user;

  const FoxSmsMfaEnabled({required this.phone, this.user});
}

/// A passkey of the signed-in user.
class FoxPasskey {
  final String id;
  final String name;

  /// The passkey's provider syncs it to the user's other devices.
  final bool backedUp;
  final String? createdAt;
  final String? lastUsedAt;

  const FoxPasskey({
    required this.id,
    required this.name,
    required this.backedUp,
    this.createdAt,
    this.lastUsedAt,
  });

  factory FoxPasskey.fromJson(Map<String, dynamic> json) => FoxPasskey(
        id: json['id'] as String,
        name: json['name'] as String? ?? '',
        backedUp: json['backed_up'] == true,
        createdAt: json['created_at'] as String?,
        lastUsedAt: json['last_used_at'] as String?,
      );
}

/// A social account linked to the signed-in user, from
/// [FoxSocial.listSocialAccounts].
class FoxSocialAccount {
  /// `google`, `microsoft`, `github`, `apple`, …
  final String provider;

  /// The email the provider gave, when it gave one.
  final String? email;

  /// RFC 3339.
  final String linkedAt;

  /// RFC 3339; `null` when never used to sign in.
  final String? lastUsedAt;

  const FoxSocialAccount({
    required this.provider,
    this.email,
    required this.linkedAt,
    this.lastUsedAt,
  });

  factory FoxSocialAccount.fromJson(Map<String, dynamic> json) =>
      FoxSocialAccount(
        provider: json['provider'] as String,
        email: json['email'] as String?,
        linkedAt: json['linked_at'] as String? ?? '',
        lastUsedAt: json['last_used_at'] as String?,
      );
}

/// The start of linking a social account, from [FoxSocial.startSocialLink]:
/// send the browser to [url]. It comes back to the redirect URI with
/// `fox_status=social_link_ready` ([RedirectSocialLinkReady]).
class FoxSocialLinkStart {
  final String url;

  /// Seconds [url] stays usable.
  final int expiresIn;

  const FoxSocialLinkStart({required this.url, required this.expiresIn});

  factory FoxSocialLinkStart.fromJson(Map<String, dynamic> json) =>
      FoxSocialLinkStart(
        url: json['url'] as String,
        expiresIn: (json['expires_in'] as num?)?.toInt() ?? 0,
      );
}

/// The answer of [FoxSocial.startSocialEmailCode]: a code went to [email].
class FoxSocialEmailCodeSent {
  /// `code_sent`.
  final String status;

  /// The provider's email, masked (e.g. `e•••@example.com`): show it so the
  /// person knows where to look.
  final String? email;

  const FoxSocialEmailCodeSent({required this.status, this.email});

  factory FoxSocialEmailCodeSent.fromJson(Map<String, dynamic> json) =>
      FoxSocialEmailCodeSent(
        status: json['status'] as String? ?? 'code_sent',
        email: json['email'] as String?,
      );
}

/// The start of a passkey ceremony. [options] is WebAuthn's JSON form,
/// `{"publicKey": {...}}`, for a browser; native passkey APIs (Android
/// Credential Manager, Apple AuthenticationServices, most Flutter passkey
/// plugins) take the inner options, [publicKey] or [requestJson]. Send the
/// answer back with [passkeyToken].
class FoxPasskeyChallenge {
  /// Send it back with the authenticator's answer. Works once, for 5
  /// minutes.
  final String passkeyToken;
  final Map<String, dynamic> options;
  final int expiresIn;

  const FoxPasskeyChallenge({
    required this.passkeyToken,
    required this.options,
    required this.expiresIn,
  });

  /// The inner `publicKey` options; [options] itself when it has none.
  Map<String, dynamic> get publicKey => options['publicKey'] is Map
      ? Map<String, dynamic>.from(options['publicKey'] as Map)
      : options;

  /// [publicKey] as a JSON string: the `requestJson` of Android Credential
  /// Manager.
  String get requestJson => jsonEncode(publicKey);

  factory FoxPasskeyChallenge.fromJson(Map<String, dynamic> json) =>
      FoxPasskeyChallenge(
        passkeyToken: json['passkey_token'] as String,
        options: json['options'] is Map
            ? Map<String, dynamic>.from(json['options'] as Map)
            : const {},
        expiresIn: json['expires_in'] as int? ?? 0,
      );
}

/// A PKCE pair for the hosted pages: put [challenge] in the URL, keep
/// [verifier] secret until [FoxLoginClient.exchangeHostedCode].
class FoxPkce {
  final String verifier;
  final String challenge;

  const FoxPkce({required this.verifier, required this.challenge});

  @override
  String toString() => 'FoxPkce(challenge: $challenge)';
}

/// What an invitation token (`fox_invitation` in the emailed link) stands
/// for, from [FoxLoginClient.lookupInvitation].
class FoxInvitationInfo {
  /// `pending`.
  final String status;
  final String applicationId;
  final String applicationName;
  final String email;
  final String? country;
  final String? name;

  /// Profile values the invitation already sets.
  final Map<String, dynamic> profile;
  final String? inviterName;

  /// Labels the user will get. Each value is a [String] or a `List<String>`.
  final Map<String, dynamic> labels;
  final String? redirectUrl;
  final String? expiresAt;

  /// Password sign-in is on: [FoxLoginClient.acceptInvitation] may set one.
  final bool passwordAllowed;

  /// The account needs a password.
  final bool passwordRequired;

  /// The application's built-in user fields.
  final Map<String, FoxFieldRule> fields;

  /// The application's custom fields.
  final List<FoxCustomField> customFields;

  const FoxInvitationInfo({
    required this.status,
    required this.applicationId,
    required this.applicationName,
    required this.email,
    this.country,
    this.name,
    this.profile = const {},
    this.inviterName,
    this.labels = const {},
    this.redirectUrl,
    this.expiresAt,
    this.passwordAllowed = false,
    this.passwordRequired = false,
    this.fields = const {},
    this.customFields = const [],
  });

  factory FoxInvitationInfo.fromJson(Map<String, dynamic> json) {
    final app = (json['application'] as Map?) ?? const {};
    final password = (json['password'] as Map?) ?? const {};
    final userFields = (json['user_fields'] as Map?) ?? const {};
    return FoxInvitationInfo(
      status: json['status'] as String? ?? '',
      applicationId: app['id'] as String? ?? '',
      applicationName: app['name'] as String? ?? '',
      email: json['email'] as String? ?? '',
      country: json['country'] as String?,
      name: json['name'] as String?,
      profile: json['profile'] is Map
          ? Map<String, dynamic>.from(json['profile'] as Map)
          : const {},
      inviterName: json['inviter_name'] as String?,
      labels: _labelsFromJson(json['labels']),
      redirectUrl: json['redirect_url'] as String?,
      expiresAt: json['expires_at'] as String?,
      passwordAllowed: password['allowed'] == true,
      passwordRequired: password['required'] == true,
      fields: ((userFields['fields'] as Map?) ?? const {}).map((k, v) =>
          MapEntry(k as String,
              FoxFieldRule.fromJson(Map<String, dynamic>.from(v as Map)))),
      customFields: ((userFields['custom'] as List?) ?? const [])
          .map((f) =>
              FoxCustomField.fromJson(Map<String, dynamic>.from(f as Map)))
          .toList(),
    );
  }
}
