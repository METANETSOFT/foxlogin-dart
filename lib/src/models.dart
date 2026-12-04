/// Data models returned by the Fox Login client API.
library;

/// A Fox Login end user.
class FoxUser {
  final String id;
  final String region;
  final String email;
  final bool emailVerified;
  final String? name;
  final String country;
  final String status;
  final Map<String, String> labels;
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
    required this.name,
    required this.country,
    required this.status,
    required this.labels,
    required this.createdAt,
    required this.lastSignInAt,
    this.profile,
  });

  factory FoxUser.fromJson(Map<String, dynamic> json) {
    final rawLabels = json['labels'] as Map?;
    return FoxUser(
      id: json['id'] as String,
      region: json['region'] as String,
      email: json['email'] as String,
      emailVerified: json['email_verified'] as bool,
      name: json['name'] as String?,
      country: json['country'] as String,
      status: json['status'] as String,
      labels: rawLabels == null
          ? const {}
          : rawLabels.map((k, v) => MapEntry(k as String, v as String)),
      createdAt: json['created_at'] as String,
      lastSignInAt: json['last_sign_in_at'] as String?,
      profile: json['profile'] is Map
          ? Map<String, dynamic>.from(json['profile'] as Map)
          : null,
    );
  }

  Map<String, dynamic> toJson() => {
        'id': id,
        'region': region,
        'email': email,
        'email_verified': emailVerified,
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
/// Nothing is stored for [MfaRequired] or [MfaSetupRequired].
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
  const MfaRequired(this.mfaToken);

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
/// [FoxLoginClient.enableTotp] with [mfaToken] to finish the sign-in.
class MfaSetupRequired extends SignInResult {
  final String mfaToken;
  const MfaSetupRequired(this.mfaToken);

  @override
  bool operator ==(Object other) =>
      other is MfaSetupRequired && other.mfaToken == mfaToken;

  @override
  int get hashCode => Object.hash(MfaSetupRequired, mfaToken);

  @override
  String toString() => 'MfaSetupRequired($mfaToken)';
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
        mode: json['mode'] as String? ?? 'off',
        editable: json['editable'] as bool? ?? false,
      );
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

  const FoxCustomField({
    required this.key,
    required this.label,
    required this.type,
    required this.mode,
    required this.editable,
    this.options,
  });

  factory FoxCustomField.fromJson(Map<String, dynamic> json) => FoxCustomField(
        key: json['key'] as String,
        label: json['label'] as String? ?? json['key'] as String,
        type: json['type'] as String? ?? 'text',
        mode: json['mode'] as String? ?? 'off',
        editable: json['editable'] as bool? ?? false,
        options: (json['options'] as List?)?.cast<String>(),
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

  const FoxAppConfig({
    required this.id,
    required this.name,
    required this.region,
    required this.passwordSignIn,
    required this.emailCodeSignIn,
    required this.googleEnabled,
    required this.fields,
    required this.customFields,
    required this.countryRestrictionMode,
    required this.countries,
    this.regions,
  });

  factory FoxAppConfig.fromJson(Map<String, dynamic> json) {
    final signIn = (json['sign_in'] as Map?) ?? const {};
    final google = ((json['providers'] as Map?)?['google'] as Map?) ?? const {};
    final userFields = (json['user_fields'] as Map?) ?? const {};
    final restriction = (json['country_restriction'] as Map?) ?? const {};
    return FoxAppConfig(
      id: json['id'] as String,
      name: json['name'] as String? ?? '',
      region: json['region'] as String? ?? '',
      passwordSignIn: signIn['password'] == true,
      emailCodeSignIn: signIn['email_code'] == true,
      googleEnabled: google['enabled'] == true,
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

  /// `fox_region` (e.g. `tr`): the region that issued [code]. Pass it to
  /// [FoxLoginClient.exchangeGoogleCode] so the code is exchanged there.
  final String? region;

  const GoogleRedirect({
    this.code,
    this.ticket,
    this.error,
    this.state,
    this.region,
    this.fields,
    this.country,
  });

  /// `fox_status=country_required`: a new user whose country is needed.
  bool get countryRequired => ticket != null && fields == null;

  /// `fox_status=profile_required`: a new user who must fill in [fields]
  /// (and the country when [country] is `null`).
  bool get profileRequired => ticket != null && fields != null;
}
