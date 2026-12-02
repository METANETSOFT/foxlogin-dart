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

  factory FoxSession.fromJson(Map<String, dynamic> json) => FoxSession(
        user: FoxUser.fromJson(json),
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
/// [FoxLoginClient.confirmPasswordReset]): either the user is signed in, or
/// the account has two-factor authentication on and a second factor is
/// needed. Nothing is stored for [MfaRequired]; finish with
/// [FoxLoginClient.verifyMfa].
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
