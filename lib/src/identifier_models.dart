/// Data models of flexible sign-in identifiers (email, phone, username).
library;

import 'models.dart';

Map<String, dynamic> _map(Object? raw) =>
    raw is Map ? Map<String, dynamic>.from(raw) : <String, dynamic>{};

List<String> _strings(Object? raw) =>
    raw is List ? raw.whereType<String>().toList() : const <String>[];

/// A sign-in identifier of a user: an email address, a phone number (E.164)
/// or a username.
class FoxIdentifier {
  /// `idn_…`.
  final String id;

  /// `email`, `phone` or `username`.
  final String kind;

  /// The value as stored (a phone number in E.164 form).
  final String value;

  /// The user proved they own it (a username is always verified).
  final bool verified;

  /// When it was verified (RFC 3339), `null` when not verified.
  final String? verifiedAt;

  /// The primary identifier of its kind (the one in `email` / `phone` /
  /// `username` of the user).
  final bool primary;

  /// Who added it: `user`, `owner`, `social`, `import` or `guest`.
  final String source;

  /// `active`, `pending` (an unverified value given at sign-up, held for 24
  /// hours) or `quarantined` (an old value after a change).
  final String state;

  /// RFC 3339, when sent.
  final String? createdAt;

  const FoxIdentifier({
    required this.id,
    required this.kind,
    required this.value,
    required this.verified,
    this.verifiedAt,
    required this.primary,
    required this.source,
    required this.state,
    this.createdAt,
  });

  factory FoxIdentifier.fromJson(Map<String, dynamic> json) => FoxIdentifier(
        id: json['id'] as String? ?? '',
        kind: json['kind'] as String? ?? '',
        value: json['value'] as String? ?? '',
        verified: json['verified'] == true,
        verifiedAt: json['verified_at'] as String?,
        primary: json['primary'] == true,
        source: json['source'] as String? ?? 'user',
        state: json['state'] as String? ?? 'active',
        createdAt: json['created_at'] as String?,
      );

  Map<String, dynamic> toJson() => {
        'id': id,
        'kind': kind,
        'value': value,
        'verified': verified,
        'verified_at': verifiedAt,
        'primary': primary,
        'source': source,
        'state': state,
        if (createdAt != null) 'created_at': createdAt,
      };

  @override
  String toString() => 'FoxIdentifier($kind, $value)';
}

/// Which identifiers the application takes (`identifiers` of
/// `GET /v1/client/app`). Each mode is `off`, `optional` or `required`.
class FoxIdentifierSettings {
  final String email;
  final String phone;
  final String username;

  /// Guest accounts: [FoxLoginFrontend.signUpAsGuest] works.
  final bool guest;

  /// Digits (e.g. `90`) the sign-in box puts in front of a national phone
  /// number; `null` when the application sets none.
  final String? defaultCallingCode;

  const FoxIdentifierSettings({
    this.email = 'required',
    this.phone = 'off',
    this.username = 'off',
    this.guest = false,
    this.defaultCallingCode,
  });

  static String _mode(Object? v, String fallback) {
    if (v is! String) return fallback;
    return v == 'on' ? 'optional' : v;
  }

  factory FoxIdentifierSettings.fromJson(Map<String, dynamic> json) =>
      FoxIdentifierSettings(
        email: _mode(json['email'], 'required'),
        phone: _mode(json['phone'], 'off'),
        username: _mode(json['username'], 'off'),
        guest: json['guest'] == true,
        defaultCallingCode: json['default_calling_code'] is String &&
                (json['default_calling_code'] as String).isNotEmpty
            ? json['default_calling_code'] as String
            : null,
      );

  /// The mode of [kind] (`email`, `phone`, `username`).
  String modeOf(String kind) => switch (kind) {
        'email' => email,
        'phone' => phone,
        'username' => username,
        _ => 'off',
      };

  /// [kind] can be used (not `off`).
  bool enabled(String kind) => modeOf(kind) != 'off';
}

/// What the sign-in box holds, read like the server reads it
/// ([classifyIdentifier]).
class FoxIdentifierKind {
  /// `email`, `phone` or `username`.
  final String kind;

  /// The value to send (a phone number in `+<digits>` form).
  final String value;

  const FoxIdentifierKind(this.kind, this.value);

  @override
  bool operator ==(Object other) =>
      other is FoxIdentifierKind && other.kind == kind && other.value == value;

  @override
  int get hashCode => Object.hash(kind, value);

  @override
  String toString() => 'FoxIdentifierKind($kind, $value)';
}

/// The sign-in box rule of Fox Login: trimmed; contains `@` → email;
/// otherwise spaces, `-`, `(`, `)` and `.` are dropped and `+digits` is a
/// phone number; with [defaultCallingCode] a number of at least 6 digits is
/// a national phone number (`00…` → `+…`, a leading `0` dropped, the code
/// put in front); anything else is a username.
///
/// ```dart
/// classifyIdentifier('0532 123 45 67', defaultCallingCode: '90');
/// // FoxIdentifierKind(phone, +905321234567)
/// ```
FoxIdentifierKind classifyIdentifier(String typed,
    {String? defaultCallingCode}) {
  final t = typed.trim();
  if (t.contains('@')) return FoxIdentifierKind('email', t);
  final compact = t.replaceAll(RegExp(r'[ \-().]'), '');
  final digits = RegExp(r'^\d+$');
  if (compact.startsWith('+') &&
      compact.length > 1 &&
      digits.hasMatch(compact.substring(1))) {
    return FoxIdentifierKind('phone', compact);
  }
  final cc = defaultCallingCode;
  if (cc != null &&
      cc.isNotEmpty &&
      compact.length >= 6 &&
      digits.hasMatch(compact)) {
    if (compact.startsWith('00')) {
      return FoxIdentifierKind('phone', '+${compact.substring(2)}');
    }
    final national = compact.startsWith('0') ? compact.substring(1) : compact;
    return FoxIdentifierKind('phone', '+$cc$national');
  }
  return FoxIdentifierKind('username', t);
}

/// The answer of [FoxLoginFrontend.signUp]: a code was sent
/// ([verificationSent], [channel] `email` or `phone`), or — for a
/// username-only sign-up — the account was made at once and [result] is the
/// sign-in result.
class FoxSignUpResult {
  /// `verification_sent`, or `signed_in` / `mfa_setup_required` /
  /// `requirements` when [result] is set.
  final String status;

  /// `email` or `phone` when a code was sent.
  final String? channel;

  /// Set when the sign-up signed in at once (username only).
  final SignInResult? result;

  const FoxSignUpResult({required this.status, this.channel, this.result});

  /// A code went to [channel]; finish with `verifySignUp`.
  bool get verificationSent => status == 'verification_sent';
}

/// One step of an identifier change.
class FoxIdentifierChangeStep {
  /// `factor` or `new_code`. `old_code` only on legacy changes started
  /// before 2026-12-15 (see the deprecated `submitOldCode`).
  final String step;
  final bool done;

  const FoxIdentifierChangeStep({required this.step, required this.done});

  factory FoxIdentifierChangeStep.fromJson(Map<String, dynamic> json) =>
      FoxIdentifierChangeStep(
        step: json['step'] as String? ?? '',
        done: json['done'] == true,
      );
}

/// An identifier change in progress
/// (`POST /v1/client/identifiers/changes`).
class FoxIdentifierChange {
  final String id;

  /// `add`, `change` or `delete`.
  final String action;

  /// `email`, `phone` or `username`.
  final String kind;

  /// What is left to do, in order.
  final List<FoxIdentifierChangeStep> steps;

  /// The strong factors the `factor` step accepts: `totp`, `passkey`,
  /// `recovery_code`.
  final List<String> factors;

  /// RFC 3339.
  final String? expiresAt;

  /// Every field as sent.
  final Map<String, dynamic> raw;

  const FoxIdentifierChange({
    required this.id,
    required this.action,
    required this.kind,
    required this.steps,
    required this.factors,
    this.expiresAt,
    this.raw = const {},
  });

  /// Reads `{"change": {...}}` or the change object itself.
  factory FoxIdentifierChange.fromJson(Map<String, dynamic> json) {
    final c = json['change'] is Map ? _map(json['change']) : json;
    return FoxIdentifierChange(
      id: c['id'] as String? ?? '',
      action: c['action'] as String? ?? '',
      kind: c['kind'] as String? ?? '',
      steps: ((c['steps'] as List?) ?? const [])
          .whereType<Map>()
          .map((s) => FoxIdentifierChangeStep.fromJson(_map(s)))
          .toList(),
      factors: _strings(c['factors']),
      expiresAt: c['expires_at'] as String?,
      raw: Map.unmodifiable(c),
    );
  }

  /// The steps not done yet.
  List<String> get pendingSteps => [
        for (final s in steps)
          if (!s.done) s.step
      ];
}

/// The answer of [FoxIdentifiers.listIdentifiers].
class FoxIdentifierList {
  final List<FoxIdentifier> identifiers;

  /// The user's strong factors: `totp`, `passkey`, `recovery_codes`.
  final Map<String, dynamic> factors;

  /// The identifiers are frozen (a disputed change); changes answer
  /// `423 identifiers_frozen`.
  final bool frozen;

  const FoxIdentifierList({
    required this.identifiers,
    this.factors = const {},
    this.frozen = false,
  });

  factory FoxIdentifierList.fromJson(Map<String, dynamic> json) =>
      FoxIdentifierList(
        identifiers: parseIdentifiers(json['identifiers']),
        factors: _map(json['factors']),
        frozen: json['frozen'] == true,
      );
}

/// Reads a JSON list of identifiers; anything else gives an empty list.
List<FoxIdentifier> parseIdentifiers(Object? raw) => raw is List
    ? raw.whereType<Map>().map((m) => FoxIdentifier.fromJson(_map(m))).toList()
    : const [];
