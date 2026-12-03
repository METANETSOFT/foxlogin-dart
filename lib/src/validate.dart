/// Format checks that run in the app before anything is sent.
///
/// The API applies the same rules (and decides), so these only give users a
/// faster, clearer error.
library;

final _emailPattern = RegExp(r'^[^\s@]+@[^\s@.][^\s@]*\.[^\s@.]+$');
final _phonePattern = RegExp(r'^\+[1-9]\d{6,14}$');
final _phoneSeparators = RegExp(r'[\s\-()]');
final _usernamePattern = RegExp(r'^[A-Za-z0-9_.-]{3,32}$');

/// Checks that [email] looks like an email address: one `@`, something
/// before it (at most 64 characters), a domain with a dot after it, no
/// spaces and no `..` in the domain, at most 254 characters in total.
/// Surrounding whitespace is ignored.
///
/// It does not prove the address exists: Fox Login sends a 6-digit code for
/// that.
///
/// ```dart
/// isValidEmail('ayse@anka.com.tr'); // true
/// isValidEmail('ayse@anka');        // false: no dot in the domain
/// ```
bool isValidEmail(String email) {
  final e = email.trim();
  if (e.length > 254) return false;
  final at = e.lastIndexOf('@');
  if (at < 1 || at > 64) return false;
  return _emailPattern.hasMatch(e) && !e.substring(at).contains('..');
}

/// Normalises a phone number to the international (E.164) form Fox Login
/// stores: spaces, dashes and brackets are removed. The number must start
/// with `+` and the country code (`+90` Türkiye, `+49` Germany, `+1` USA…)
/// and have 7 to 15 digits. Returns `null` when it can't be one.
///
/// ```dart
/// normalizePhone('+90 (532) 123-45-67'); // '+905321234567'
/// normalizePhone('0532 123 45 67');      // null: the country code is missing
/// ```
String? normalizePhone(String phone) {
  final p = phone.trim().replaceAll(_phoneSeparators, '');
  return _phonePattern.hasMatch(p) ? p : null;
}

/// True when [phone] has a `+`, a country code and 7 to 15 digits, i.e.
/// when [normalizePhone] accepts it.
///
/// ```dart
/// isValidPhone('+1 415 555 2671'); // true
/// isValidPhone('05321234567');     // false: needs + and the country code
/// ```
bool isValidPhone(String phone) => normalizePhone(phone) != null;

/// Usernames: 3 to 32 characters, letters, digits, `_`, `.` and `-`, no `@`
/// (so a username never looks like an email). Surrounding whitespace is
/// ignored. Unique in the application, ignoring case: check with
/// `FoxLoginClient.checkAvailability`.
///
/// ```dart
/// isValidUsername('ece_k'); // true
/// isValidUsername('ec');    // false: too short
/// ```
bool isValidUsername(String username) =>
    _usernamePattern.hasMatch(username.trim());
