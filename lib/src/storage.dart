/// Pluggable storage for the session (refresh token, access token and user).
library;

/// Where [FoxLoginClient] keeps the session between app restarts.
///
/// Implement this to back the session with something durable, e.g.
/// `flutter_secure_storage`:
///
/// ```dart
/// class SecureSessionStorage implements SessionStorage {
///   final _storage = const FlutterSecureStorage();
///
///   @override
///   Future<String?> get(String key) => _storage.read(key: key);
///
///   @override
///   Future<void> set(String key, String value) =>
///       _storage.write(key: key, value: value);
///
///   @override
///   Future<void> remove(String key) => _storage.delete(key: key);
/// }
/// ```
abstract class SessionStorage {
  Future<String?> get(String key);
  Future<void> set(String key, String value);
  Future<void> remove(String key);
}

/// Keeps the session in memory only: gone after the process restarts. The
/// safe default.
class MemorySessionStorage implements SessionStorage {
  final Map<String, String> _values = {};

  @override
  Future<String?> get(String key) async => _values[key];

  @override
  Future<void> set(String key, String value) async {
    _values[key] = value;
  }

  @override
  Future<void> remove(String key) async {
    _values.remove(key);
  }
}
