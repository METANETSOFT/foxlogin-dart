// `FOXLOGIN_BASE_URL`: the deployment root (e.g. https://api-staging.foxlogin.app)
// where the discovery document is served. Read from the process environment
// where one exists (Dart VM, Flutter desktop/mobile through `dart:io`); on the
// web there is none and the variable is skipped.
import 'env_stub.dart' if (dart.library.io) 'env_io.dart' as platform;

/// The environment variable naming the deployment's base URL (e.g. staging).
const foxLoginBaseUrlEnv = 'FOXLOGIN_BASE_URL';

/// Replaces the process environment when reading [foxLoginBaseUrlEnv]; for
/// tests only. `null` (the default) reads the real environment.
Map<String, String>? foxLoginEnvironmentOverride;

/// `FOXLOGIN_BASE_URL` trimmed and without trailing slashes; `null` when it is
/// unset, empty, or the platform has no process environment (web).
String? foxLoginEnvBaseUrl() {
  String? raw;
  try {
    raw = (foxLoginEnvironmentOverride ??
        platform.processEnvironment())[foxLoginBaseUrlEnv];
  } catch (_) {
    return null;
  }
  final v = (raw?.trim() ?? '').replaceAll(RegExp(r'/+$'), '');
  return v.isEmpty ? null : v;
}
