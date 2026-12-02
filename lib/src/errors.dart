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
