## 0.1.0

- Initial release: `FoxLoginClient` with `signUp`, `verifySignUp`, `signIn`, `refresh`,
  `signOut` and `getToken`.
- Region resolved from the publishable key (`pk_live_<region>_…`), with a `baseUrl` override.
- Single-flight token refresh shared by concurrent `getToken()` callers.
- `changes` stream of `AuthState` (`SignedIn` / `SignedOut`).
- Pluggable `SessionStorage` (in-memory default).
- `FoxLoginException` with `status`, `code`, `message`, `retryable`, `retryAfter`, `region`,
  `details`.
