/// Flutter widgets for Fox Login. A separate package, so `package:foxlogin`
/// stays pure Dart (servers and CLIs never depend on Flutter).
///
/// ```dart
/// final fox = FoxLoginFrontend(publishableKey: 'pk_live_eu_…');
///
/// runApp(FoxLoginProvider(client: fox, child: const MyApp()));
///
/// // anywhere below:
/// FoxSignedIn(child: Text('Hello ${FoxLoginScope.of(context).user?.username}'))
/// FoxSignedOut(child: SignInPage())
/// final token = await FoxLoginScope.of(context, listen: false).getToken();
/// ```
///
/// The state is `loading` until the stored session has been read, then
/// follows the client's `changes` (sign-in, refresh, sign-out).
library;

import 'dart:async';

import 'package:flutter/widgets.dart';
import 'package:foxlogin/frontend.dart';

export 'package:foxlogin/frontend.dart' show FoxLoginFrontend, FoxUser;

/// Whether the stored session has been read and whether someone is signed in.
enum FoxAuthStatus { loading, signedIn, signedOut }

/// The client's auth state as a [ChangeNotifier]: `status`, `user`,
/// `isLoaded`, `isSignedIn`, plus `getToken` and `signOut`. Usually made by
/// [FoxLoginProvider] and read with [FoxLoginScope.of].
class FoxAuthController extends ChangeNotifier {
  /// The client whose state this follows.
  final FoxLoginFrontend client;

  FoxAuthStatus _status = FoxAuthStatus.loading;
  FoxUser? _user;
  StreamSubscription<AuthState>? _sub;
  bool _disposed = false;

  FoxAuthController(this.client) {
    _sub = client.changes.listen(_set);
    client.ready().then((_) {
      if (!_disposed && _status == FoxAuthStatus.loading) _set(client.state);
    });
  }

  FoxAuthStatus get status => _status;
  FoxUser? get user => _user;
  bool get isLoaded => _status != FoxAuthStatus.loading;
  bool get isSignedIn => _status == FoxAuthStatus.signedIn;

  void _set(AuthState state) {
    if (_disposed) return;
    final (status, user) = switch (state) {
      SignedIn(:final user) => (FoxAuthStatus.signedIn, user),
      SignedOut() => (FoxAuthStatus.signedOut, null),
    };
    if (status == _status && user?.id == _user?.id && user == _user) return;
    _status = status;
    _user = user;
    notifyListeners();
  }

  /// A valid access token (refreshed when needed), or `null` when signed
  /// out. Send it as `Authorization: Bearer`.
  Future<String?> getToken() => client.getToken();

  Future<void> signOut() => client.signOut();

  @override
  void dispose() {
    _disposed = true;
    unawaited(_sub?.cancel());
    super.dispose();
  }
}

/// Makes a [FoxAuthController] of [client] available to [FoxLoginScope.of],
/// [FoxSignedIn], [FoxSignedOut] and [FoxAuthBuilder] below it.
class FoxLoginProvider extends StatefulWidget {
  final FoxLoginFrontend client;
  final Widget child;

  const FoxLoginProvider(
      {super.key, required this.client, required this.child});

  @override
  State<FoxLoginProvider> createState() => _FoxLoginProviderState();
}

class _FoxLoginProviderState extends State<FoxLoginProvider> {
  late FoxAuthController _controller = FoxAuthController(widget.client);

  @override
  void didUpdateWidget(FoxLoginProvider old) {
    super.didUpdateWidget(old);
    if (!identical(old.client, widget.client)) {
      _controller.dispose();
      _controller = FoxAuthController(widget.client);
    }
  }

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) =>
      FoxLoginScope(controller: _controller, child: widget.child);
}

/// Gives the [FoxAuthController] to the widgets below; rebuilds those that
/// read it with [of] when the state changes. [FoxLoginProvider] puts one in
/// the tree; use it directly to share a controller made elsewhere.
class FoxLoginScope extends InheritedNotifier<FoxAuthController> {
  const FoxLoginScope(
      {super.key, required FoxAuthController controller, required super.child})
      : super(notifier: controller);

  /// The controller of the nearest [FoxLoginProvider]. With `listen: false`
  /// (in callbacks) the widget is not rebuilt on changes.
  static FoxAuthController of(BuildContext context, {bool listen = true}) {
    final scope = listen
        ? context.dependOnInheritedWidgetOfExactType<FoxLoginScope>()
        : context.getInheritedWidgetOfExactType<FoxLoginScope>();
    final controller = scope?.notifier;
    if (controller == null) {
      throw FlutterError(
          'FoxLoginScope.of: put a FoxLoginProvider above this widget.');
    }
    return controller;
  }

  /// The client of the nearest [FoxLoginProvider]; name its class for the
  /// feature methods: `FoxLoginScope.clientOf<FoxLoginClient>(context)`.
  static T clientOf<T extends FoxLoginFrontend>(BuildContext context) =>
      of(context, listen: false).client as T;
}

/// Builds with the controller, again on every state change.
class FoxAuthBuilder extends StatelessWidget {
  final Widget Function(BuildContext context, FoxAuthController auth) builder;

  const FoxAuthBuilder({super.key, required this.builder});

  @override
  Widget build(BuildContext context) =>
      builder(context, FoxLoginScope.of(context));
}

/// Shows [child] only when signed in (else [otherwise], default nothing).
class FoxSignedIn extends StatelessWidget {
  final Widget child;
  final Widget otherwise;

  const FoxSignedIn(
      {super.key,
      required this.child,
      this.otherwise = const SizedBox.shrink()});

  @override
  Widget build(BuildContext context) =>
      FoxLoginScope.of(context).isSignedIn ? child : otherwise;
}

/// Shows [child] only when signed out, not while loading (else [otherwise],
/// default nothing).
class FoxSignedOut extends StatelessWidget {
  final Widget child;
  final Widget otherwise;

  const FoxSignedOut(
      {super.key,
      required this.child,
      this.otherwise = const SizedBox.shrink()});

  @override
  Widget build(BuildContext context) =>
      FoxLoginScope.of(context).status == FoxAuthStatus.signedOut
          ? child
          : otherwise;
}
