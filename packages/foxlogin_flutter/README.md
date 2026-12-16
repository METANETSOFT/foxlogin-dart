# foxlogin_flutter

Flutter widgets for [Fox Login](https://foxlogin.app) on the `package:foxlogin` client. It is
a separate package so that `package:foxlogin` stays pure Dart: servers, CLIs and other
non-Flutter users never depend on Flutter.

```dart
import 'package:foxlogin_flutter/foxlogin_flutter.dart';

final fox = FoxLoginFrontend(publishableKey: 'pk_live_eu_…');

void main() => runApp(FoxLoginProvider(client: fox, child: const MyApp()));

// anywhere below the provider:
FoxSignedIn(child: Text('Hello ${FoxLoginScope.of(context).user?.username}'));
FoxSignedOut(child: const SignInPage());
FoxAuthBuilder(builder: (context, auth) => auth.isLoaded ? Home() : const Spinner());
final token = await FoxLoginScope.of(context, listen: false).getToken(); // Bearer for your API
```

The state is `loading` until the stored session has been read, then follows the client's
`changes` (sign-in, refresh, sign-out). `FoxLoginScope.clientOf<FoxLoginClient>(context)`
gives the client itself for the feature methods.
