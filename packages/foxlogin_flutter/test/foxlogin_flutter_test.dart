import 'dart:convert';

import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:foxlogin/frontend.dart';
import 'package:foxlogin_flutter/foxlogin_flutter.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';

const _key = 'pk_live_eu_test';

/// A client whose storage holds a session (or nothing), with no network.
Future<FoxLoginFrontend> _client({bool signedIn = false}) async {
  final storage = MemorySessionStorage();
  if (signedIn) {
    await storage.set(
        'foxlogin:$_key',
        jsonEncode({
          'user': {
            'id': 'usr_eu_1',
            'region': 'EU',
            'username': 'ece',
            'country': 'DE',
            'status': 'active',
            'created_at': '2026-12-01T00:00:00Z',
          },
          'refresh_token': 'r',
          'access_token': 'a',
          'expires_at': DateTime.now()
              .add(const Duration(hours: 1))
              .millisecondsSinceEpoch,
        }));
  }
  return FoxLoginFrontend(
    publishableKey: _key,
    storage: storage,
    httpClient: MockClient((_) async => http.Response('{}', 200)),
  );
}

Widget _app(FoxLoginFrontend fox) => Directionality(
      textDirection: TextDirection.ltr,
      child: FoxLoginProvider(
        client: fox,
        child: Column(children: [
          const FoxSignedIn(child: Text('in')),
          const FoxSignedOut(child: Text('out')),
          FoxAuthBuilder(
              builder: (_, auth) =>
                  Text('${auth.status.name}:${auth.user?.username ?? '-'}')),
        ]),
      ),
    );

void main() {
  testWidgets('signed out: FoxSignedOut shows, after loading', (tester) async {
    await tester.pumpWidget(_app(await _client()));
    await tester.pumpAndSettle();
    expect(find.text('out'), findsOneWidget);
    expect(find.text('in'), findsNothing);
    expect(find.text('signedOut:-'), findsOneWidget);
  });

  testWidgets('a stored session is signed in, and sign-out rebuilds',
      (tester) async {
    final fox = await _client(signedIn: true);
    await tester.pumpWidget(_app(fox));
    await tester.pumpAndSettle();
    expect(find.text('in'), findsOneWidget);
    expect(find.text('signedIn:ece'), findsOneWidget);

    await tester.runAsync(() => fox.signOut());
    await tester.pumpAndSettle();
    expect(find.text('out'), findsOneWidget);
    expect(find.text('in'), findsNothing);
  });

  testWidgets('FoxLoginScope.of without a provider is an error',
      (tester) async {
    await tester.pumpWidget(Builder(builder: (context) {
      FoxLoginScope.of(context);
      return const SizedBox();
    }));
    expect(tester.takeException(), isA<FlutterError>());
  });
}
