// The frontend / server split: package:foxlogin/frontend.dart is the core,
// every feature is its own library of extension methods, FoxLoginClient
// (package:foxlogin/foxlogin.dart) has everything, and
// package:foxlogin/server.dart is the server side.
import 'dart:convert';

import 'package:foxlogin/foxlogin.dart' show FoxLoginClient;
import 'package:foxlogin/frontend.dart';
import 'package:foxlogin/frontend/magic_link.dart';
import 'package:foxlogin/frontend/passkeys.dart';
import 'package:foxlogin/frontend/sms.dart';
import 'package:foxlogin/frontend/social.dart';
import 'package:foxlogin/server.dart' as server;
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

const _eu = 'https://eu.auth.foxlogin.app';

final _user = {
  'id': 'usr_eu_1',
  'region': 'EU',
  'email': 'a@b.com',
  'email_verified': true,
  'name': null,
  'country': 'DE',
  'status': 'active',
  'labels': <String, String>{},
  'created_at': '2026-12-02T00:00:00Z',
  'last_sign_in_at': null,
};

final _session = {
  'user': _user,
  'session_id': 'ses_1',
  'access_token': 'at1',
  'refresh_token': 'rt1',
  'token_type': 'Bearer',
  'expires_in': 600,
};

/// A fake transport: no discovery document; `routes` answers by path and
/// every call is recorded as `METHOD path body`.
MockClient _transport(
    Map<String, Object> routes, List<(String, String, Object?)> calls) {
  return MockClient((request) async {
    if (request.url.path == '/.well-known/foxlogin-configuration') {
      return http.Response('', 404);
    }
    calls.add((
      request.method,
      request.url.path,
      request.body.isEmpty ? null : jsonDecode(request.body),
    ));
    final answer = routes[request.url.path];
    if (answer == null) {
      return http.Response(
          jsonEncode({
            'error': {'code': 'not_found', 'message': 'nope'}
          }),
          404);
    }
    return http.Response(jsonEncode(answer), 200);
  });
}

const _features = [
  'startPasskeyRegistration',
  'listPasskeys',
  'googleSignInUrl',
  'oauthSignInUrl',
  'handleRedirect',
  'sendMagicLink',
  'signInWithMagicLinkCode',
  'handleMagicLinkRedirect',
  'setupTotp',
  'stepUp',
  'sendSmsCode',
  'hostedSignInUrl',
  'acceptInvitation',
];

/// Whether [name] is a member of [o]'s class (extension methods are not:
/// they exist only where their library is imported, statically).
bool _hasMember(Object o, String name) {
  final d = o as dynamic;
  try {
    switch (name) {
      case 'signIn':
        d.signIn;
      case 'getToken':
        d.getToken;
      case 'verifyMfa':
        d.verifyMfa;
      case 'startPasskeyRegistration':
        d.startPasskeyRegistration;
      case 'listPasskeys':
        d.listPasskeys;
      case 'googleSignInUrl':
        d.googleSignInUrl;
      case 'oauthSignInUrl':
        d.oauthSignInUrl;
      case 'handleRedirect':
        d.handleRedirect;
      case 'sendMagicLink':
        d.sendMagicLink;
      case 'signInWithMagicLinkCode':
        d.signInWithMagicLinkCode;
      case 'handleMagicLinkRedirect':
        d.handleMagicLinkRedirect;
      case 'setupTotp':
        d.setupTotp;
      case 'stepUp':
        d.stepUp;
      case 'sendSmsCode':
        d.sendSmsCode;
      case 'hostedSignInUrl':
        d.hostedSignInUrl;
      case 'acceptInvitation':
        d.acceptInvitation;
      default:
        throw ArgumentError(name);
    }
    return true;
  } on NoSuchMethodError {
    return false;
  }
}

void main() {
  test('FoxLoginFrontend is the core without feature methods', () {
    final f = FoxLoginFrontend(publishableKey: 'pk_live_eu_x');
    expect(f, isNot(isA<FoxLoginClient>()));
    for (final m in ['signIn', 'getToken', 'verifyMfa']) {
      expect(_hasMember(f, m), isTrue, reason: m);
    }
    for (final m in _features) {
      expect(_hasMember(f, m), isFalse, reason: m);
    }
  });

  test('FoxLoginClient is the frontend with every feature as a method', () {
    final f = FoxLoginClient(publishableKey: 'pk_live_eu_x');
    expect(f, isA<FoxLoginFrontend>());
    for (final m in [..._features, 'signIn', 'getToken']) {
      expect(_hasMember(f, m), isTrue, reason: m);
    }
    expect(FoxLoginClient.createPkce().verifier, isNotEmpty);
    expect(FoxLoginClient.builtInOperations,
        same(FoxLoginFrontend.builtInOperations));
  });

  test('feature libraries work on the core', () async {
    final calls = <(String, String, Object?)>[];
    final f = FoxLoginFrontend(
      publishableKey: 'pk_live_eu_x',
      regionHosts: {'EU': _eu},
      httpClient: _transport({
        '/v1/client/locate': {'region': 'EU', 'host': _eu},
        '/v1/client/sign_in/sms': {'status': 'code_sent'},
      }, calls),
    );
    await f.sendSmsCode(phone: '+90 532 123 45 67');
    expect(
        calls.any((c) =>
            c.$2 == '/v1/client/sign_in/sms' &&
            jsonEncode(c.$3).contains('+905321234567')),
        isTrue);
    await expectLater(
        f.listPasskeys(),
        throwsA(isA<FoxLoginException>()
            .having((e) => e.code, 'code', 'signed_out')));
    expect(f.oauthSignInUrl(provider: 'github', redirectUri: 'myapp://auth'),
        startsWith('$_eu/'));
  });

  test(
      'social handleRedirect ignores sign-in links; magic_link handles them; '
      'FoxLoginClient does both', () async {
    final calls = <(String, String, Object?)>[];
    final routes = {'/v1/client/sign_in/magic_link/verify': _session};
    final core = FoxLoginFrontend(
        publishableKey: 'pk_live_eu_x',
        regionHosts: {'EU': _eu},
        httpClient: _transport(routes, calls));
    final magicUrl = Uri.parse('myapp://auth?fox_magic=mlt_1&fox_region=EU');

    expect(await core.handleRedirect(magicUrl), isNull);
    expect(
        await core
            .handleMagicLinkRedirect(Uri.parse('myapp://auth?fox_code=c')),
        isNull);
    expect(calls, isEmpty);

    final viaMagic = await core.handleMagicLinkRedirect(magicUrl);
    expect(viaMagic, isA<SignInSuccess>());
    expect(calls.single.$3, {'token': 'mlt_1'});

    calls.clear();
    final full = FoxLoginClient(
        publishableKey: 'pk_live_eu_x',
        regionHosts: {'EU': _eu},
        httpClient: _transport(routes, calls));
    final r = await full.handleRedirect(magicUrl);
    expect(r, isA<RedirectCompleted>());
    expect((r as RedirectCompleted).result, isA<SignInSuccess>());
    expect(calls.single.$2, '/v1/client/sign_in/magic_link/verify');
  });

  test('package:foxlogin/server.dart is the server side', () {
    // Token verification lives there (this SDK has no Management API client).
    expect(server.FoxTokenVerifier(), isA<server.FoxTokenVerifier>());
  });
}
