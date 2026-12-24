// Sign-in links are bound to the client that asked for them (PKCE, S256).
import 'dart:convert';

import 'package:foxlogin/foxlogin.dart';
import 'package:foxlogin/src/pkce.dart' show pkceChallenge;
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

const _eu = 'https://eu.auth.foxlogin.app';
const _send = '/v1/client/sign_in/magic_link';
const _verify = '/v1/client/sign_in/magic_link/verify';
const _code = '/v1/client/sign_in/magic_link/code';
const _key = 'foxlogin:pk_live_eu_x:magic';
final _link = Uri.parse('myapp://auth?fox_magic=fxm_1&fox_region=eu');

final _session = {
  'user': {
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
  },
  'session_id': 'ses_1',
  'access_token': 'at1',
  'refresh_token': 'rt1',
  'token_type': 'Bearer',
  'expires_in': 600,
};

/// A server that checks the verifier against the last challenge it was sent.
class _Server {
  final calls = <(String, Map<String, dynamic>)>[];
  String? challenge;
  int failNext = 0;
  Object answer = _session;

  Iterable<Map<String, dynamic>> bodies(String path) =>
      calls.where((c) => c.$1 == path).map((c) => c.$2);

  http.Response _error(int status, String code) => http.Response(
      jsonEncode({
        'error': {'code': code, 'message': code}
      }),
      status);

  late final client = MockClient((request) async {
    final path = request.url.path;
    if (path == '/.well-known/foxlogin-configuration') {
      return http.Response('', 404);
    }
    final body = request.body.isEmpty
        ? <String, dynamic>{}
        : jsonDecode(request.body) as Map<String, dynamic>;
    if (path == '/v1/client/locate') {
      return http.Response(jsonEncode({'region': 'EU', 'host': _eu}), 200);
    }
    calls.add((path, body));
    if (failNext > 0) {
      failNext--;
      return _error(500, 'server_error');
    }
    switch (path) {
      case _send:
        final sent = body['code_challenge'];
        if (sent is! String || !RegExp(r'^[\w-]{43}$').hasMatch(sent)) {
          return _error(400, 'invalid_code_challenge');
        }
        challenge = sent;
        return http.Response(jsonEncode({'status': 'link_sent'}), 202);
      case _verify || _code:
        final verifier = body['code_verifier'];
        if (verifier is! String || pkceChallenge(verifier) != challenge) {
          return _error(400, 'link_other_browser');
        }
        return http.Response(jsonEncode(answer), 200);
      default:
        return _error(404, 'not_found');
    }
  });
}

void main() {
  late _Server server;
  late MemorySessionStorage storage;
  var now = DateTime.utc(2026, 12, 24, 12);

  FoxLoginClient client([SessionStorage? store]) => FoxLoginClient(
        publishableKey: 'pk_live_eu_x',
        regionHosts: {'EU': _eu},
        storage: store ?? storage,
        httpClient: server.client,
        clock: () => now,
      );

  Matcher fails(String code, {int? status}) => throwsA(isA<FoxLoginException>()
      .having((e) => e.code, 'code', code)
      .having((e) => e.status, 'status', status ?? anything));

  Future<String> send(FoxLoginClient fox, {String? codeChallenge}) =>
      fox.sendMagicLink(
          email: 'a@b.com',
          redirectUri: 'myapp://auth',
          codeChallenge: codeChallenge);

  setUp(() {
    server = _Server();
    storage = MemorySessionStorage();
    now = DateTime.utc(2026, 12, 24, 12);
  });

  test('the challenge is the RFC 7636 S256 of the verifier', () {
    expect(pkceChallenge('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'),
        'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM');
    final pair = createPkce();
    expect(pair.verifier, matches(RegExp(r'^[\w-]{43}$')));
    expect(pair.challenge, pkceChallenge(pair.verifier));
    expect(createPkce().verifier, isNot(pair.verifier));
  });

  test('send keeps a verifier in the storage and sends its challenge',
      () async {
    expect(await send(client()), 'link_sent');
    final kept = jsonDecode((await storage.get(_key))!) as Map;
    expect(kept['at'], now.millisecondsSinceEpoch);
    expect(server.bodies(_send).single, {
      'email': 'a@b.com',
      'redirect_uri': 'myapp://auth',
      'code_challenge': pkceChallenge(kept['v'] as String),
    });
  });

  test('the link signs in with the verifier, which is then removed', () async {
    final fox = client();
    await send(fox);
    expect(await fox.handleMagicLinkRedirect(_link), isA<SignInSuccess>());
    expect(server.bodies(_verify).single['token'], 'fxm_1');
    expect(await storage.get(_key), isNull);
  });

  test('an app restarted between asking and opening still signs in', () async {
    await send(client());
    expect(await client().handleMagicLinkRedirect(_link), isA<SignInSuccess>());
  });

  test('handleRedirect of FoxLoginClient uses the kept verifier', () async {
    final fox = client();
    await send(fox);
    final r = await fox.handleRedirect(_link, expectedState: 'other');
    expect((r as RedirectCompleted).result, isA<SignInSuccess>());
  });

  test('a second factor still counts as success', () async {
    server.answer = {'status': 'mfa_required', 'mfa_token': 'mfa_1'};
    final fox = client();
    await send(fox);
    expect(await fox.handleMagicLinkRedirect(_link), isA<MfaRequired>());
    expect(await storage.get(_key), isNull);
  });

  test('a client that did not ask: link_other_browser, the asker still can',
      () async {
    final asked = client();
    await send(asked);
    final other = client(MemorySessionStorage());
    await expectLater(
        other.handleMagicLinkRedirect(_link), fails('link_other_browser'));
    expect(server.bodies(_verify).single, {'token': 'fxm_1'});
    expect(await other.getToken(), isNull);
    expect(await asked.handleMagicLinkRedirect(_link), isA<SignInSuccess>());
  });

  test('asking again keeps the verifier, for 15 minutes after the last request',
      () async {
    final fox = client();
    await send(fox);
    now = now.add(const Duration(minutes: 14));
    await send(fox);
    now = now.add(const Duration(minutes: 14));
    await send(fox);
    now = now.add(const Duration(minutes: 15));
    await send(fox);
    final sent = server.bodies(_send).map((b) => b['code_challenge']).toList();
    expect(sent[1], sent[0]);
    expect(sent[2], sent[0]);
    expect(sent[3], isNot(sent[0]));
  });

  test('a damaged stored value counts as none', () async {
    for (final raw in ['', 'x', '[]', '{"v":1,"at":2}', '{"v":"abc"}']) {
      await storage.set(_key, raw);
      expect(await send(client()), 'link_sent', reason: raw);
      final kept = jsonDecode((await storage.get(_key))!) as Map;
      expect(kept['v'], hasLength(43), reason: raw);
    }
  });

  test('a failed call keeps the verifier', () async {
    final fox = client();
    await send(fox);
    server.failNext = 1;
    await expectLater(
        fox.handleMagicLinkRedirect(_link), fails('server_error'));
    expect(await storage.get(_key), isNotNull);
    expect(await fox.handleMagicLinkRedirect(_link), isA<SignInSuccess>());
  });

  test('the six-digit code signs in with the kept verifier', () async {
    final fox = client();
    await send(fox);
    final verifier = (jsonDecode((await storage.get(_key))!) as Map)['v'];
    expect(await fox.signInWithMagicLinkCode(email: 'a@b.com', code: '482913'),
        isA<SignInSuccess>());
    expect(server.bodies(_code).single,
        {'email': 'a@b.com', 'code': '482913', 'code_verifier': verifier});
    expect(await storage.get(_key), isNull);
  });

  test('a code without a live verifier sends nothing', () async {
    final fox = client();
    final notStarted = fails('magic_link_not_started', status: 0);
    await expectLater(
        fox.signInWithMagicLinkCode(email: 'a@b.com', code: '482913'),
        notStarted);
    await send(fox);
    now = now.add(const Duration(minutes: 15));
    await expectLater(
        fox.signInWithMagicLinkCode(email: 'a@b.com', code: '482913'),
        notStarted);
    expect(server.bodies(_code), isEmpty);
  });

  test('an app that keeps the verifier itself: nothing is stored', () async {
    final pair = createPkce();
    expect(await send(client(), codeChallenge: pair.challenge), 'link_sent');
    expect(server.bodies(_send).single['code_challenge'], pair.challenge);
    expect(await storage.get(_key), isNull);

    // Another link this client asked for is not touched by it.
    await storage.set(_key, 'kept');
    expect(
        await client()
            .handleMagicLinkRedirect(_link, codeVerifier: pair.verifier),
        isA<SignInSuccess>());
    expect(
        await client().signInWithMagicLinkCode(
            email: 'a@b.com', code: '482913', codeVerifier: pair.verifier),
        isA<SignInSuccess>());
    expect(await storage.get(_key), 'kept');
  });
}
