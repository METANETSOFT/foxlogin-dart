import 'dart:convert';

import 'package:foxlogin/foxlogin.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

final _user = {
  'id': 'usr_eu1_8f2c91a7',
  'region': 'EU',
  'email': 'elif@example.com',
  'email_verified': true,
  'name': 'Elif Kaya',
  'country': 'NL',
  'status': 'active',
  'labels': <String, String>{},
  'created_at': '2026-12-02T00:00:00Z',
  'last_sign_in_at': null,
};

http.Response _json(int status, Object body) =>
    http.Response(jsonEncode(body), status,
        headers: {'content-type': 'application/json'});

void main() {
  test('nonce: random, base64url, hashed as SHA-256 hex', () {
    final a = NativeNonce.create();
    final b = NativeNonce.create();
    expect(a.raw, isNot(b.raw));
    expect(a.raw.length, 43);
    expect(a.raw, matches(RegExp(r'^[A-Za-z0-9_-]+$')));
    expect(a.hashed, NativeNonce.sha256Hex(a.raw));
    expect(NativeNonce.sha256Hex('abc'),
        'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    expect(a.toString(), isNot(contains(a.raw)));
  });

  test('signInWithIdToken sends the token and reads each answer', () async {
    final bodies = <Map<String, dynamic>>[];
    final client = MockClient((request) async {
      if (request.url.path == '/.well-known/foxlogin-configuration') {
        return http.Response('', 404);
      }
      expect(request.url.path, '/v1/client/oauth/native');
      final body = jsonDecode(request.body) as Map<String, dynamic>;
      bodies.add(body);
      if (body.containsKey('name')) {
        return _json(200, {'status': 'country_required', 'ticket': 'fxc_1'});
      }
      if (body.containsKey('country')) {
        return _json(200, {
          'user': _user,
          'session_id': 'ses_1',
          'access_token': 'at1',
          'refresh_token': 'rt1',
          'token_type': 'Bearer',
          'expires_in': 600,
        });
      }
      return _json(
          200, {'status': 'link_required', 'ticket': 'fxl_1', 'region': 'eu'});
    });
    final fox =
        FoxLoginClient(publishableKey: 'pk_live_eu_x', httpClient: client);

    final first = await fox.signInWithIdToken(
        provider: 'apple',
        idToken: 'tok',
        nonce: 'n-1234567890abcdef',
        name: '  Elif Kaya ');
    expect(first, isA<NativeCountryRequired>());
    expect((first as NativeCountryRequired).ticket, 'fxc_1');

    final second = await fox.signInWithIdToken(
        provider: 'google', idToken: 'tok', nonce: 'n-1234567890abcdef');
    expect(second, isA<NativeLinkRequired>());
    expect((second as NativeLinkRequired).ticket, 'fxl_1');
    expect(second.region, 'eu');

    final third = await fox.signInWithIdToken(
        provider: 'google',
        idToken: 'tok',
        nonce: 'n-1234567890abcdef',
        country: 'NL');
    expect(third, isA<NativeSignInCompleted>());
    final done = (third as NativeSignInCompleted).result;
    expect(done, isA<SignInSuccess>());
    expect(await fox.getToken(), 'at1');

    expect(bodies[0], {
      'provider': 'apple',
      'id_token': 'tok',
      'nonce': 'n-1234567890abcdef',
      'name': 'Elif Kaya',
    });
    expect(bodies[2]['country'], 'NL');
  });

  test('other providers are refused before anything is sent', () async {
    var sent = 0;
    final client = MockClient((request) async {
      if (request.url.path == '/v1/client/oauth/native') sent++;
      return http.Response('', 404);
    });
    final fox =
        FoxLoginClient(publishableKey: 'pk_live_eu_x', httpClient: client);
    await expectLater(
      fox.signInWithIdToken(
          provider: 'github', idToken: 'tok', nonce: 'n-1234567890abcdef'),
      throwsA(isA<FoxLoginException>()
          .having((e) => e.code, 'code', 'invalid_provider')
          .having((e) => e.status, 'status', 0)),
    );
    expect(sent, 0);
  });
}
