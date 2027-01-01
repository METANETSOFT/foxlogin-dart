// fox-operations#4043: social sign-in always has state and PKCE.
import 'dart:convert';

import 'package:foxlogin/foxlogin.dart';
import 'package:foxlogin/src/pkce.dart' show pkceChallenge;
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

void main() {
  const cb = 'myapp://auth';
  Matcher code(String c) =>
      throwsA(isA<FoxLoginException>().having((e) => e.code, 'code', c));

  test('the URL has one pair; unstarted and foreign returns are refused',
      () async {
    final fox = FoxLoginClient(publishableKey: 'pk_live_eu_x');
    await expectLater(
        fox.handleRedirect(Uri.parse('$cb?fox_code=attacker')),
        code('invalid_state'));
    final a = Uri.parse(fox.googleSignInUrl(redirectUri: cb)).queryParameters;
    final b = Uri.parse(
            fox.oauthSignInUrl(provider: 'github', redirectUri: cb))
        .queryParameters;
    expect(b['state'], a['state']);
    expect(b['code_challenge'], a['code_challenge']);
    expect(a['code_challenge_method'], 'S256');
    expect(a['code_challenge'], hasLength(43));
    await expectLater(
        fox.handleRedirect(Uri.parse('$cb?fox_code=c&state=guess')),
        code('invalid_state'));
    expect(
        () => fox.googleSignInUrl(redirectUri: cb, codeChallenge: 'c'),
        code('invalid_state'));
  });

  test('the exchange sends the kept or the caller\'s verifier', () async {
    final bodies = <Map<String, dynamic>>[];
    final fox = FoxLoginClient(
        publishableKey: 'pk_live_eu_x',
        httpClient: MockClient((r) async {
          if (r.url.path == '/v1/client/oauth/token') {
            bodies.add(jsonDecode(r.body) as Map<String, dynamic>);
          }
          return http.Response('{"error":{"code":"stop","message":"x"}}', 400);
        }));
    final q = Uri.parse(fox.googleSignInUrl(redirectUri: cb)).queryParameters;
    await expectLater(
        fox.handleRedirect(Uri.parse('$cb?fox_code=c1&state=${q['state']}')),
        code('stop'));
    expect(pkceChallenge(bodies[0]['code_verifier'] as String),
        q['code_challenge']);
    await expectLater(
        fox.handleRedirect(Uri.parse('$cb?fox_code=c2&state=s1'),
            expectedState: 's1', codeVerifier: 'callers'),
        code('stop'));
    expect(bodies[1], {'code': 'c2', 'code_verifier': 'callers'});
  });
}
