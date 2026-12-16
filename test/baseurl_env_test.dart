import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart' as c;
import 'package:foxlogin/foxlogin.dart';
import 'package:foxlogin/server.dart'
    show FoxTokenVerifier, foxLoginIssuer, foxLoginJwksUrl;
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

// FOXLOGIN_BASE_URL (SDK-SPEC "FOXLOGIN_BASE_URL environment variable"): the
// deployment root where the discovery document is read. Explicit options win;
// then the variable; then the built-in hosts. The environment is replaced
// through foxLoginEnvironmentOverride (Platform.environment cannot be set).

const _wellKnown = '/.well-known/foxlogin-configuration';
const _regionHost = 'https://eu-auth-env.foxlogin.app';
const _jwks = '$_regionHost/.well-known/jwks.json';

Map<String, dynamic> _doc(String root) => {
      'version': 1,
      'issuer': root,
      'management_api': root,
      'callback': root,
      'default_region': 'EU',
      'regions': {
        'EU': {'host': _regionHost, 'jwks_uri': _jwks, 'status': 'active'},
      },
      'jwks_uris': [_jwks],
      'operations': {
        'client.app': {
          'method': 'GET',
          'path': '/v1/client/app',
          'server': 'region'
        },
      },
    };

http.Response _json(Object body) =>
    http.Response(jsonEncode(body), 200, headers: {
      'content-type': 'application/json',
      'cache-control': 'max-age=300'
    });

/// A fake network that records every URL and answers the document with
/// [root] as its issuer and management API.
MockClient _net(List<String> calls, String root,
        {Map<String, dynamic>? jwks}) =>
    MockClient((req) async {
      final url = req.url.toString();
      calls.add(url);
      if (req.url.path == _wellKnown) return _json(_doc(root));
      if (url.endsWith('/.well-known/jwks.json')) {
        return _json(jwks ?? {'keys': []});
      }
      return _json({'id': 'app_x', 'name': 'App'});
    });

void _env(String? value) {
  foxLoginEnvironmentOverride = {
    if (value != null) foxLoginBaseUrlEnv: value,
  };
}

String _b64(List<int> b) => base64Url.encode(b).replaceAll('=', '');

void main() {
  tearDown(() => foxLoginEnvironmentOverride = null);

  group('foxLoginEnvBaseUrl', () {
    test('trims and drops trailing slashes', () {
      _env('  https://api-env.foxlogin.app// ');
      expect(foxLoginEnvBaseUrl(), 'https://api-env.foxlogin.app');
    });
    test('empty or unset is null', () {
      _env('   ');
      expect(foxLoginEnvBaseUrl(), isNull);
      _env('/');
      expect(foxLoginEnvBaseUrl(), isNull);
      _env(null);
      expect(foxLoginEnvBaseUrl(), isNull);
    });
  });

  test('client reads the discovery document from FOXLOGIN_BASE_URL', () async {
    _env('https://api-env.foxlogin.app/');
    final calls = <String>[];
    final fox = FoxLoginClient(
        publishableKey: 'pk_live_eu_x',
        httpClient: _net(calls, 'https://api-env.foxlogin.app'));
    await fox.getAppConfig();
    expect(calls[0], 'https://api-env.foxlogin.app$_wellKnown');
    // Region hosts come from the document, not from the variable.
    expect(calls[1], '$_regionHost/v1/client/app');
    // The entry host stays the key's region host.
    expect(fox.baseUrl, 'https://eu.auth.foxlogin.app');
  });

  test('FOXLOGIN_BASE_URL host is trusted by the host check', () async {
    _env('https://auth.example.test');
    final calls = <String>[];
    final fox = FoxLoginClient(
        publishableKey: 'pk_live_eu_x',
        httpClient: MockClient((req) async {
          calls.add(req.url.toString());
          if (req.url.path == _wellKnown) {
            final d = _doc('https://auth.example.test');
            d['regions'] = {
              'EU': {'host': 'https://eu.auth.example.test', 'status': 'active'}
            };
            d['jwks_uris'] = <String>[];
            return _json(d);
          }
          return _json({'id': 'app_x', 'name': 'App'});
        }));
    await fox.getAppConfig();
    expect(calls[0], 'https://auth.example.test$_wellKnown');
    expect(calls[1], 'https://eu.auth.example.test/v1/client/app');
  });

  test('explicit discoveryUrl wins over FOXLOGIN_BASE_URL', () async {
    _env('https://api-env.foxlogin.app');
    final calls = <String>[];
    final fox = FoxLoginClient(
        publishableKey: 'pk_live_eu_x',
        discoveryUrl: 'https://api-other.foxlogin.app',
        httpClient: _net(calls, 'https://api-other.foxlogin.app'));
    await fox.getAppConfig();
    expect(calls[0], 'https://api-other.foxlogin.app$_wellKnown');
  });

  test('explicit baseUrl wins over FOXLOGIN_BASE_URL', () async {
    _env('https://api-env.foxlogin.app');
    final calls = <String>[];
    final fox = FoxLoginClient(
        publishableKey: 'pk_live_eu_x',
        baseUrl: 'https://self.foxlogin.app',
        httpClient: _net(calls, 'https://self.foxlogin.app'));
    await fox.getAppConfig();
    expect(calls[0], 'https://self.foxlogin.app$_wellKnown');
    expect(calls[1], 'https://self.foxlogin.app/v1/client/app');
  });

  test('empty FOXLOGIN_BASE_URL is ignored', () async {
    _env('  ');
    final calls = <String>[];
    final fox = FoxLoginClient(
        publishableKey: 'pk_live_eu_x',
        httpClient: _net(calls, 'https://eu.auth.foxlogin.app'));
    await fox.getAppConfig();
    expect(calls[0], 'https://eu.auth.foxlogin.app$_wellKnown');
  });

  group('token verification', () {
    late c.SimpleKeyPair pair;
    late Map<String, dynamic> jwks;
    setUpAll(() async {
      pair = await c.Ed25519().newKeyPair();
      final pub = await pair.extractPublicKey();
      jwks = {
        'keys': [
          {
            'kty': 'OKP',
            'crv': 'Ed25519',
            'alg': 'EdDSA',
            'kid': 'env-v1',
            'x': _b64(pub.bytes),
          }
        ]
      };
    });

    Future<String> token(String iss) async {
      final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
      String part(Object o) => _b64(utf8.encode(jsonEncode(o)));
      final input =
          '${part({'alg': 'EdDSA', 'kid': 'env-v1', 'typ': 'JWT'})}.${part({
            'iss': iss,
            'sub': 'usr_eu_1',
            'app': 'app_1',
            'iat': now,
            'exp': now + 600,
          })}';
      final sig = await c.Ed25519()
          .sign(Uint8List.fromList(ascii.encode(input)), keyPair: pair);
      return '$input.${_b64(sig.bytes)}';
    }

    test('reads issuer and key sets from FOXLOGIN_BASE_URL', () async {
      _env('https://api-env.foxlogin.app/');
      final calls = <String>[];
      final v = FoxTokenVerifier(
          httpClient: _net(calls, 'https://api-env.foxlogin.app', jwks: jwks));
      final claims = await v.verify(await token('https://api-env.foxlogin.app'),
          applicationId: 'app_1');
      expect(claims.sub, 'usr_eu_1');
      expect(calls, [
        'https://api-env.foxlogin.app$_wellKnown',
        _jwks,
      ]);
    });

    test('explicit discoveryUrl wins over FOXLOGIN_BASE_URL', () async {
      _env('https://api-env.foxlogin.app');
      final calls = <String>[];
      final v = FoxTokenVerifier(
          discoveryUrl: 'https://api-other.foxlogin.app',
          httpClient:
              _net(calls, 'https://api-other.foxlogin.app', jwks: jwks));
      await v.verify(await token('https://api-other.foxlogin.app'),
          applicationId: 'app_1');
      expect(calls.first, 'https://api-other.foxlogin.app$_wellKnown');
    });

    test('explicit jwksUrls skip the document', () async {
      _env('https://api-env.foxlogin.app');
      final calls = <String>[];
      final v = FoxTokenVerifier(
          httpClient: _net(calls, 'https://api-env.foxlogin.app', jwks: jwks));
      await v.verify(await token(foxLoginIssuer),
          jwksUrls: [foxLoginJwksUrl], applicationId: 'app_1');
      expect(calls, [foxLoginJwksUrl]);
    });

    test('without the variable the built-ins are used', () async {
      _env('');
      final calls = <String>[];
      final v = FoxTokenVerifier(
          httpClient: _net(calls, 'https://api-env.foxlogin.app', jwks: jwks));
      await v.verify(await token(foxLoginIssuer), applicationId: 'app_1');
      expect(calls, [foxLoginJwksUrl]);
    });
  });
}
