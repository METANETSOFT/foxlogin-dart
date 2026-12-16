import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart' as c;
import 'package:foxlogin/server.dart';
import 'package:foxlogin_shelf/foxlogin_shelf.dart';
import 'package:shelf/shelf.dart';
import 'package:test/test.dart';

String _b64(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');
int _now() => DateTime.now().millisecondsSinceEpoch ~/ 1000;

late c.SimpleKeyPair _key;
late FoxRequestAuth _auth;

Future<String> _token(
    {String app = 'app_1', Map<String, dynamic> labels = const {}}) async {
  final header = {'alg': 'EdDSA', 'kid': 'k1', 'typ': 'JWT'};
  final claims = {
    'iss': foxLoginIssuer,
    'sub': 'usr_eu_1',
    'rgn': 'EU',
    'app': app,
    'aud': app,
    'sid': 'ses_1',
    'labels': labels,
    'iat': _now(),
    'exp': _now() + 600,
  };
  final input =
      '${_b64(utf8.encode(jsonEncode(header)))}.${_b64(utf8.encode(jsonEncode(claims)))}';
  final sig = await c.Ed25519()
      .sign(Uint8List.fromList(ascii.encode(input)), keyPair: _key);
  return '$input.${_b64(sig.bytes)}';
}

Handler _app(Middleware auth, [String? role]) {
  var p = const Pipeline().addMiddleware(auth);
  if (role != null) p = p.addMiddleware(requireRole(role));
  return p.addHandler((r) => Response.ok(r.foxUser?.sub ?? 'guest'));
}

Future<(int, String)> _call(Handler h, {String? token, String? cookie}) async {
  final res = await h(Request('GET', Uri.parse('http://localhost/'), headers: {
    if (token != null) 'authorization': 'Bearer $token',
    if (cookie != null) 'cookie': cookie,
  }));
  return (res.statusCode, await res.readAsString());
}

String? _code(String body) =>
    ((jsonDecode(body) as Map)['error'] as Map)['code'] as String?;

void main() {
  setUpAll(() async {
    _key = await c.Ed25519().newKeyPair();
    final pub = await _key.extractPublicKey();
    _auth = FoxRequestAuth(
        applicationId: 'app_1',
        keys: {'k1': FoxVerificationKey.ed25519(pub.bytes)});
  });

  test('a valid token reaches the handler with the claims', () async {
    final t = await _token();
    expect(await _call(_app(requireAuth(_auth)), token: t), (200, 'usr_eu_1'));
    expect(
        await _call(_app(requireAuth(_auth)),
            cookie: 'theme=dark; foxlogin_token=$t'),
        (200, 'usr_eu_1'));
  });

  test('a missing or invalid token is 401', () async {
    final h = _app(requireAuth(_auth));
    var (status, body) = await _call(h);
    expect(status, 401);
    expect(jsonDecode(body), {
      'error': {'code': 'signed_out', 'message': 'Sign in first.'}
    });
    (status, body) = await _call(h, token: 'x.y.z');
    expect((status, _code(body)), (401, 'invalid_token'));
    (status, body) = await _call(h, token: await _token(app: 'app_2'));
    expect((status, _code(body)), (401, 'wrong_application'));
  });

  test('requireRole is 403 without the role', () async {
    final h = _app(requireAuth(_auth), 'admin');
    final (status, body) = await _call(h,
        token: await _token(labels: {
          'roles': ['staff']
        }));
    expect((status, _code(body)), (403, 'forbidden'));
    expect(
        await _call(h,
            token: await _token(labels: {
              'roles': ['staff', 'admin']
            })),
        (200, 'usr_eu_1'));
    expect(await _call(h, token: await _token(labels: {'role': 'admin'})),
        (200, 'usr_eu_1'));
    expect((await _call(_app(optionalAuth(_auth), 'admin'))).$1, 401);
  });

  test('optionalAuth goes on signed out', () async {
    final h = _app(optionalAuth(_auth));
    expect(await _call(h), (200, 'guest'));
    expect(await _call(h, token: 'bad'), (200, 'guest'));
    expect(await _call(h, token: await _token()), (200, 'usr_eu_1'));
  });
}
