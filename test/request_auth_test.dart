import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart' as c;
import 'package:foxlogin/server.dart';
import 'package:test/test.dart';

// FoxRequestAuth: a request's token (bearer header, then cookie), its
// verification and role checks. Offline: a local Ed25519 key.

String _b64(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');
int _now() => DateTime.now().millisecondsSinceEpoch ~/ 1000;

void main() {
  late c.SimpleKeyPair key;
  late FoxRequestAuth auth;

  Future<String> token(
      {String app = 'app_1', Map<String, dynamic> labels = const {}}) async {
    final header = {'alg': 'EdDSA', 'kid': 'k1', 'typ': 'JWT'};
    final claims = {
      'iss': foxLoginIssuer,
      'sub': 'usr_eu_1',
      'app': app,
      'aud': app,
      'labels': labels,
      'iat': _now(),
      'exp': _now() + 600,
    };
    final input =
        '${_b64(utf8.encode(jsonEncode(header)))}.${_b64(utf8.encode(jsonEncode(claims)))}';
    final sig = await c.Ed25519()
        .sign(Uint8List.fromList(ascii.encode(input)), keyPair: key);
    return '$input.${_b64(sig.bytes)}';
  }

  setUpAll(() async {
    key = await c.Ed25519().newKeyPair();
    final pub = await key.extractPublicKey();
    auth = FoxRequestAuth(
        applicationId: 'app_1',
        keys: {'k1': FoxVerificationKey.ed25519(pub.bytes)});
  });

  test('reads the bearer header, then the cookie', () {
    expect(
        auth.tokenOf(
            authorization: 'Bearer a.b.c', cookie: 'foxlogin_token=x.y.z'),
        'a.b.c');
    expect(auth.tokenOf(authorization: 'bearer  a.b.c '), 'a.b.c');
    expect(
        auth.tokenOf(
            authorization: 'Basic abc', cookie: 'a=1; foxlogin_token=x.y%2Ez'),
        'x.y.z');
    expect(auth.tokenOf(cookie: 'foxlogin_token="q"'), 'q');
    expect(auth.tokenOf(authorization: 'Bearer a b'), isNull);
    expect(auth.tokenOf(cookie: 'foxlogin_token='), isNull);
    expect(auth.tokenOf(cookie: 'foxlogin_token=%zz'), isNull);
    expect(
        FoxRequestAuth(applicationId: 'app_1', cookieName: null)
            .tokenOf(cookie: 'foxlogin_token=x.y.z'),
        isNull);
  });

  test('authenticate: claims, or 401 with the code', () async {
    final claims =
        await auth.authenticate(authorization: 'Bearer ${await token()}');
    expect(claims.sub, 'usr_eu_1');
    for (final (header, code) in [
      (null, 'signed_out'),
      ('Bearer x.y.z', 'invalid_token'),
      ('Bearer ${await token(app: 'app_2')}', 'wrong_application'),
    ]) {
      await expectLater(
          auth.authenticate(authorization: header),
          throwsA(isA<FoxLoginException>()
              .having((e) => e.status, 'status', 401)
              .having((e) => e.code, 'code', code)));
    }
  });

  test('hasRole reads the roles and role labels', () async {
    final list = await auth.authenticate(
        authorization: 'Bearer ${await token(labels: {
          'roles': ['staff', 'admin']
        })}');
    expect(list.hasRole('admin'), isTrue);
    expect(list.hasRole('owner'), isFalse);
    final one = await auth.authenticate(
        authorization: 'Bearer ${await token(labels: {'role': 'admin'})}');
    expect(one.hasRole('admin'), isTrue);
    expect(FoxRequestAuth.errorBody(FoxRequestAuth.forbidden('admin')),
        '{"error":{"code":"forbidden","message":"This needs the \\"admin\\" role."}}');
  });
}
