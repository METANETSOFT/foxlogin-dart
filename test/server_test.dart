import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart' as c;
import 'package:foxlogin/server.dart';
import 'package:foxlogin/src/third_party/pqcrypto/algos/dilithium/dsa.dart';
import 'package:foxlogin/src/third_party/pqcrypto/algos/dilithium/params.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

// Server-side token verification (contract 0.10): EdDSA and ML-DSA-44, the
// key named by `kid` decides the algorithm. Offline: local keys, mocked JWKS.

const _edKid = 'eu-v1';
const _mlKid = 'eu-pq-v1';

String _b64(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');
String _b64s(String text) => _b64(utf8.encode(text));
int _now() => DateTime.now().millisecondsSinceEpoch ~/ 1000;

Map<String, dynamic> _claims([Map<String, dynamic> extra = const {}]) => {
      'iss': 'https://api.foxlogin.app',
      'sub': 'usr_eu_1',
      'rgn': 'EU',
      'app': 'app_1',
      'sid': 'ses_1',
      'labels': {
        'plan': 'pro',
        'roles': ['owner'],
      },
      'iat': _now(),
      'exp': _now() + 600,
      ...extra,
    };

late c.SimpleKeyPair _ed;
late Uint8List _edPublic;
late Uint8List _mlPublic;
late Uint8List _mlSecret;
late Map<String, FoxVerificationKey> _keys;

/// A token whose header says [alg]; signed with ML-DSA-44 when [signWith] is
/// `ML-DSA-44`, else with Ed25519.
Future<String> _token(String alg, String? kid,
    {Map<String, dynamic>? claims, String? signWith}) async {
  final header = {'alg': alg, if (kid != null) 'kid': kid, 'typ': 'JWT'};
  final input =
      '${_b64s(jsonEncode(header))}.${_b64s(jsonEncode(claims ?? _claims()))}';
  final bytes = Uint8List.fromList(ascii.encode(input));
  final List<int> sig;
  if ((signWith ?? alg) == 'ML-DSA-44') {
    sig = MlDsa.sign(_mlSecret, bytes, DilithiumParams.mlDsa44);
  } else {
    sig = (await c.Ed25519().sign(bytes, keyPair: _ed)).bytes;
  }
  return '$input.${_b64(sig)}';
}

Future<FoxLoginException> _refused(String token,
    {Map<String, FoxVerificationKey>? keys,
    String? applicationId,
    String? algorithm}) async {
  try {
    await FoxTokenVerifier().verify(token,
        keys: keys ?? _keys,
        applicationId: applicationId,
        algorithm: algorithm);
  } on FoxLoginException catch (e) {
    return e;
  }
  fail('the token was accepted');
}

void main() {
  setUpAll(() async {
    _ed = await c.Ed25519().newKeyPair();
    _edPublic = Uint8List.fromList((await _ed.extractPublicKey()).bytes);
    final (pk, sk) = MlDsa.generateKeyPair(DilithiumParams.mlDsa44);
    _mlPublic = pk;
    _mlSecret = sk;
    _keys = {
      _edKid: FoxVerificationKey.ed25519(_edPublic),
      _mlKid: FoxVerificationKey.mlDsa44(_mlPublic),
    };
  });

  test('accepts both algorithms with the key named by kid', () async {
    final v = FoxTokenVerifier();
    final ed = await v.verify(await _token('EdDSA', _edKid),
        keys: _keys, applicationId: 'app_1');
    expect(ed.sub, 'usr_eu_1');
    expect(ed.labels['plan'], 'pro');
    expect(ed.labels['roles'], ['owner']);
    final ml = await v.verify(
        await _token('ML-DSA-44', _mlKid,
            claims: _claims({
              'amr': ['pwd', 'totp'],
              'auth_time': _now(),
              'mfa': true,
            })),
        keys: _keys,
        applicationId: 'app_1');
    expect(ml.rgn, 'EU');
    expect(ml.amr, ['pwd', 'totp']);
    expect(ml.mfa, isTrue);
  });

  test('reads identifier claims; email may be absent', () async {
    final c = await FoxTokenVerifier().verify(
        await _token('EdDSA', _edKid,
            claims: _claims({
              'phone_number': '+905****4567',
              'phone_number_verified': true,
              'preferred_username': 'ada',
            })),
        keys: _keys,
        applicationId: 'app_1');
    expect(c.email, isNull);
    expect(c.emailVerified, isNull);
    expect(c.phoneNumber, '+905****4567');
    expect(c.phoneNumberVerified, isTrue);
    expect(c.preferredUsername, 'ada');
    expect(c.req, isEmpty);
  });

  test('a requirements token (req claim) is never a signed-in user', () async {
    final e = await _refused(await _token('EdDSA', _edKid,
        claims: _claims({
          'req': ['data_required']
        })));
    expect(e.status, 403);
    expect(e.code, 'requirements_pending');
    expect(e.code, FoxErrorCodes.requirementsPending);
    expect(e.details['requirements'], ['data_required']);
    // An empty list is a full session.
    final ok = await FoxTokenVerifier().verify(
        await _token('EdDSA', _edKid, claims: _claims({'req': []})),
        keys: _keys,
        applicationId: 'app_1');
    expect(ok.sub, 'usr_eu_1');
  });

  test('a token cannot choose its algorithm', () async {
    expect((await _refused(await _token('ML-DSA-44', _edKid))).message,
        contains('algorithm of its key'));
    expect((await _refused(await _token('EdDSA', _mlKid))).message,
        contains('algorithm of its key'));
    for (final alg in ['none', 'HS256', 'RS256', 'ES256', 'ML-DSA-65']) {
      final e = await _refused(await _token(alg, _edKid, signWith: 'EdDSA'));
      expect(e.code, 'invalid_token');
      expect(e.status, 401);
      expect(e.message, contains('not accepted'));
    }
    final unsigned = '${_b64s(jsonEncode({
          'alg': 'none',
          'kid': _edKid
        }))}.${_b64s(jsonEncode(_claims()))}.';
    expect((await _refused(unsigned)).code, 'invalid_token');
    expect((await _refused(await _token('EdDSA', null))).message,
        contains('key id'));
    expect((await _refused(await _token('EdDSA', 'other'))).message,
        contains('Unknown key id'));
  });

  test("the application's algorithm can be pinned", () async {
    final e =
        await _refused(await _token('EdDSA', _edKid), algorithm: 'ML-DSA-44');
    expect(e.message, contains('signed with ML-DSA-44'));
    await FoxTokenVerifier().verify(await _token('ML-DSA-44', _mlKid),
        keys: _keys, applicationId: 'app_1', algorithm: 'ML-DSA-44');
    expect(
        (await _refused(await _token('EdDSA', _edKid), algorithm: 'RS256'))
            .code,
        'invalid_option');
  });

  for (final (alg, kid) in [('EdDSA', _edKid), ('ML-DSA-44', _mlKid)]) {
    test('$alg signatures and claims are checked', () async {
      final parts = (await _token(alg, kid)).split('.');
      final sig = base64Url.decode(base64Url.normalize(parts[2]));
      sig[10] ^= 1;
      expect((await _refused('${parts[0]}.${parts[1]}.${_b64(sig)}')).message,
          contains('Signature'));
      final otherPayload = '${parts[0]}.${_b64s(jsonEncode(_claims({
            'sub': 'usr_eu_2'
          })))}.${parts[2]}';
      expect((await _refused(otherPayload)).message, contains('Signature'));
      if (alg == 'ML-DSA-44') {
        expect(
            (await _refused('${parts[0]}.${parts[1]}.${_b64(Uint8List(64))}'))
                .message,
            contains('wrong length'));
      }
      Future<String> t(Map<String, dynamic> extra) =>
          _token(alg, kid, claims: _claims(extra));
      expect((await _refused(await t({'exp': _now() - 61}))).message,
          contains('expired'));
      await FoxTokenVerifier().verify(await t({'exp': _now() - 30}),
          keys: _keys, applicationId: 'app_1'); // leeway
      expect((await _refused(await t({'nbf': _now() + 120}))).message,
          contains('not valid yet'));
      await FoxTokenVerifier().verify(await t({'nbf': _now() + 30}),
          keys: _keys, applicationId: 'app_1');
      expect((await _refused(await t({'iss': 'https://evil.example'}))).message,
          contains('issuer'));
      expect(
          (await _refused(await t({'sub': ''}))).message, contains('subject'));
      expect(
          (await _refused(await _token(alg, kid), applicationId: 'app_2')).code,
          'wrong_application');
      expect((await _refused('abc.def')).code, 'invalid_token');
    });
  }

  test('the RFC 9964 ML-DSA-44 example verifies (vendored ML-DSA)', () {
    final fixture = jsonDecode(
            File('test/fixtures/rfc9964-ml-dsa-44.json').readAsStringSync())
        as Map<String, dynamic>;
    final jwk = fixture['jwk'] as Map<String, dynamic>;
    final keys = FoxTokenVerifier.parseJwksKeys(jsonEncode({
      'keys': [jwk]
    }));
    final key = keys[jwk['kid']]!;
    expect(key.algorithm, 'ML-DSA-44');
    final parts = (fixture['jws'] as String).split('.');
    final input = ascii.encode('${parts[0]}.${parts[1]}');
    final sig = base64Url.decode(base64Url.normalize(parts[2]));
    expect(FoxTokenVerifier.verifyMlDsa44(key.publicKey, input, sig), isTrue);
    sig[0] ^= 1;
    expect(FoxTokenVerifier.verifyMlDsa44(key.publicKey, input, sig), isFalse);
    // The example's all-zero seed gives its public key (FIPS 204 KeyGen).
    final seed = Uint8List.fromList(List.generate(
        32,
        (i) => int.parse(
            (fixture['priv'] as String).substring(2 * i, 2 * i + 2),
            radix: 16)));
    final (pk, _) = MlDsa.generateKeyPairSeeded(DilithiumParams.mlDsa44, seed);
    expect(_b64(pk), jwk['pub']);
  });

  test('an ML-DSA-44 signature made by BouncyCastle verifies', () {
    // Cross-implementation check: signed with the library the Java and Kotlin
    // SDKs use (see the fixture's `source`).
    final fixture = jsonDecode(File('test/fixtures/bouncycastle-ml-dsa-44.json')
        .readAsStringSync()) as Map<String, dynamic>;
    final pub = base64Url.decode(base64Url.normalize(fixture['pub'] as String));
    final parts = (fixture['jws'] as String).split('.');
    final input = ascii.encode('${parts[0]}.${parts[1]}');
    final sig = base64Url.decode(base64Url.normalize(parts[2]));
    expect(FoxTokenVerifier.verifyMlDsa44(pub, input, sig), isTrue);
    expect(
        FoxTokenVerifier.verifyMlDsa44(
            pub, ascii.encode('${parts[0]}.e30'), sig),
        isFalse);
  });

  test(
      'the JWKS is fetched with both key types; an unknown kid refetches at most every 30 s',
      () async {
    var fetches = 0;
    final jwks = jsonEncode({
      'keys': [
        {
          'kty': 'OKP',
          'crv': 'Ed25519',
          'alg': 'EdDSA',
          'use': 'sig',
          'kid': _edKid,
          'x': _b64(_edPublic)
        },
        {
          'kty': 'AKP',
          'alg': 'ML-DSA-44',
          'use': 'sig',
          'kid': _mlKid,
          'pub': _b64(_mlPublic)
        },
        {'kty': 'RSA', 'kid': 'rsa', 'n': 'x', 'e': 'AQAB'},
      ]
    });
    final mock = MockClient((req) async {
      expect(
          req.url.toString(), 'https://api.foxlogin.app/.well-known/jwks.json');
      fetches++;
      return http.Response(jwks, 200);
    });
    var clock = DateTime.now();
    final v = FoxTokenVerifier(httpClient: mock, clock: () => clock);
    await v.verify(await _token('ML-DSA-44', _mlKid), applicationId: 'app_1');
    await v.verify(await _token('EdDSA', _edKid), applicationId: 'app_1');
    expect(fetches, 1);
    await expectLater(
        v.verify(await _token('EdDSA', 'new'), applicationId: 'app_1'),
        throwsA(isA<FoxLoginException>()));
    expect(fetches, 1);
    clock = clock.add(const Duration(seconds: 31));
    await expectLater(
        v.verify(await _token('EdDSA', 'new'), applicationId: 'app_1'),
        throwsA(isA<FoxLoginException>()));
    expect(fetches, 2);
    clock = clock.add(const Duration(hours: 1));
    // The verifier's clock also checks exp: this token outlives the jump.
    await v.verify(
        await _token('EdDSA', _edKid,
            claims: _claims({'exp': _now() + 3 * 3600})),
        applicationId: 'app_1');
    expect(fetches, 3);
  });

  test('a failing JWKS endpoint is reported', () async {
    final v = FoxTokenVerifier(
        httpClient: MockClient((_) async => http.Response('{}', 503)));
    await expectLater(
        v.verify(await _token('EdDSA', _edKid), applicationId: 'app_1'),
        throwsA(isA<FoxLoginException>()
            .having((e) => e.code, 'code', 'jwks_fetch_failed')
            .having((e) => e.retryable, 'retryable', isTrue)));
  });

  test('requireFreshAuth checks auth_time and the second factor', () async {
    final n = _now();
    final fresh = await FoxTokenVerifier().verify(
        await _token('EdDSA', _edKid, claims: _claims({'auth_time': n - 60})),
        keys: _keys,
        applicationId: 'app_1');
    FoxTokenVerifier.requireFreshAuth(fresh,
        maxAge: const Duration(minutes: 5));
    expect(
        () => FoxTokenVerifier.requireFreshAuth(fresh,
            maxAge: const Duration(seconds: 30)),
        throwsA(isA<FoxLoginException>()
            .having((e) => e.code, 'code', 'step_up_required')
            .having((e) => e.status, 'status', 403)
            .having((e) => e.details['factor'], 'factor', 'password')));
    expect(
        () => FoxTokenVerifier.requireFreshAuth(fresh, mfa: true),
        throwsA(isA<FoxLoginException>()
            .having((e) => e.details['factor'], 'factor', 'mfa')));
    final mfa = await FoxTokenVerifier().verify(
        await _token('ML-DSA-44', _mlKid,
            claims:
                _claims({'auth_time': n, 'mfa': true, 'mfa_time': n - 600})),
        keys: _keys,
        applicationId: 'app_1');
    FoxTokenVerifier.requireFreshAuth(mfa, mfa: true);
    expect(
        () => FoxTokenVerifier.requireFreshAuth(mfa,
            mfaMaxAge: const Duration(minutes: 5)),
        throwsA(isA<FoxLoginException>()));
  });

  // fox-operations#3960: every application in a region signs with the same
  // region key, so a valid signature alone never says which application
  // issued the token. By default `verify` must refuse to say "yes" without
  // being told which application it is checking for, and must refuse a
  // token signed for a different application even though the signature
  // is valid.
  test(
      'verify rejects by default without applicationId and rejects a cross-tenant token',
      () async {
    final e = await _refused(await _token('EdDSA', _edKid));
    expect(e.status, 401);
    expect(e.code, FoxErrorCodes.missingApplicationId);

    // Same region key, different application: the attack in the issue.
    final otherTenant = await _token('EdDSA', _edKid,
        claims: _claims({'app': 'app_evil', 'aud': 'app_evil'}));
    final e2 = await _refused(otherTenant, applicationId: 'app_1');
    expect(e2.code, 'wrong_application');

    // A legacy token with no `aud` still falls back to `app`.
    final legacyClaims = _claims()..remove('aud');
    final legacy = await _token('EdDSA', _edKid, claims: legacyClaims);
    await FoxTokenVerifier()
        .verify(legacy, applicationId: 'app_1', keys: _keys);
    final e3 = await _refused(legacy, applicationId: 'app_2');
    expect(e3.code, 'wrong_application');

    // multiApp opts a backend in explicitly instead of defaulting to
    // accept-any-application.
    final claims = await FoxTokenVerifier()
        .verify(await _token('EdDSA', _edKid), multiApp: true, keys: _keys);
    expect(claims.aud ?? claims.app, 'app_1');
  });
}
