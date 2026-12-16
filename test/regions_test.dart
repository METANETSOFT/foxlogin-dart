import 'dart:convert';

import 'package:foxlogin/foxlogin.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

// Two regions answer. The publishable key is an EU key (the entry host is
// EU); the account lives in TR. A TR access token is not valid at the EU
// host (each region signs with its own key), so EU answers every call made
// with it `401 invalid_token`, as the server does.

const _eu = 'eu.auth.foxlogin.app';
const _tr = 'tr.auth.foxlogin.app';
const _hosts = {'EU': 'https://$_eu', 'TR': 'https://$_tr'};

String _b64(Object v) =>
    base64Url.encode(utf8.encode(jsonEncode(v))).replaceAll('=', '');
String _token(int n) => '${_b64({'alg': 'EdDSA', 'kid': 'tr-v1'})}.${_b64({
          'sub': 'usr_tr_1',
          'rgn': 'TR',
          'n': n
        })}.sig';

Map<String, dynamic> _trUser({String region = 'TR', String id = 'usr_tr_1'}) =>
    {
      'id': id,
      'region': region,
      'email': 'elif@example.com',
      'email_verified': true,
      'name': 'Elif',
      'country': 'TR',
      'status': 'active',
      'labels': <String, String>{},
      'created_at': '2026-12-02T00:00:00Z',
      'last_sign_in_at': null,
    };

Map<String, dynamic> _pair(int n) => {
      'session_id': 'ses_tr_1',
      'access_token': _token(n),
      'refresh_token': 'rt$n',
      'token_type': 'Bearer',
      'expires_in': 600,
    };

class _Call {
  final String host;
  final String path;
  final bool signedIn;
  _Call(this.host, this.path, this.signedIn);
}

http.Response _json(int status, Object? body) => status == 204
    ? http.Response('', 204)
    : http.Response(jsonEncode(body), status);

/// A fake EU + TR network. With [wrongRegion] EU answers calls after
/// sign-in `409 wrong_region` instead of `401 invalid_token`.
MockClient _twoRegions(List<_Call> calls, {bool wrongRegion = false}) {
  return MockClient((req) async {
    // No discovery document here: the built-in hosts and paths are used.
    if (req.url.path == '/.well-known/foxlogin-configuration') {
      return http.Response('', 404);
    }
    final path = req.url.path;
    final host = req.url.host;
    final signedIn = req.headers['authorization'] != null ||
        path == '/v1/client/token' ||
        path == '/v1/client/sign_out';
    calls.add(_Call(host, path, signedIn));
    if (path == '/v1/client/app') {
      return _json(200, {
        'id': 'app_1',
        'name': 'Demo',
        'region': 'EU',
        'regions': {
          'hosts': _hosts,
          'countries': {'TR': 'TR'},
          'default': 'EU'
        },
      });
    }
    if (path == '/v1/client/locate') {
      return _json(200, {'region': 'TR', 'host': _hosts['TR']});
    }
    if (host == _eu && signedIn) {
      return wrongRegion
          ? _json(409, {
              'error': {
                'code': 'wrong_region',
                'message': 'The account is stored in another region.',
                'details': {'region': 'TR', 'host': _hosts['TR']},
              }
            })
          : _json(401, {
              'error': {'code': 'invalid_token', 'message': 'invalid'}
            });
    }
    if (host != _tr) {
      return _json(500, {
        'error': {'code': 'unexpected_host', 'message': '$path reached $host'}
      });
    }
    switch ('${req.method} $path') {
      case 'POST /v1/client/sign_in':
        return _json(200, {
          'status': 'mfa_required',
          'mfa_token': 'mfa_1',
          'factors': ['totp']
        });
      case 'POST /v1/client/sign_in/mfa':
        return _json(200, {'user': _trUser(), ..._pair(1)});
      case 'GET /v1/client/profile':
      case 'PATCH /v1/client/profile':
        return _json(200, _trUser());
      case 'POST /v1/client/step_up':
        return _json(200, {
          'session_id': 'ses_tr_1',
          'access_token': _token(2),
          'expires_in': 600,
          'auth_time': 1,
          'amr': ['pwd'],
          'mfa': false
        });
      case 'POST /v1/client/mfa/totp/setup':
        return _json(200, {'secret': 'S', 'otpauth_url': 'otpauth://x'});
      case 'POST /v1/client/mfa/totp/enable':
        return _json(200, {
          'recovery_codes': ['r1']
        });
      case 'POST /v1/client/mfa/sms/setup':
      case 'POST /v1/client/mfa/sms/send':
        return _json(202, {'status': 'code_sent'});
      case 'POST /v1/client/passkeys/register/start':
        return _json(200, {
          'passkey_token': 'pkt_1',
          'options': {'publicKey': <String, Object>{}},
          'expires_in': 300
        });
      case 'GET /v1/client/passkeys':
        return _json(200, {'data': []});
      case 'POST /v1/client/token':
        return _json(200, _pair(3));
      case 'POST /v1/client/sign_out':
        return _json(204, null);
    }
    return _json(404, {
      'error': {'code': 'not_found', 'message': '${req.method} $path'}
    });
  });
}

/// Storage holding a session as an earlier version stored it.
SessionStorage _stored(Map<String, dynamic> session) {
  final s = MemorySessionStorage();
  s.set('foxlogin:pk_live_eu_x', jsonEncode(session));
  return s;
}

Map<String, dynamic> _storedSession(
        {String? host, Map<String, dynamic>? user, String? accessToken}) =>
    {
      if (host != null) 'host': host,
      'user': user ?? _trUser(),
      'refresh_token': 'rt0',
      'access_token': accessToken ?? _token(0),
      'expires_at': DateTime.now().millisecondsSinceEpoch + 600000,
      'session_id': 'ses_tr_1',
    };

Future<void> _useAccount(FoxLoginClient fox) async {
  await fox.getProfile();
  await fox.updateProfile(name: 'Elif K.');
  await fox.stepUp(password: 'pw');
  await fox.setupTotp();
  await fox.enableTotp(code: '123456');
  await fox.setupSmsMfa(phone: '+905321234567');
  await fox.sendSmsMfaCode();
  await fox.startPasskeyRegistration();
  await fox.listPasskeys();
  expect(await fox.refresh(), isNotNull, reason: 'refresh keeps the session');
  expect(fox.state, isA<SignedIn>());
  await fox.signOut();
}

Set<String> _signedInHosts(List<_Call> calls) =>
    calls.where((c) => c.signedIn).map((c) => c.host).toSet();

void main() {
  test(
      'a TR account signed in through the EU key: every call after sign-in goes to TR',
      () async {
    final calls = <_Call>[];
    final fox = FoxLoginClient(
        publishableKey: 'pk_live_eu_x', httpClient: _twoRegions(calls));
    final r = await fox.signIn(email: 'elif@example.com', password: 'pw');
    expect(r, isA<MfaRequired>());
    await fox.verifyMfa(mfaToken: 'mfa_1', code: '123456');
    expect(await fox.accountHost(), 'https://$_tr');
    await _useAccount(fox);
    expect(calls.where((c) => c.signedIn).length, greaterThanOrEqualTo(11));
    expect(_signedInHosts(calls), {_tr});
  });

  test('a stored TR session whose host is the EU entry host is used at TR',
      () async {
    final calls = <_Call>[];
    final fox = FoxLoginClient(
        publishableKey: 'pk_live_eu_x',
        httpClient: _twoRegions(calls),
        storage: _stored(_storedSession(host: _hosts['EU'])));
    await _useAccount(fox);
    expect(_signedInHosts(calls), {_tr});
  });

  test(
      "without a region on the user, the token's rgn (then the usr_tr_ id) names it",
      () async {
    for (final s in [
      _storedSession(user: _trUser(region: '')),
      _storedSession(user: _trUser(region: ''), accessToken: 'opaque'),
    ]) {
      final calls = <_Call>[];
      final fox = FoxLoginClient(
          publishableKey: 'pk_live_eu_x',
          httpClient: _twoRegions(calls),
          storage: _stored(s));
      await fox.stepUp(password: 'pw');
      await fox.setupTotp();
      expect(_signedInHosts(calls), {_tr});
    }
  });

  test(
      'a server number after the region (usr_eu1_) is read as the region, like usr_eu_',
      () async {
    for (final (id, host) in [
      ('usr_eu1_8f2c91a7', 'https://$_eu'),
      ('usr_tr12_8f2c91a7', 'https://$_tr'),
      ('usr_eu_8f2c91a7', 'https://$_eu'),
      ('usr_tr_8f2c91a7', 'https://$_tr'),
    ]) {
      final fox = FoxLoginClient(
        publishableKey: 'pk_live_eu_x',
        httpClient: _twoRegions([]),
        storage: _stored(
          _storedSession(
              user: _trUser(region: '', id: id), accessToken: 'opaque'),
        ),
      );
      expect(await fox.accountHost(), host, reason: id);
    }
    expect(regionFromPublishableKey('pk_live_eu1_abc'), 'eu');
  });

  test(
      'a call after sign-in follows 409 wrong_region once and remembers the host',
      () async {
    final calls = <_Call>[];
    final s = _storedSession(
        host: _hosts['EU'],
        user: _trUser(region: '', id: 'usr_1'),
        accessToken: 'opaque');
    final fox = FoxLoginClient(
        publishableKey: 'pk_live_eu_x',
        httpClient: _twoRegions(calls, wrongRegion: true),
        storage: _stored(s));
    await fox.stepUp(password: 'pw');
    expect(calls.where((c) => c.signedIn).map((c) => c.host), [_eu, _tr]);
    await fox.setupTotp();
    expect(calls.where((c) => c.signedIn).map((c) => c.host), [_eu, _tr, _tr]);
    // Another error is not retried.
    final other = FoxLoginClient(
        publishableKey: 'pk_live_eu_x',
        httpClient: _twoRegions([]),
        storage: _stored(s));
    await expectLater(
        other.stepUp(password: 'pw'),
        throwsA(isA<FoxLoginException>()
            .having((e) => e.code, 'code', 'invalid_token')));
  });

  test('an EU account with a baseUrl override stays on that host', () async {
    final hosts = <String>[];
    final fox = FoxLoginClient(
      publishableKey: 'pk_live_eu_x',
      baseUrl: 'http://localhost:8081/',
      httpClient: MockClient((req) async {
        // No discovery document here: the built-in hosts and paths are used.
        if (req.url.path == '/.well-known/foxlogin-configuration') {
          return http.Response('', 404);
        }
        hosts.add('${req.url.scheme}://${req.url.host}:${req.url.port}');
        return _json(200, {'secret': 'S', 'otpauth_url': 'otpauth://x'});
      }),
      storage:
          _stored(_storedSession(user: _trUser(region: 'EU', id: 'usr_eu_1'))),
    );
    await fox.setupTotp();
    expect(hosts, ['http://localhost:8081']);
  });
}
