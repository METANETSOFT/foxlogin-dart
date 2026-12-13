import 'dart:convert';

import 'package:foxlogin/foxlogin.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

// SDK contract 0.11 client additions, offline: sign-in with a username
// (`identifier`), `locate({username})` and `sign_in.username`.

const _eu = 'http://eu.test';
const _tr = 'http://tr.test';

Map<String, dynamic> _appConfig({required bool username}) => {
      'id': 'app_1',
      'name': 'Demo',
      'region': 'EU',
      'sign_in': {'password': true, 'email_code': false, 'username': username},
      'providers': {},
      'user_fields': {'fields': {}, 'custom': []},
      'country_restriction': {'mode': 'all', 'countries': []},
      'regions': {
        'hosts': {'EU': _eu, 'TR': _tr},
        'countries': {'TR': 'TR'},
        'default': 'EU',
      },
    };

Map<String, dynamic> _session(String region) => {
      'user': {
        'id': 'usr_1',
        'region': region,
        'email': 'ada@example.com',
        'email_verified': true,
        'name': null,
        'country': region == 'TR' ? 'TR' : 'DE',
        'status': 'active',
        'labels': <String, String>{},
        'created_at': '2026-12-13T00:00:00Z',
        'last_sign_in_at': null,
      },
      'session_id': 'ses_1',
      'access_token': 'at1',
      'refresh_token': 'rt1',
      'token_type': 'Bearer',
      'expires_in': 600,
    };

class _Call {
  final String host;
  final String path;
  final Map<String, dynamic>? body;
  _Call(this.host, this.path, this.body);
}

http.Response _json(int status, Object? body) =>
    http.Response(jsonEncode(body), status);

/// A fake EU/TR pair: `locate` answers [locateRegion] for every body, and
/// sign-in succeeds on both hosts unless [signInError] is set.
FoxLoginClient _client(List<_Call> calls,
    {bool username = true,
    String locateRegion = 'TR',
    Map<String, dynamic>? signInError}) {
  final mock = MockClient((req) async {
    if (req.url.path == '/.well-known/foxlogin-configuration') {
      return http.Response('', 404);
    }
    if (req.url.path == '/v1/client/app') {
      return _json(200, _appConfig(username: username));
    }
    final host = '${req.url.scheme}://${req.url.host}';
    final body =
        req.body.isEmpty ? null : jsonDecode(req.body) as Map<String, dynamic>;
    calls.add(_Call(host, req.url.path, body));
    switch (req.url.path) {
      case '/v1/client/locate':
        return _json(200, {
          'region': locateRegion,
          'host': locateRegion == 'TR' ? '$_tr/' : _eu,
        });
      case '/v1/client/sign_in':
        if (signInError != null) return _json(401, {'error': signInError});
        return _json(200, _session(host == _tr ? 'TR' : 'EU'));
    }
    return _json(404, {
      'error': {'code': 'not_found', 'message': 'no route'}
    });
  });
  return FoxLoginClient(
    publishableKey: 'pk_live_eu_x',
    baseUrl: _eu,
    regionHosts: {'EU': _eu, 'TR': _tr},
    httpClient: mock,
  );
}

void main() {
  test('app config exposes sign_in.username', () async {
    expect((await _client([], username: true).getAppConfig()).usernameSignIn,
        isTrue);
    expect((await _client([], username: false).getAppConfig()).usernameSignIn,
        isFalse);
    final old = FoxAppConfig.fromJson({
      'id': 'app_1',
      'sign_in': {'password': true},
    });
    expect(old.usernameSignIn, isFalse, reason: 'missing means off');
  });

  test('signIn(identifier: username) locates by username, sends identifier',
      () async {
    final calls = <_Call>[];
    final fox = _client(calls, username: true, locateRegion: 'TR');
    final r = await fox.signIn(identifier: 'ada', password: 'pw');
    expect(r, isA<SignInSuccess>());

    expect(calls.first.path, '/v1/client/locate');
    expect(calls.first.body, {'username': 'ada'});
    final signIn = calls.last;
    expect(signIn.path, '/v1/client/sign_in');
    expect(signIn.host, _tr, reason: 'sent to the located region');
    expect(signIn.body, {'identifier': 'ada', 'password': 'pw'});
  });

  test('the username location is cached', () async {
    final calls = <_Call>[];
    final fox = _client(calls);
    await fox.signIn(identifier: 'ada', password: 'pw');
    await fox.signOut();
    calls.clear();
    await fox.signIn(identifier: 'Ada', password: 'pw');
    expect(calls.where((c) => c.path == '/v1/client/locate'), isEmpty);
    expect(calls.last.host, _tr);
  });

  test('signIn(identifier: email) locates by email', () async {
    final calls = <_Call>[];
    final fox = _client(calls, username: true, locateRegion: 'EU');
    await fox.signIn(identifier: 'ada@example.com', password: 'pw');
    expect(calls.first.body, {'email': 'ada@example.com'});
    expect(
        calls.last.body, {'identifier': 'ada@example.com', 'password': 'pw'});
    expect(calls.last.host, _eu);
  });

  test('without sign_in.username a bare identifier is not located', () async {
    final calls = <_Call>[];
    final fox = _client(calls, username: false);
    await fox.signIn(identifier: 'ada', password: 'pw');
    expect(calls.where((c) => c.path == '/v1/client/locate'), isEmpty);
    expect(calls.single.host, _eu, reason: 'the entry host');
    expect(calls.single.body, {'identifier': 'ada', 'password': 'pw'});
  });

  test('signIn(email:) keeps sending email', () async {
    final calls = <_Call>[];
    final fox = _client(calls, locateRegion: 'TR');
    await fox.signIn(email: 'ada@example.com', password: 'pw');
    expect(calls.first.body, {'email': 'ada@example.com'});
    expect(calls.last.body, {'email': 'ada@example.com', 'password': 'pw'});
    expect(calls.last.host, _tr);
  });

  test('a wrong username fails like a wrong password', () async {
    final fox = _client([],
        signInError: {'code': 'invalid_credentials', 'message': 'Wrong.'});
    await expectLater(
        fox.signIn(identifier: 'nobody', password: 'pw'),
        throwsA(isA<FoxLoginException>()
            .having((e) => e.status, 'status', 401)
            .having((e) => e.code, 'code', 'invalid_credentials')));
  });

  test('signIn needs exactly one of email or identifier', () async {
    final fox = _client([]);
    expect(() => fox.signIn(password: 'pw'), throwsArgumentError);
    expect(() => fox.signIn(email: 'a@b.com', identifier: 'a', password: 'pw'),
        throwsArgumentError);
  });

  test('locate(username:) posts {username} and returns region and host',
      () async {
    final calls = <_Call>[];
    final fox = _client(calls, locateRegion: 'TR');
    final where = await fox.locate(username: 'ada');
    expect(calls.single.path, '/v1/client/locate');
    expect(calls.single.host, _eu);
    expect(calls.single.body, {'username': 'ada'});
    expect(where.region, 'TR');
    expect(where.host, _tr, reason: 'trailing slash stripped');
  });

  test('locate(email:) and locate(phone:) send their field', () async {
    final calls = <_Call>[];
    final fox = _client(calls, locateRegion: 'EU');
    expect((await fox.locate(email: 'ada@example.com')).host, _eu);
    expect((await fox.locate(phone: '+905551112233')).region, 'EU');
    expect(calls.map((c) => c.body), [
      {'email': 'ada@example.com'},
      {'phone': '+905551112233'},
    ]);
  });

  test('locate needs exactly one key', () async {
    final fox = _client([]);
    expect(() => fox.locate(), throwsArgumentError);
    expect(
        () => fox.locate(email: 'a@b.com', username: 'a'), throwsArgumentError);
  });
}
