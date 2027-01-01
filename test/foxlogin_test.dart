import 'dart:async';
import 'dart:convert';

import 'package:foxlogin/foxlogin.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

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

Map<String, dynamic> _pair(int n) => {
      'session_id': 'ses_1',
      'access_token': 'at$n',
      'refresh_token': 'rt$n',
      'token_type': 'Bearer',
      'expires_in': 600,
    };

class _Call {
  final String method;
  final String host;
  final String path;
  final Map<String, String> headers;
  final Map<String, dynamic>? body;
  _Call(this.method, this.host, this.path, this.headers, this.body);
}

typedef _Route = FutureOr<http.Response> Function(_Call call);

MockClient _mockClient(Map<String, _Route> routes, List<_Call> calls) {
  return MockClient((request) async {
    // No discovery document here: the built-in hosts and paths are used.
    if (request.url.path == '/.well-known/foxlogin-configuration') {
      return http.Response('', 404);
    }
    final path = request.url.path;
    final call = _Call(
      request.method,
      request.url.host,
      path,
      request.headers,
      request.body.isEmpty
          ? null
          : jsonDecode(request.body) as Map<String, dynamic>,
    );
    calls.add(call);
    final route = routes[path];
    if (route == null) {
      return http.Response(
        jsonEncode({
          'error': {'code': 'not_found', 'message': 'nope'}
        }),
        404,
      );
    }
    return await route(call);
  });
}

http.Response _json(int status, Object? body, {Map<String, String>? headers}) {
  if (status == 204) return http.Response('', 204, headers: headers ?? {});
  return http.Response(jsonEncode(body), status, headers: headers ?? {});
}

void main() {
  test('region comes from the publishable key', () {
    expect(regionFromPublishableKey('pk_live_tr_abc'), 'tr');
    expect(
      FoxLoginClient(publishableKey: 'pk_live_eu_x').baseUrl,
      'https://eu.auth.foxlogin.app',
    );
    expect(
      () => regionFromPublishableKey('pk_live_abc'),
      throwsA(isA<FoxLoginException>()),
    );
  });

  test('sign-in stores the session and sends the publishable key', () async {
    final calls = <_Call>[];
    final client = _mockClient({
      '/v1/client/sign_in': (_) => _json(200, {..._user, ..._pair(1)}),
    }, calls);
    final fox =
        FoxLoginClient(publishableKey: 'pk_live_eu_x', httpClient: client);
    final states = <String>[];
    fox.changes
        .listen((s) => states.add(s is SignedIn ? 'signed_in' : 'signed_out'));

    final result = await fox.signIn(email: 'a@b.com', password: 'pw');
    expect(result, isA<SignInSuccess>());
    expect((result as SignInSuccess).user.id, 'usr_eu_1');
    expect(calls[0].headers['x-fox-publishable-key'], 'pk_live_eu_x');
    expect(await fox.getToken(), 'at1');

    await Future<void>.delayed(Duration.zero);
    expect(states, ['signed_in']);
  });

  test('concurrent getToken calls share one refresh', () async {
    final calls = <_Call>[];
    var n = 1;
    final client = _mockClient({
      '/v1/client/sign_in': (_) =>
          _json(200, {..._user, ..._pair(1), 'expires_in': 30}),
      '/v1/client/token': (_) async {
        await Future<void>.delayed(const Duration(milliseconds: 20));
        n += 1;
        return _json(200, _pair(n));
      },
    }, calls);
    final fox =
        FoxLoginClient(publishableKey: 'pk_live_eu_x', httpClient: client);
    await fox.signIn(email: 'a@b.com', password: 'pw');

    final tokens =
        await Future.wait([fox.getToken(), fox.getToken(), fox.getToken()]);
    expect(tokens, ['at2', 'at2', 'at2']);
    expect(calls.where((c) => c.path == '/v1/client/token').length, 1);
  });

  test('invalid refresh token signs out', () async {
    final calls = <_Call>[];
    final client = _mockClient({
      '/v1/client/sign_in': (_) =>
          _json(200, {..._user, ..._pair(1), 'expires_in': 1}),
      '/v1/client/token': (_) => _json(401, {
            'error': {'code': 'invalid_refresh_token', 'message': 'x'}
          }),
    }, calls);
    final fox =
        FoxLoginClient(publishableKey: 'pk_live_eu_x', httpClient: client);
    await fox.signIn(email: 'a@b.com', password: 'pw');

    expect(await fox.getToken(), isNull);
    expect(fox.state, isA<SignedOut>());
  });

  test('errors carry code, status and Retry-After', () async {
    final calls = <_Call>[];
    final client = _mockClient({
      '/v1/client/sign_in': (_) => _json(
            429,
            {
              'error': {
                'code': 'rate_limited',
                'message': 'slow',
                'retryable': true
              }
            },
            headers: {'retry-after': '60'},
          ),
    }, calls);
    final fox =
        FoxLoginClient(publishableKey: 'pk_live_tr_x', httpClient: client);

    await expectLater(
      fox.signIn(email: 'a@b.com', password: 'pw'),
      throwsA(
        isA<FoxLoginException>()
            .having((e) => e.code, 'code', 'rate_limited')
            .having((e) => e.retryAfter, 'retryAfter', 60)
            .having((e) => e.status, 'status', 429),
      ),
    );
  });

  test('passwordless and reset calls hit the right paths and store the session',
      () async {
    final calls = <_Call>[];
    final client = _mockClient({
      '/v1/client/sign_in/email_code': (_) =>
          _json(202, {'status': 'code_sent'}),
      '/v1/client/sign_in/email_code/verify': (_) =>
          _json(200, {..._user, ..._pair(7)}),
      '/v1/client/password_reset': (_) => _json(202, {'status': 'code_sent'}),
      '/v1/client/password_reset/confirm': (_) =>
          _json(200, {..._user, ..._pair(8)}),
    }, calls);
    final fox =
        FoxLoginClient(publishableKey: 'pk_live_tr_x', httpClient: client);

    await fox.sendSignInCode(email: 'a@b.com');

    final signInResult =
        await fox.signInWithCode(email: 'a@b.com', code: '123456');
    expect(signInResult, isA<SignInSuccess>());
    expect(await fox.getToken(), 'at7');

    await fox.startPasswordReset(email: 'a@b.com');

    final resetResult = await fox.confirmPasswordReset(
      email: 'a@b.com',
      code: '654321',
      password: 'new-password',
    );
    expect(resetResult, isA<SignInSuccess>());
    expect(await fox.getToken(), 'at8');

    expect(calls.where((c) => c.path != '/v1/client/locate').first.path,
        '/v1/client/sign_in/email_code');
  });

  test(
      'mfa_required is returned, nothing is stored, and verifyMfa finishes the sign-in',
      () async {
    final calls = <_Call>[];
    final client = _mockClient({
      '/v1/client/sign_in': (_) =>
          _json(200, {'status': 'mfa_required', 'mfa_token': 'mfa_abc'}),
      '/v1/client/sign_in/mfa': (call) {
        final body = call.body ?? {};
        if (body['mfa_token'] == 'mfa_abc' && body['code'] == '123456') {
          return _json(200, {..._user, ..._pair(9)});
        }
        return _json(401, {
          'error': {'code': 'invalid_mfa_code', 'message': 'no'}
        });
      },
    }, calls);
    final fox =
        FoxLoginClient(publishableKey: 'pk_live_eu_x', httpClient: client);

    final result = await fox.signIn(email: 'a@b.com', password: 'pw');
    expect(result, isA<MfaRequired>());
    final mfaToken = (result as MfaRequired).mfaToken;
    expect(mfaToken, 'mfa_abc');
    expect(fox.state, isA<SignedOut>());

    final user = await fox.verifyMfa(mfaToken: mfaToken, code: '123456');
    expect(user.id, 'usr_eu_1');
    expect(await fox.getToken(), 'at9');
  });

  test('google: start URL, redirect parsing, code exchange, country step',
      () async {
    final calls = <_Call>[];
    final client = _mockClient({
      '/v1/client/oauth/token': (c) => c.body!['code'] == 'fx1'
          ? _json(200, {'user': _user, ..._pair(7)})
          : _json(400, {
              'error': {'code': 'invalid_code', 'message': 'no'}
            }),
      '/v1/client/oauth/complete': (_) => _json(200, {
            'user': {
              ..._user,
              'country': 'TR',
              'profile': {'username': 'ayse'},
            },
            ..._pair(8),
          }),
    }, calls);
    final fox =
        FoxLoginClient(publishableKey: 'pk_live_eu_x', httpClient: client);

    final url = Uri.parse(fox.googleSignInUrl(
        redirectUri: 'myapp://auth',
        state: 's1',
        codeChallenge: 'c1',
        country: 'TR'));
    expect('${url.origin}${url.path}',
        'https://eu.auth.foxlogin.app/v1/oauth/google/start');
    expect(url.queryParameters, {
      'publishable_key': 'pk_live_eu_x',
      'redirect_uri': 'myapp://auth',
      'state': 's1',
      'code_challenge': 'c1',
      'code_challenge_method': 'S256',
      'country': 'TR',
    });
    expect(fox.googleSignInUrl(redirectUri: 'myapp://auth'),
        contains('code_challenge_method=S256'));

    expect(parseGoogleRedirect(Uri.parse('myapp://auth')), isNull);
    expect(
      () => parseGoogleRedirect(
          Uri.parse('myapp://auth?fox_code=fx1&state=other'),
          expectedState: 's1'),
      throwsA(isA<FoxLoginException>()
          .having((e) => e.code, 'code', 'invalid_state')),
    );
    final ok = parseGoogleRedirect(
        Uri.parse('myapp://auth?fox_code=fx1&state=s1'),
        expectedState: 's1')!;
    expect(await fox.exchangeGoogleCode(ok.code!), isA<SignInSuccess>());
    expect(await fox.getToken(), 'at7');
    expect(calls[0].headers['x-fox-publishable-key'], 'pk_live_eu_x');

    final country = parseGoogleRedirect(Uri.parse(
        'myapp://auth?fox_status=country_required&fox_ticket=fxc_1'))!;
    expect(country.countryRequired, isTrue);
    final done =
        await fox.completeGoogleSignUp(ticket: country.ticket!, country: 'TR');
    final user = (done as SignInSuccess).user;
    expect(user.country, 'TR');
    expect(user.profile, {'username': 'ayse'});
    expect(calls.lastWhere((c) => c.path == '/v1/client/oauth/complete').body,
        {'ticket': 'fxc_1', 'country': 'TR'});

    expect(
        parseGoogleRedirect(Uri.parse('myapp://auth?fox_error=access_denied'))!
            .error,
        'access_denied');
  });

  test('app config, sign-up profile and field errors', () async {
    final calls = <_Call>[];
    final client = _mockClient({
      '/v1/client/app': (_) => _json(200, {
            'id': 'app_1',
            'name': 'A',
            'region': 'EU',
            'sign_in': {'password': true, 'email_code': false},
            'providers': {
              'google': {'enabled': true}
            },
            'user_fields': {
              'fields': {
                'username': {'mode': 'required', 'editable': true}
              },
              'custom': [
                {
                  'key': 'plan',
                  'label': 'Plan',
                  'type': 'select',
                  'mode': 'optional',
                  'editable': true,
                  'options': ['free', 'pro'],
                }
              ],
            },
            'country_restriction': {'mode': 'all', 'countries': []},
          }),
      '/v1/client/sign_up': (c) => c.body!['profile']['username'] == 'ayse'
          ? _json(202, {'status': 'verification_sent'})
          : _json(409, {
              'error': {
                'code': 'field_taken',
                'message': 'Taken',
                'details': {'field': 'username'},
              }
            }),
    }, calls);
    final fox =
        FoxLoginClient(publishableKey: 'pk_live_eu_x', httpClient: client);

    final app = await fox.getAppConfig();
    expect(calls[0].body, isNull);
    expect(calls[0].headers['x-fox-publishable-key'], 'pk_live_eu_x');
    expect(app.emailCodeSignIn, isFalse);
    expect(app.googleEnabled, isTrue);
    expect(app.fieldMode('username'), 'required');
    expect(app.fieldMode('plan'), 'optional');
    expect(app.fieldMode('phone'), 'off');
    expect(app.customFields.single.options, ['free', 'pro']);

    await fox.signUp(
        email: 'a@b.com',
        password: 'pw',
        country: 'TR',
        profile: {'username': 'ayse', 'plan': 'pro'});
    expect(calls[1].body!['profile'], {'username': 'ayse', 'plan': 'pro'});

    await expectLater(
      fox.signUp(
          email: 'b@b.com',
          password: 'pw',
          country: 'TR',
          profile: {'username': 'taken'}),
      throwsA(isA<FoxLoginException>()
          .having((e) => e.status, 'status', 409)
          .having((e) => e.code, 'code', 'field_taken')
          .having((e) => e.details['field'], 'field', 'username')),
    );
  });

  test('profile: read and update with the access token', () async {
    final calls = <_Call>[];
    final client = _mockClient({
      '/v1/client/sign_in': (_) => _json(200, {'user': _user, ..._pair(1)}),
      '/v1/client/profile': (c) => c.method == 'PATCH'
          ? _json(200, {
              ..._user,
              'name': c.body!['name'],
              'profile': c.body!['profile'],
            })
          : _json(200, {
              ..._user,
              'profile': {'username': 'a'},
            }),
    }, calls);
    final fox =
        FoxLoginClient(publishableKey: 'pk_live_eu_x', httpClient: client);

    await expectLater(
      fox.getProfile(),
      throwsA(isA<FoxLoginException>()
          .having((e) => e.code, 'code', 'signed_out')
          .having((e) => e.status, 'status', 401)),
    );
    await fox.signIn(email: 'a@b.com', password: 'pw');
    expect((await fox.getProfile()).profile, {'username': 'a'});

    final states = <AuthState>[];
    fox.changes.listen(states.add);
    final u =
        await fox.updateProfile(name: 'Ece', profile: {'username': 'ece'});
    expect(u.name, 'Ece');
    expect(fox.user!.profile, {'username': 'ece'});
    final call = calls.last;
    expect(call.method, 'PATCH');
    expect(call.host, 'eu.auth.foxlogin.app');
    expect(call.headers['authorization'], 'Bearer at1');
    expect(call.body, {
      'name': 'Ece',
      'profile': {'username': 'ece'},
    });
    await Future<void>.delayed(Duration.zero);
    expect(states, isNotEmpty);
  });

  test(
      "multi-region: sign-up goes to the country's region, sign-in to the address's region",
      () async {
    final hosts = <String>[];
    final tr = {..._user, 'id': 'usr_tr_1', 'region': 'TR', 'country': 'TR'};
    var withRegions = true;
    final client = MockClient((request) async {
      // No discovery document here: the built-in hosts and paths are used.
      if (request.url.path == '/.well-known/foxlogin-configuration') {
        return http.Response('', 404);
      }
      final u = request.url;
      hosts.add('${u.host}${u.path}');
      final body = request.body.isEmpty
          ? null
          : jsonDecode(request.body) as Map<String, dynamic>;
      final atTr = u.host.startsWith('tr.');
      switch (u.path) {
        case '/v1/client/app':
          return _json(200, {
            'id': 'app_1',
            if (withRegions)
              'regions': {
                'hosts': {
                  'EU': 'https://eu.auth.foxlogin.app',
                  'TR': 'https://tr.auth.foxlogin.app/',
                },
                'countries': {'TR': 'TR'},
                'default': 'EU',
              },
          });
        case '/v1/client/sign_up':
          return atTr
              ? _json(202, {'status': 'verification_sent'})
              : _json(409, {
                  'error': {
                    'code': 'wrong_region',
                    'message': 'x',
                    'details': {
                      'region': 'TR',
                      'host': 'https://tr.auth.foxlogin.app',
                    },
                  }
                });
        case '/v1/client/sign_up/verify':
        case '/v1/client/sign_in':
          return atTr
              ? _json(200, {'user': tr, ..._pair(3)})
              : _json(401, {
                  'error': {'code': 'invalid_credentials', 'message': 'x'}
                });
        case '/v1/client/locate':
          final isTr = (body!['email'] as String).endsWith('.tr');
          return _json(200, {
            'region': isTr ? 'TR' : 'EU',
            'host': isTr
                ? 'https://tr.auth.foxlogin.app'
                : 'https://eu.auth.foxlogin.app',
          });
        case '/v1/client/token':
          return _json(200, _pair(4));
        case '/v1/client/sign_out':
          return _json(204, null);
      }
      return _json(404, {
        'error': {'code': 'not_found', 'message': 'x'}
      });
    });

    final fox =
        FoxLoginClient(publishableKey: 'pk_live_eu_x', httpClient: client);
    expect(await fox.regionForCountry('tr'), 'TR');
    expect(await fox.regionForCountry('DE'), 'EU');
    await fox.signUp(
        email: 'ayse@anka.com.tr',
        password: 'correct horse battery',
        country: 'tr');
    expect(hosts, contains('tr.auth.foxlogin.app/v1/client/sign_up'));
    expect(hosts, isNot(contains('eu.auth.foxlogin.app/v1/client/sign_up')),
        reason: 'never sent to the wrong region');
    expect(hosts.where((h) => h.endsWith('/v1/client/app')).length, 1,
        reason: 'app config is cached');

    await fox.verifySignUp(email: 'ayse@anka.com.tr', code: '123456');
    expect(hosts, contains('tr.auth.foxlogin.app/v1/client/sign_up/verify'));
    expect(hosts, isNot(contains('eu.auth.foxlogin.app/v1/client/locate')),
        reason: 'the sign-up host is remembered');
    expect(fox.user!.region, 'TR');
    await fox.refresh();
    expect(hosts, contains('tr.auth.foxlogin.app/v1/client/token'),
        reason: "refresh at the session's region");
    await fox.signOut();
    expect(hosts, contains('tr.auth.foxlogin.app/v1/client/sign_out'));

    final fresh =
        FoxLoginClient(publishableKey: 'pk_live_eu_x', httpClient: client);
    await fresh.signIn(
        email: 'ayse@anka.com.tr', password: 'correct horse battery');
    expect(hosts, contains('eu.auth.foxlogin.app/v1/client/locate'));
    expect(fresh.user!.id, 'usr_tr_1');

    // Without the region map a German sign-up starts at EU; the server answers
    // wrong_region and the client retries once at the host it names.
    withRegions = false;
    hosts.clear();
    final other =
        FoxLoginClient(publishableKey: 'pk_live_eu_x', httpClient: client);
    await other.signUp(
        email: 'ece@example.com',
        password: 'correct horse battery',
        country: 'DE');
    expect(hosts.where((h) => h.endsWith('/v1/client/sign_up')).toList(), [
      'eu.auth.foxlogin.app/v1/client/sign_up',
      'tr.auth.foxlogin.app/v1/client/sign_up',
    ]);
    await other.verifySignUp(email: 'ece@example.com', code: '123456');
    expect(hosts.last, 'tr.auth.foxlogin.app/v1/client/sign_up/verify');

    final before = hosts.length;
    await expectLater(
      fresh.signUp(email: 'not-an-email', password: 'x' * 10, country: 'DE'),
      throwsA(isA<FoxLoginException>()
          .having((e) => e.code, 'code', 'invalid_email')
          .having((e) => e.status, 'status', 0)
          .having((e) => e.details['field'], 'field', 'email')),
    );
    await expectLater(
      fresh.signUp(
          email: 'a@b.co',
          password: 'x' * 10,
          country: 'DE',
          profile: {'phone': '0532 123'}),
      throwsA(isA<FoxLoginException>()
          .having((e) => e.code, 'code', 'invalid_field')
          .having((e) => e.status, 'status', 0)
          .having((e) => e.details['field'], 'field', 'phone')),
    );
    expect(hosts.length, before, reason: 'nothing sent');
  });

  test('regionHosts overrides win, also over locate answers', () async {
    final hosts = <String>[];
    final client = MockClient((request) async {
      // No discovery document here: the built-in hosts and paths are used.
      if (request.url.path == '/.well-known/foxlogin-configuration') {
        return http.Response('', 404);
      }
      hosts.add('${request.url.authority}${request.url.path}');
      switch (request.url.path) {
        case '/v1/client/locate':
          return _json(
              200, {'region': 'TR', 'host': 'https://tr.auth.foxlogin.app'});
        case '/v1/client/sign_in':
          return _json(200, {
            'user': {..._user, 'region': 'TR'},
            ..._pair(1)
          });
        case '/v1/client/profile':
          return _json(200, {..._user, 'region': 'TR'});
      }
      return _json(404, {
        'error': {'code': 'not_found', 'message': 'x'}
      });
    });
    final fox = FoxLoginClient(
      publishableKey: 'pk_live_eu_x',
      baseUrl: 'http://localhost:8081',
      regionHosts: {
        'eu': 'http://localhost:8081',
        'tr': 'http://localhost:8082/'
      },
      httpClient: client,
    );
    await fox.signIn(email: 'a@b.com', password: 'pw');
    await fox.getProfile();
    expect(hosts, [
      'localhost:8081/v1/client/locate',
      'localhost:8082/v1/client/sign_in',
      'localhost:8082/v1/client/profile',
    ]);
  });

  test('google code is exchanged at fox_region', () async {
    final hosts = <String>[];
    final client = MockClient((request) async {
      // No discovery document here: the built-in hosts and paths are used.
      if (request.url.path == '/.well-known/foxlogin-configuration') {
        return http.Response('', 404);
      }
      hosts.add('${request.url.host}${request.url.path}');
      if (request.url.path == '/v1/client/oauth/token') {
        return _json(200, {
          'user': {..._user, 'region': 'TR'},
          ..._pair(1)
        });
      }
      return _json(404, {
        'error': {'code': 'not_found', 'message': 'x'}
      });
    });
    final fox =
        FoxLoginClient(publishableKey: 'pk_live_eu_x', httpClient: client);
    final r = parseGoogleRedirect(
        Uri.parse('myapp://auth?fox_code=fx1&fox_region=tr'))!;
    expect(r.region, 'tr');
    await fox.exchangeGoogleCode(r.code!, region: r.region);
    expect(hosts, contains('tr.auth.foxlogin.app/v1/client/oauth/token'));
    expect(
        hosts, isNot(contains('eu.auth.foxlogin.app/v1/client/oauth/token')));
  });

  test('checkAvailability posts field and value', () async {
    final calls = <_Call>[];
    final client = _mockClient({
      '/v1/client/check': (c) => _json(200, {
            'field': c.body!['field'],
            'value': '+905321234567',
            'available': true,
          }),
    }, calls);
    final fox =
        FoxLoginClient(publishableKey: 'pk_live_eu_x', httpClient: client);
    final r =
        await fox.checkAvailability(field: 'phone', value: '+90 532 123 45 67');
    expect(r.available, isTrue);
    expect(r.value, '+905321234567');
    expect(calls.single.body, {'field': 'phone', 'value': '+90 532 123 45 67'});
    expect(calls.single.host, 'eu.auth.foxlogin.app');
  });

  test('validators', () {
    expect(isValidEmail('ayse@anka.com.tr'), isTrue);
    expect(isValidEmail('ayse@anka'), isFalse);
    expect(isValidEmail('a b@c.de'), isFalse);
    expect(isValidEmail('a@b..co'), isFalse);
    expect(normalizePhone('+90 (532) 123-45-67'), '+905321234567');
    expect(isValidPhone('05321234567'), isFalse,
        reason: 'needs + and the country code');
    expect(isValidPhone('+1 415 555 2671'), isTrue);
    expect(isValidUsername('ece_k'), isTrue);
    expect(isValidUsername('ec'), isFalse);
    expect(isValidUsername('a@b'), isFalse);
  });

  test(
      '2FA required by the application: setup and enable with the mfaToken '
      'finish the sign-in', () async {
    final calls = <_Call>[];
    final client = _mockClient({
      '/v1/client/locate': (_) =>
          _json(200, {'region': 'EU', 'host': 'https://eu.auth.foxlogin.app'}),
      '/v1/client/sign_in': (_) =>
          _json(200, {'status': 'mfa_setup_required', 'mfa_token': 'mfa_s1'}),
      '/v1/client/mfa/totp/setup': (c) => _json(
          c.body!['mfa_token'] == 'mfa_s1' ? 200 : 401,
          {'secret': 'ABC', 'otpauth_url': 'otpauth://totp/x'}),
      '/v1/client/mfa/totp/enable': (c) => _json(
          200,
          c.body!['mfa_token'] == 'mfa_s1' && c.body!['code'] == '123456'
              ? {'recovery_codes': <String>[], 'user': _user, ..._pair(9)}
              : <String, dynamic>{}),
    }, calls);
    final fox = FoxLoginClient(
        publishableKey: 'pk_live_eu_x',
        httpClient: client,
        regionHosts: {'EU': 'https://eu.auth.foxlogin.app'});
    final r = await fox.signIn(email: 'a@b.com', password: 'pw');
    expect(r, const MfaSetupRequired('mfa_s1'));
    expect(fox.state, const SignedOut());
    final setup = await fox.setupTotp(mfaToken: 'mfa_s1');
    expect(setup.secret, 'ABC');
    expect(setup.otpauthUrl, 'otpauth://totp/x');
    final done = await fox.enableTotp(code: '123456', mfaToken: 'mfa_s1');
    expect(done.recoveryCodes, isEmpty);
    expect(done.user!.id, _user['id']);
    expect(await fox.getToken(), 'at9');
    fox.close();

    // Signed in: the same calls use the access token.
    final storage = MemorySessionStorage();
    final calls2 = <_Call>[];
    final signedIn = FoxLoginClient(
      publishableKey: 'pk_live_eu_x',
      storage: storage,
      httpClient: _mockClient({
        '/v1/client/sign_in': (_) => _json(200, {'user': _user, ..._pair(9)}),
        '/v1/client/mfa/totp/setup': (_) =>
            _json(200, {'secret': 'DEF', 'otpauth_url': 'otpauth://totp/y'}),
        '/v1/client/mfa/totp/enable': (_) => _json(200, {
              'recovery_codes': ['r1', 'r2']
            }),
        '/v1/client/mfa/totp/disable': (_) => _json(204, null),
      }, calls2),
    );
    await signedIn.signIn(email: 'a@b.com', password: 'pw');
    expect((await signedIn.setupTotp()).secret, 'DEF');
    final enabled = await signedIn.enableTotp(code: '111111');
    expect(enabled.recoveryCodes, ['r1', 'r2']);
    expect(enabled.user, isNull);
    await signedIn.disableTotp(code: '654321');
    final disable =
        calls2.singleWhere((c) => c.path == '/v1/client/mfa/totp/disable');
    expect(disable.headers['authorization'], 'Bearer at9');
    expect(disable.body, {'code': '654321'});

    final out = FoxLoginClient(
        publishableKey: 'pk_live_eu_x', httpClient: _mockClient({}, []));
    expect(
      () => out.disableTotp(code: '1'),
      throwsA(
          isA<FoxLoginException>().having((e) => e.code, 'code', 'signed_out')),
    );
  });

  test(
      'google: profile_required carries the fields; completeGoogleSignUp '
      'sends them', () async {
    final calls = <_Call>[];
    final client = _mockClient({
      '/v1/client/oauth/complete': (c) =>
          (c.body!['profile'] as Map?)?['username'] == 'ada'
              ? _json(200, {
                  'user': {
                    ..._user,
                    'profile': {'username': 'ada'}
                  },
                  ..._pair(5),
                })
              : _json(400, {
                  'error': {'code': 'missing_field', 'message': 'no'}
                }),
    }, calls);
    final fox =
        FoxLoginClient(publishableKey: 'pk_live_eu_x', httpClient: client);
    final r = parseGoogleRedirect(Uri.parse(
        'https://a.example/cb?fox_status=profile_required&fox_ticket=fxc_2'
        '&fox_fields=username,phone&fox_country=DE'))!;
    expect(r.profileRequired, isTrue);
    expect(r.countryRequired, isFalse);
    expect(r.ticket, 'fxc_2');
    expect(r.fields, ['username', 'phone']);
    expect(r.country, 'DE');
    final noCountry = parseGoogleRedirect(Uri.parse(
        'myapp://auth?fox_status=profile_required&fox_ticket=t&fox_fields='))!;
    expect(noCountry.fields, isEmpty);
    expect(noCountry.country, isNull);

    await expectLater(
      fox.completeGoogleSignUp(
          ticket: 'fxc_2', profile: {'username': 'ada', 'phone': '0532'}),
      throwsA(isA<FoxLoginException>()
          .having((e) => e.code, 'code', 'invalid_field')),
    );
    expect(calls, isEmpty);
    final s = await fox.completeGoogleSignUp(
        ticket: 'fxc_2',
        profile: {'username': 'ada', 'phone': '+905321112233'});
    expect((s as SignInSuccess).user.profile!['username'], 'ada');
    expect(calls.first.path, '/v1/client/oauth/complete');
    expect(calls.first.body, {
      'ticket': 'fxc_2',
      'profile': {'username': 'ada', 'phone': '+905321112233'},
    });
  });

  test('checkIp reads the IP country decision', () async {
    final calls = <_Call>[];
    final client = _mockClient({
      '/v1/client/ip': (_) => _json(200, {
            'country': 'US',
            'sign_up_allowed': false,
            'sign_in_allowed': true,
            'ip_check': true,
          }),
    }, calls);
    final fox =
        FoxLoginClient(publishableKey: 'pk_live_eu_x', httpClient: client);
    final ip = await fox.checkIp();
    expect(ip.country, 'US');
    expect(ip.signUpAllowed, isFalse);
    expect(ip.signInAllowed, isTrue);
    expect(ip.ipCheck, isTrue);
    expect(calls.single.method, 'GET');
    expect(calls.single.headers['x-fox-publishable-key'], 'pk_live_eu_x');
  });

  test('SMS sign-in: locate by phone, send, verify', () async {
    final calls = <_Call>[];
    final client = _mockClient({
      '/v1/client/locate': (c) => _json(
          200,
          c.body!['phone'] == '+905321234567'
              ? {'region': 'TR', 'host': 'https://tr.auth.foxlogin.app'}
              : <String, dynamic>{}),
      '/v1/client/sign_in/sms': (_) => _json(202, {'status': 'code_sent'}),
      '/v1/client/sign_in/sms/verify': (c) => c.body!['code'] == '123456'
          ? _json(200, {
              'user': {..._user, 'region': 'TR'},
              ..._pair(3)
            })
          : _json(400, {
              'error': {'code': 'invalid_code', 'message': 'no'}
            }),
    }, calls);
    final fox = FoxLoginClient(
        publishableKey: 'pk_live_eu_x',
        httpClient: client,
        regionHosts: {'TR': 'https://tr.auth.foxlogin.app'});
    await expectLater(
      fox.sendSmsCode(phone: '0532'),
      throwsA(isA<FoxLoginException>()
          .having((e) => e.code, 'code', 'invalid_field')),
    );
    expect(calls, isEmpty);
    await fox.sendSmsCode(phone: '+90 532 123 45 67');
    final send = calls.singleWhere((c) => c.path == '/v1/client/sign_in/sms');
    expect(send.host, 'tr.auth.foxlogin.app');
    expect(send.body, {'phone': '+905321234567'});
    final r = await fox.signInWithSms(phone: '+905321234567', code: '123456');
    expect(r, isA<SignInSuccess>());
    expect(await fox.getToken(), 'at3');
    expect(
        calls
            .singleWhere((c) => c.path == '/v1/client/sign_in/sms/verify')
            .host,
        'tr.auth.foxlogin.app');
    expect(calls.where((c) => c.path == '/v1/client/locate'), hasLength(1),
        reason: 'the phone host is cached');
  });
}
