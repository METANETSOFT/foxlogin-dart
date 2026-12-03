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
  final String path;
  final Map<String, String> headers;
  final Map<String, dynamic>? body;
  _Call(this.path, this.headers, this.body);
}

typedef _Route = FutureOr<http.Response> Function(_Call call);

MockClient _mockClient(Map<String, _Route> routes, List<_Call> calls) {
  return MockClient((request) async {
    final path = request.url.path;
    final call = _Call(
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

    expect(calls[0].path, '/v1/client/sign_in/email_code');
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
        redirectUri: 'myapp://auth', state: 's1', country: 'TR'));
    expect('${url.origin}${url.path}',
        'https://eu.auth.foxlogin.app/v1/oauth/google/start');
    expect(url.queryParameters, {
      'publishable_key': 'pk_live_eu_x',
      'redirect_uri': 'myapp://auth',
      'state': 's1',
      'country': 'TR',
    });
    expect(fox.googleSignInUrl(redirectUri: 'myapp://auth'),
        isNot(contains('state=')));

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
    expect(calls[1].body, {'ticket': 'fxc_1', 'country': 'TR'});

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
}
