import 'dart:async';
import 'dart:convert';

import 'package:foxlogin/foxlogin.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

// Unverified provider email (email code) and linking / unlinking social
// accounts while signed in, offline: a fake EU/TR pair of region hosts.

const _eu = 'http://eu.test';
const _tr = 'http://tr.test';

Map<String, dynamic> _session({int n = 1}) => {
      'user': {
        'id': 'usr_eu_1',
        'region': 'EU',
        'email': 'a@b.com',
        'email_verified': true,
        'name': null,
        'country': 'DE',
        'status': 'active',
        'labels': <String, String>{},
        'created_at': '2026-12-10T00:00:00Z',
        'last_sign_in_at': null,
      },
      'session_id': 'ses_$n',
      'access_token': 'at$n',
      'refresh_token': 'rt$n',
      'token_type': 'Bearer',
      'expires_in': 600,
    };

final _appConfig = {
  'id': 'app_1',
  'name': 'Demo',
  'region': 'EU',
  'sign_in': {'password': true},
  'providers': {
    'google': {'enabled': true},
    'apple': {'enabled': true, 'native_only': true},
  },
  'user_fields': {'fields': {}, 'custom': []},
  'country_restriction': {'mode': 'all', 'countries': []},
  'regions': {
    'hosts': {'EU': _eu, 'TR': _tr},
    'countries': {'TR': 'TR'},
    'default': 'EU',
  },
};

class _Call {
  final String method;
  final String host;
  final String path;
  final Map<String, String> headers;
  final String rawBody;
  _Call(this.method, this.host, this.path, this.headers, this.rawBody);

  Map<String, dynamic>? get body =>
      rawBody.isEmpty ? null : jsonDecode(rawBody) as Map<String, dynamic>;

  String get key => '$method $host$path';
}

typedef _Route = FutureOr<http.Response> Function(_Call call);

MockClient _regions(Map<String, _Route> routes, List<_Call> calls) {
  return MockClient((request) async {
    if (request.url.path == '/.well-known/foxlogin-configuration') {
      return http.Response('', 404);
    }
    final call = _Call(
      request.method,
      '${request.url.scheme}://${request.url.host}',
      request.url.path,
      request.headers,
      request.body,
    );
    if (call.path == '/v1/client/app') return _json(200, _appConfig);
    calls.add(call);
    final route = routes[call.key];
    if (route == null) {
      return _json(404, {
        'error': {'code': 'not_found', 'message': 'no route ${call.key}'}
      });
    }
    return await route(call);
  });
}

http.Response _json(int status, Object? body) {
  if (status == 204) return http.Response('', 204);
  return http.Response.bytes(utf8.encode(jsonEncode(body)), status,
      headers: {'content-type': 'application/json; charset=utf-8'});
}

FoxLoginClient _client(http.Client http) => FoxLoginClient(
      publishableKey: 'pk_live_eu_x',
      baseUrl: _eu,
      regionHosts: {'EU': _eu, 'TR': _tr},
      httpClient: http,
    );

Future<FoxLoginClient> _signedIn(
    Map<String, _Route> routes, List<_Call> calls) async {
  final fox = _client(_regions({
    ...routes,
    'POST $_eu/v1/client/locate': (_) =>
        _json(200, {'region': 'EU', 'host': _eu}),
    'POST $_eu/v1/client/sign_in': (_) => _json(200, _session()),
  }, calls));
  await fox.signIn(email: 'a@b.com', password: 'pw');
  calls.clear();
  return fox;
}

final _account = {
  'provider': 'google',
  'email': 'a@b.co',
  'linked_at': '2026-12-16T10:00:00Z',
  'last_used_at': null,
};

void main() {
  test('app config reads providers.apple.native_only', () async {
    final cfg = await _client(_regions({}, [])).getAppConfig();
    expect(cfg.enabledProviders, ['google', 'apple']);
    expect(cfg.appleNativeOnly, isTrue);
  });

  test('redirect: email_code_required and social_link_ready', () async {
    final fox = _client(_regions({}, []));
    final parsed = parseGoogleRedirect(
        Uri.parse('myapp://auth?fox_status=email_code_required&fox_ticket=fxc_1'
            '&fox_region=tr&state=s1'))!;
    expect(parsed.emailCodeRequired, isTrue);
    expect(parsed.countryRequired, isFalse);
    expect(parsed.socialLinkReady, isFalse);
    expect(parsed.region, 'tr');

    final code = await fox.handleRedirect(
        Uri.parse('myapp://auth?fox_status=email_code_required'
            '&fox_ticket=fxc_1&fox_region=tr&state=s1'),
        expectedState: 's1');
    expect(code, isA<RedirectEmailCodeRequired>());
    expect((code as RedirectEmailCodeRequired).ticket, 'fxc_1');
    expect(code.region, 'tr');

    final link = await fox.handleRedirect(
        Uri.parse('myapp://auth?fox_status=social_link_ready&fox_ticket=fxc_2'
            '&fox_region=eu'));
    expect(link, isA<RedirectSocialLinkReady>());
    expect((link as RedirectSocialLinkReady).ticket, 'fxc_2');
    expect(link.region, 'eu');

    // country_required still reads as before.
    final country = await fox.handleRedirect(
        Uri.parse(
            'myapp://auth?fox_status=country_required&fox_ticket=t&state=s1'),
        expectedState: 's1');
    expect(country, isA<RedirectCountryRequired>());

    await expectLater(
      fox.handleRedirect(
          Uri.parse('myapp://auth?fox_error=social_account_in_use')),
      throwsA(isA<FoxLoginException>()
          .having((e) => e.code, 'code', FoxErrorCodes.socialAccountInUse)
          .having((e) => e.retryable, 'retryable', isFalse)),
    );
  });

  test('native sign-in: email_code_required', () async {
    final fox = _client(_regions({
      'POST $_eu/v1/client/oauth/native': (_) => _json(200, {
            'status': 'email_code_required',
            'ticket': 'fxc_9',
            'region': 'tr',
          }),
    }, []));
    final r = await fox.signInWithIdToken(
        provider: 'apple', idToken: 'tok', nonce: 'n-1234567890abcdef');
    expect(r, isA<NativeEmailCodeRequired>());
    expect((r as NativeEmailCodeRequired).ticket, 'fxc_9');
    expect(r.region, 'tr');
  });

  test('email code: start and finish go to the ticket region', () async {
    final calls = <_Call>[];
    var finishes = 0;
    final fox = _client(_regions({
      'POST $_tr/v1/client/oauth/email_code/start': (_) =>
          _json(202, {'status': 'code_sent', 'email': 'e•••@b.co'}),
      'POST $_tr/v1/client/oauth/email_code': (_) => switch (++finishes) {
            1 => _json(200, {'status': 'country_required', 'ticket': 'fxc_c'}),
            2 => _json(200,
                {'status': 'link_required', 'ticket': 'fxl_1', 'region': 'eu'}),
            3 => _json(200, {'status': 'mfa_required', 'mfa_token': 'mfa_1'}),
            _ => _json(200, _session(n: 4)),
          },
    }, calls));

    final sent = await fox.startSocialEmailCode(ticket: 'fxc_1', region: 'TR');
    expect(sent.status, 'code_sent');
    expect(sent.email, 'e•••@b.co');
    expect(calls.last.key, 'POST $_tr/v1/client/oauth/email_code/start');
    expect(calls.last.body, {'ticket': 'fxc_1'});
    expect(calls.last.headers['x-fox-publishable-key'], 'pk_live_eu_x');
    expect(calls.last.headers.containsKey('authorization'), isFalse);

    final country = await fox.finishSocialEmailCode(
        ticket: 'fxc_1', code: '123456', region: 'TR');
    expect(country, isA<NativeCountryRequired>());
    expect((country as NativeCountryRequired).ticket, 'fxc_c');
    expect(calls.last.body, {'ticket': 'fxc_1', 'code': '123456'});

    final link = await fox.finishSocialEmailCode(
        ticket: 'fxc_1', code: '123456', region: 'TR');
    expect(link, isA<NativeLinkRequired>());
    expect((link as NativeLinkRequired).region, 'eu');

    final mfa = await fox.finishSocialEmailCode(
        ticket: 'fxc_1', code: '123456', country: 'TR', region: 'TR');
    expect((mfa as NativeSignInCompleted).result, isA<MfaRequired>());
    expect(calls.last.body,
        {'ticket': 'fxc_1', 'code': '123456', 'country': 'TR'});

    final done = await fox.finishSocialEmailCode(
        ticket: 'fxc_1', code: '123456', region: 'TR');
    expect((done as NativeSignInCompleted).result, isA<SignInSuccess>());
    expect(await fox.getToken(), 'at4');
  });

  test('social accounts: list, start, finish, native, unlink', () async {
    final calls = <_Call>[];
    final fox = await _signedIn({
      'GET $_eu/v1/client/social_accounts': (_) => _json(200, {
            'data': [_account]
          }),
      'POST $_eu/v1/client/social_accounts/github/start': (_) => _json(200, {
            'url': '$_eu/v1/oauth/github/start?link_token=lt',
            'expires_in': 300,
          }),
      'POST $_eu/v1/client/social_accounts/finish': (_) => _json(200, _account),
      'POST $_eu/v1/client/social_accounts/native': (_) =>
          _json(200, {..._account, 'provider': 'apple', 'email': null}),
      'DELETE $_eu/v1/client/social_accounts/google': (_) => _json(204, null),
    }, calls);

    final list = await fox.listSocialAccounts();
    expect(list.single.provider, 'google');
    expect(list.single.email, 'a@b.co');
    expect(list.single.linkedAt, '2026-12-16T10:00:00Z');
    expect(list.single.lastUsedAt, isNull);
    expect(calls.last.method, 'GET');
    expect(calls.last.headers['authorization'], 'Bearer at1');

    final start = await fox.startSocialLink(
        provider: 'github', redirectUri: 'myapp://link', state: 'st');
    expect(start.url, contains('link_token=lt'));
    expect(start.expiresIn, 300);
    expect(calls.last.body, {'redirect_uri': 'myapp://link', 'state': 'st'});
    expect(calls.last.headers['authorization'], 'Bearer at1');

    final linked = await fox.finishSocialLink(ticket: 'fxc_2', region: 'eu');
    expect(linked.provider, 'google');
    expect(calls.last.body, {'ticket': 'fxc_2'});
    expect(calls.last.headers['authorization'], 'Bearer at1');

    final native = await fox.linkSocialNative(
        provider: 'apple', idToken: 'tok', nonce: 'n-1');
    expect(native.provider, 'apple');
    expect(native.email, isNull);
    expect(calls.last.body,
        {'provider': 'apple', 'id_token': 'tok', 'nonce': 'n-1'});

    await fox.unlinkSocialAccount(provider: 'google');
    expect(calls.last.key, 'DELETE $_eu/v1/client/social_accounts/google');
    expect(calls.last.headers['authorization'], 'Bearer at1');

    calls.clear();
    expect(
        () => fox.linkSocialNative(
            provider: 'github', idToken: 'tok', nonce: 'n-1'),
        throwsA(isA<FoxLoginException>()
            .having((e) => e.code, 'code', 'invalid_provider')));
    expect(calls, isEmpty);
  });

  test('social accounts: reauthentication_required and last_sign_in_method',
      () async {
    final calls = <_Call>[];
    final fox = await _signedIn({
      'POST $_eu/v1/client/social_accounts/google/start': (_) => _json(403, {
            'error': {
              'code': 'reauthentication_required',
              'message': 'x',
              'details': {
                'factors': ['password']
              },
            },
          }),
      'DELETE $_eu/v1/client/social_accounts/google': (_) => _json(409, {
            'error': {'code': 'last_sign_in_method', 'message': 'x'},
          }),
    }, calls);
    await expectLater(
      fox.startSocialLink(provider: 'google', redirectUri: 'myapp://link'),
      throwsA(isA<FoxLoginException>()
          .having((e) => e.code, 'code', 'reauthentication_required')
          .having((e) => e.details['factors'], 'factors', ['password'])),
    );
    expect((calls.last.body as Map)['redirect_uri'], 'myapp://link');
    expect((calls.last.body as Map)['state'], hasLength(43));
    await expectLater(
      fox.unlinkSocialAccount(provider: 'google'),
      throwsA(isA<FoxLoginException>()
          .having((e) => e.code, 'code', FoxErrorCodes.lastSignInMethod)
          .having((e) => e.status, 'status', 409)),
    );
  });
}
