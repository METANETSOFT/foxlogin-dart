import 'dart:async';
import 'dart:convert';

import 'package:crypto/crypto.dart';
import 'package:foxlogin/foxlogin.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

// Contract 0.10 client calls, offline: a fake EU/TR pair of region hosts.

const _eu = 'http://eu.test';
const _tr = 'http://tr.test';

Map<String, dynamic> _user({String region = 'EU', String id = 'usr_eu_1'}) => {
      'id': id,
      'region': region,
      'email': 'a@b.com',
      'email_verified': true,
      'name': null,
      'country': region == 'TR' ? 'TR' : 'DE',
      'status': 'active',
      'labels': <String, String>{},
      'created_at': '2026-12-10T00:00:00Z',
      'last_sign_in_at': null,
    };

Map<String, dynamic> _session(
        {String region = 'EU', String sid = 'ses_1', int n = 1}) =>
    {
      'user': _user(region: region, id: 'usr_${region.toLowerCase()}_1'),
      'session_id': sid,
      'access_token': 'at$n',
      'refresh_token': 'rt$n',
      'token_type': 'Bearer',
      'expires_in': 600,
    };

final _appConfig = {
  'id': 'app_1',
  'name': 'Demo',
  'region': 'EU',
  'sign_in': {'password': true, 'email_code': true, 'magic_link': true},
  'sign_up': {'mode': 'invitation_only'},
  'password_reset': {'method': 'link'},
  'passkeys': {'enabled': true, 'rp_id': 'demo.example'},
  'providers': {
    'google': {'enabled': true},
    'microsoft': {'enabled': false},
    'github': {'enabled': true},
    'apple': {'enabled': false},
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

/// Routes "METHOD http://host/path" to a handler; `/v1/client/app` is
/// answered on every host. Unknown routes are a 404.
MockClient _regions(Map<String, _Route> routes, List<_Call> calls) {
  return MockClient((request) async {
    // No discovery document here: the built-in hosts and paths are used.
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
  return http.Response(jsonEncode(body), status);
}

http.Response _wrongRegion() => _json(409, {
      'error': {
        'code': 'wrong_region',
        'message': 'This belongs to another region.',
        'details': {'region': 'TR', 'host': 'https://tr.auth.foxlogin.app/'},
      }
    });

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

void main() {
  test('app config reads the 0.10 settings', () async {
    final fox = _client(_regions({}, []));
    final cfg = await fox.getAppConfig();
    expect(cfg.magicLinkSignIn, isTrue);
    expect(cfg.enabledProviders, ['google', 'github']);
    expect(cfg.signUpMode, 'invitation_only');
    expect(cfg.passwordResetMethod, 'link');
    expect(cfg.passkeysEnabled, isTrue);
    expect(cfg.passkeyRpId, 'demo.example');
  });

  test('sign-up in steps: region of the country, wrong_region, code, complete',
      () async {
    final calls = <_Call>[];
    final fox = _client(_regions({
      'POST $_eu/v1/client/sign_up/start': (_) => _wrongRegion(),
      'POST $_tr/v1/client/sign_up/start': (_) =>
          _json(200, {'status': 'verification_sent'}),
      'POST $_tr/v1/client/sign_up/code': (_) =>
          _json(200, {'status': 'code_valid'}),
      'POST $_tr/v1/client/sign_up/complete': (_) => _json(200, {
            'status': 'mfa_setup_required',
            'mfa_token': 'mfa_1',
            'factors': ['totp', 'sms'],
          }),
    }, calls));

    expect(
      () => fox.startSignUp(email: 'nope', country: 'DE'),
      throwsA(isA<FoxLoginException>()
          .having((e) => e.code, 'code', 'invalid_email')
          .having((e) => e.status, 'status', 0)),
    );
    expect(calls, isEmpty);

    // DE belongs to EU; the server answers wrong_region and names TR, whose
    // override wins over the host it sends.
    expect(await fox.startSignUp(email: 'a@b.com', country: 'DE'),
        'verification_sent');
    expect(calls.map((c) => c.key), [
      'POST $_eu/v1/client/sign_up/start',
      'POST $_tr/v1/client/sign_up/start',
    ]);
    expect(calls.last.body, {'email': 'a@b.com', 'country': 'DE'});

    expect(await fox.checkSignUpCode(email: 'a@b.com', code: '123456'),
        'code_valid');
    final result = await fox.completeSignUp(
        email: 'a@b.com',
        code: '123456',
        password: 'pw-long-enough',
        name: 'Ece',
        profile: {'username': 'ece'});
    expect(result, isA<MfaSetupRequired>());
    expect((result as MfaSetupRequired).factors, ['totp', 'sms']);
    expect(calls.last.key, 'POST $_tr/v1/client/sign_up/complete');
    expect(calls.last.body, {
      'email': 'a@b.com',
      'code': '123456',
      'password': 'pw-long-enough',
      'name': 'Ece',
      'profile': {'username': 'ece'},
    });
    expect(fox.user, isNull);

    expect(
      () => fox.completeSignUp(
          email: 'a@b.com', code: '1', password: 'p', profile: {'phone': '12'}),
      throwsA(isA<FoxLoginException>()
          .having((e) => e.code, 'code', 'invalid_field')),
    );
  });

  test('password reset by link goes to the region in the prt_ token', () async {
    final calls = <_Call>[];
    final fox = _client(_regions({
      'POST $_eu/v1/client/locate': (_) =>
          _json(200, {'region': 'EU', 'host': _eu}),
      'POST $_eu/v1/client/password_reset': (_) =>
          _json(200, {'status': 'link_sent'}),
      'POST $_tr/v1/client/password_reset/link/check': (_) =>
          _json(200, {'status': 'valid'}),
      'POST $_tr/v1/client/password_reset/link/confirm': (_) =>
          _json(200, _session(region: 'TR')),
    }, calls));

    expect(
        await fox.startPasswordReset(
            email: 'a@b.com', redirectUrl: 'https://app.example/reset'),
        'link_sent');
    expect(calls.last.body,
        {'email': 'a@b.com', 'redirect_url': 'https://app.example/reset'});

    expect(await fox.checkPasswordResetLink(token: 'prt_tr_abc'), 'valid');
    expect(calls.last.body, {'token': 'prt_tr_abc'});
    final result = await fox.confirmPasswordResetLink(
        token: 'prt_tr_abc', password: 'new-password');
    expect(result, isA<SignInSuccess>());
    expect(calls.last.key, 'POST $_tr/v1/client/password_reset/link/confirm');
    expect(
        calls.last.body, {'token': 'prt_tr_abc', 'password': 'new-password'});
    expect(fox.user?.region, 'TR');
  });

  test('step-up replaces the access token and keeps the refresh token',
      () async {
    final calls = <_Call>[];
    final fox = await _signedIn({
      'POST $_eu/v1/client/step_up': (_) => _json(200, {
            'session_id': 'ses_1',
            'access_token': 'at_fresh',
            'expires_in': 600,
            'auth_time': 1765400000,
            'amr': ['pwd', 'otp'],
            'mfa': true,
          }),
      'POST $_eu/v1/client/token': (_) =>
          _json(200, {..._session(n: 2)}..remove('user')),
    }, calls);

    expect(
      () => fox.stepUp(),
      throwsA(isA<FoxLoginException>()
          .having((e) => e.code, 'code', 'invalid_field')),
    );
    expect(
      () => fox.stepUp(password: 'pw', code: '123456'),
      throwsA(isA<FoxLoginException>()
          .having((e) => e.details['field'], 'field', 'code')),
    );

    final r = await fox.stepUp(code: '123456');
    expect(r.authTime, 1765400000);
    expect(r.amr, ['pwd', 'otp']);
    expect(r.mfa, isTrue);
    expect(calls.single.body, {'code': '123456'});
    expect(calls.single.headers['authorization'], 'Bearer at1');
    expect(calls.single.headers['x-fox-publishable-key'], 'pk_live_eu_x');
    expect(await fox.getToken(), 'at_fresh');

    // The refresh token did not change.
    calls.clear();
    await fox.refresh();
    expect(calls.single.body, {'refresh_token': 'rt1'});
  });

  test('password change: a factor or a passkey step-up, then the change',
      () async {
    final calls = <_Call>[];
    var changes = 0;
    final fox = await _signedIn({
      'POST $_eu/v1/client/password': (_) => ++changes == 1
          ? _json(403, {
              'error': {
                'code': 'reauthentication_required',
                'message': 'x',
                'details': {
                  'second_factor': true,
                  'factors': ['totp', 'passkey'],
                },
              },
            })
          : _json(200, {'sessions_revoked': 2}),
      'POST $_eu/v1/client/step_up': (_) => _json(200, {
            'access_token': 'at_code',
            'expires_in': 600,
            'auth_time': 1765400000,
            'amr': ['pwd', 'recovery', 'mfa'],
            'mfa': true,
          }),
      'POST $_eu/v1/client/step_up/passkey': (_) => _json(200, {
            'passkey_token': 'pkt_s',
            'options': {
              'publicKey': {'challenge': 'abc'}
            },
            'expires_in': 300,
          }),
      'POST $_eu/v1/client/step_up/passkey/verify': (_) => _json(200, {
            'access_token': 'at_passkey',
            'expires_in': 600,
            'auth_time': 1765400100,
            'amr': ['pwd', 'passkey', 'mfa'],
            'mfa': true,
          }),
    }, calls);

    await expectLater(
      fox.changePassword(currentPassword: 'pw', newPassword: 'new-pw-123'),
      throwsA(isA<FoxLoginException>()
          .having((e) => e.code, 'code', 'reauthentication_required')
          .having((e) => e.status, 'status', 403)),
    );

    final r = await fox.stepUp(code: 'abcd-efgh', factor: 'recovery_code');
    expect(r.amr, ['pwd', 'recovery', 'mfa']);
    expect(calls.last.body, {'code': 'abcd-efgh', 'factor': 'recovery_code'});
    expect(await fox.getToken(), 'at_code');

    final c = await fox.startPasskeyStepUp();
    expect(c.passkeyToken, 'pkt_s');
    final p = await fox.stepUpWithPasskey(
        passkeyToken: 'pkt_s',
        credential: {'id': 'cred', 'type': 'public-key'});
    expect(p.mfa, isTrue);
    expect(p.amr, ['pwd', 'passkey', 'mfa']);
    expect(calls.last.key, 'POST $_eu/v1/client/step_up/passkey/verify');
    expect(calls.last.headers['authorization'], 'Bearer at_code');
    expect(calls.last.body?['passkey_token'], 'pkt_s');
    expect(await fox.getToken(), 'at_passkey');

    expect(
        await fox.changePassword(
            currentPassword: 'pw', newPassword: 'new-pw-123'),
        2);
    expect(calls.last.headers['authorization'], 'Bearer at_passkey');
    expect(calls.last.body,
        {'current_password': 'pw', 'new_password': 'new-pw-123'});

    await fox.stepUp(password: 'pw', factor: 'sms');
    expect(calls.last.body, {'password': 'pw'});
  });

  test('step-up needs a signed-in user', () async {
    final fox = _client(_regions({}, []));
    expect(
      () => fox.stepUp(password: 'pw'),
      throwsA(isA<FoxLoginException>()
          .having((e) => e.code, 'code', 'signed_out')
          .having((e) => e.status, 'status', 401)),
    );
  });

  test('invitations: lookup at the fit_ region, accept follows wrong_region',
      () async {
    final calls = <_Call>[];
    final fox = _client(_regions({
      'POST $_tr/v1/client/invitations/lookup': (_) => _json(200, {
            'status': 'pending',
            'application': {'id': 'app_1', 'name': 'Demo'},
            'email': 'new@b.com',
            'country': 'TR',
            'name': 'Ece',
            'profile': {'username': 'ece'},
            'inviter_name': 'Ali',
            'labels': {
              'team': ['a', 'b'],
              'plan': 'pro'
            },
            'redirect_url': 'https://app.example/join',
            'expires_at': '2026-12-17T00:00:00Z',
            'password': {'allowed': true, 'required': false},
            'user_fields': {
              'fields': {
                'username': {'mode': 'required', 'editable': true}
              },
              'custom': []
            },
          }),
      'POST $_eu/v1/client/invitations/accept': (_) => _wrongRegion(),
      'POST $_tr/v1/client/invitations/accept': (_) =>
          _json(200, _session(region: 'TR')),
    }, calls));

    final info = await fox.lookupInvitation(token: 'fit_tr_abc');
    expect(info.applicationName, 'Demo');
    expect(info.email, 'new@b.com');
    expect(info.inviterName, 'Ali');
    expect(info.labels['team'], ['a', 'b']);
    expect(info.labels['plan'], 'pro');
    expect(info.passwordAllowed, isTrue);
    expect(info.passwordRequired, isFalse);
    expect(info.fields['username']?.mode, 'required');

    // A token without a region prefix starts at the entry host.
    final result = await fox.acceptInvitation(
        token: 'fit_abc', password: 'pw-long-enough', name: 'Ece');
    expect(result, isA<SignInSuccess>());
    expect(calls.map((c) => c.key).skip(1), [
      'POST $_eu/v1/client/invitations/accept',
      'POST $_tr/v1/client/invitations/accept',
    ]);
    expect(calls.last.body,
        {'token': 'fit_abc', 'password': 'pw-long-enough', 'name': 'Ece'});
  });

  test('social providers and the redirect handler', () async {
    final calls = <_Call>[];
    final fox = _client(_regions({
      'POST $_tr/v1/client/sign_in/magic_link/verify': (_) =>
          _json(200, _session(region: 'TR')),
      'POST $_tr/v1/client/oauth/token': (_) =>
          _json(200, {'status': 'mfa_required', 'mfa_token': 'mfa_2'}),
    }, calls));

    final url = Uri.parse(fox.oauthSignInUrl(
        provider: 'github', redirectUri: 'myapp://auth', state: 's1'));
    expect(url.path, '/v1/oauth/github/start');
    expect(url.queryParameters['state'], 's1');
    expect(url.queryParameters['publishable_key'], 'pk_live_eu_x');
    expect(Uri.parse(fox.googleSignInUrl(redirectUri: 'myapp://auth')).path,
        '/v1/oauth/google/start');
    expect(
      () => fox.oauthSignInUrl(provider: 'facebook', redirectUri: 'x'),
      throwsA(isA<FoxLoginException>()
          .having((e) => e.code, 'code', 'invalid_provider')
          .having((e) => e.status, 'status', 0)
          .having((e) => e.details['field'], 'field', 'provider')),
    );

    // A sign-in link carries no state, so expectedState is not checked.
    final magic = await fox.handleRedirect(
        Uri.parse('myapp://auth?fox_magic=mlt_1&fox_region=tr'),
        expectedState: 'whatever');
    expect(magic, isA<RedirectCompleted>());
    expect((magic as RedirectCompleted).result, isA<SignInSuccess>());
    expect(calls.last.body, {'token': 'mlt_1'});

    final code = await fox.handleRedirect(
        Uri.parse('myapp://auth?fox_code=c1&fox_region=tr&state=s1'),
        expectedState: 's1');
    expect((code as RedirectCompleted).result, isA<MfaRequired>());
    expect(calls.last.key, 'POST $_tr/v1/client/oauth/token');

    final profile = await fox.handleRedirect(
        Uri.parse(
            'myapp://auth?fox_status=profile_required&fox_ticket=t1&fox_fields=username,phone&state=s1'),
        expectedState: 's1');
    expect(profile, isA<RedirectProfileRequired>());
    expect((profile as RedirectProfileRequired).fields, ['username', 'phone']);
    expect(profile.country, isNull);

    final country = await fox.handleRedirect(
        Uri.parse(
            'myapp://auth?fox_status=country_required&fox_ticket=t2&state=s1'),
        expectedState: 's1');
    expect((country as RedirectCountryRequired).ticket, 't2');

    expect(await fox.handleRedirect(Uri.parse('myapp://auth?x=1')), isNull);

    await expectLater(
      fox.handleRedirect(Uri.parse('myapp://auth?fox_error=access_denied')),
      throwsA(isA<FoxLoginException>()
          .having((e) => e.code, 'code', 'access_denied')
          .having((e) => e.message, 'message',
              'The sign-in did not finish (access_denied).')
          .having((e) => e.retryable, 'retryable', isFalse)),
    );
    await expectLater(
      fox.handleRedirect(Uri.parse('myapp://auth?fox_error=server_error')),
      throwsA(isA<FoxLoginException>()
          .having((e) => e.retryable, 'retryable', isTrue)),
    );
    await expectLater(
      fox.handleRedirect(Uri.parse('myapp://auth?fox_code=c&state=other'),
          expectedState: 's1'),
      throwsA(isA<FoxLoginException>()
          .having((e) => e.code, 'code', 'invalid_state')),
    );
  });

  test('magic link: send at the email region, verify at the entry host',
      () async {
    final calls = <_Call>[];
    final fox = _client(_regions({
      'POST $_eu/v1/client/locate': (_) =>
          _json(200, {'region': 'TR', 'host': _tr}),
      'POST $_tr/v1/client/sign_in/magic_link': (_) =>
          _json(200, {'status': 'link_sent'}),
      'POST $_eu/v1/client/sign_in/magic_link/verify': (_) =>
          _json(200, _session()),
    }, calls));
    expect(
        await fox.sendMagicLink(email: 'a@b.com', redirectUri: 'myapp://auth'),
        'link_sent');
    final sent = calls.last.body!;
    final challenge = sent.remove('code_challenge') as String;
    expect(sent, {'email': 'a@b.com', 'redirect_uri': 'myapp://auth'});
    expect(await fox.signInWithMagicLink(token: 'mlt_2'), isA<SignInSuccess>());
    final verified = calls.last.body!;
    expect(verified['token'], 'mlt_2');
    expect(
        base64Url
            .encode(
                sha256.convert(ascii.encode(verified['code_verifier'])).bytes)
            .replaceAll('=', ''),
        challenge);
  });

  test('SMS two-factor: sign-in factor, setup during sign-in, manage',
      () async {
    final calls = <_Call>[];
    final fox = _client(_regions({
      'POST $_eu/v1/client/locate': (_) =>
          _json(200, {'region': 'TR', 'host': _tr}),
      'POST $_tr/v1/client/sign_in': (c) => c.body!['password'] == 'setup'
          ? _json(200, {
              'status': 'mfa_setup_required',
              'mfa_token': 'mfa_s',
              'factors': ['totp', 'sms']
            })
          : _json(200, {
              'status': 'mfa_required',
              'mfa_token': 'mfa_r',
              'factors': ['totp', 'sms', 'passkey']
            }),
      'POST $_tr/v1/client/sign_in/mfa/sms': (_) =>
          _json(200, {'status': 'code_sent'}),
      'POST $_tr/v1/client/sign_in/mfa': (_) =>
          _json(200, _session(region: 'TR')),
      'POST $_tr/v1/client/mfa/sms/setup': (_) =>
          _json(200, {'status': 'code_sent'}),
      'POST $_tr/v1/client/mfa/sms/enable': (c) => _json(200, {
            'factor': 'sms',
            'phone': '+905321234567',
            if (c.body!.containsKey('mfa_token')) ..._session(region: 'TR'),
          }),
      'POST $_tr/v1/client/mfa/sms/send': (_) =>
          _json(200, {'status': 'code_sent'}),
      'POST $_tr/v1/client/mfa/sms/remove': (_) => _json(204, null),
    }, calls));

    final first = await fox.signIn(email: 'a@b.com', password: 'pw');
    expect((first as MfaRequired).factors, ['totp', 'sms', 'passkey']);
    expect(await fox.sendMfaSmsCode(mfaToken: 'mfa_r'), 'code_sent');
    expect(calls.last.body, {'mfa_token': 'mfa_r'});
    final user =
        await fox.verifyMfa(mfaToken: 'mfa_r', code: '123456', factor: 'sms');
    expect(user.region, 'TR');
    expect(calls.last.body,
        {'mfa_token': 'mfa_r', 'code': '123456', 'factor': 'sms'});
    await fox.signOut();

    final second = await fox.signIn(email: 'a@b.com', password: 'setup');
    expect(second, isA<MfaSetupRequired>());
    expect(
      () => fox.setupSmsMfa(phone: '12', mfaToken: 'mfa_s'),
      throwsA(isA<FoxLoginException>()
          .having((e) => e.code, 'code', 'invalid_field')),
    );
    expect(await fox.setupSmsMfa(phone: '+90 532 123 45 67', mfaToken: 'mfa_s'),
        'code_sent');
    expect(calls.last.body, {'phone': '+905321234567', 'mfa_token': 'mfa_s'});
    final enabled = await fox.enableSmsMfa(code: '654321', mfaToken: 'mfa_s');
    expect(enabled.phone, '+905321234567');
    expect(enabled.user?.region, 'TR');
    expect(await fox.getToken(), 'at1');

    calls.clear();
    expect(await fox.sendSmsMfaCode(), 'code_sent');
    await fox.removeSmsMfa(code: '111111');
    expect(calls.map((c) => c.key), [
      'POST $_tr/v1/client/mfa/sms/send',
      'POST $_tr/v1/client/mfa/sms/remove',
    ]);
    expect(calls.last.headers['authorization'], 'Bearer at1');
    expect(calls.last.body, {'code': '111111'});
  });

  test('passkeys: register, list, rename, delete, sign in, second factor',
      () async {
    final calls = <_Call>[];
    final challenge = {
      'passkey_token': 'pkt_1',
      'options': {
        'publicKey': {'challenge': 'abc', 'rpId': 'demo.example'}
      },
      'expires_in': 300,
    };
    final passkey = {
      'id': 'pk_1',
      'name': 'Phone',
      'backed_up': true,
      'created_at': '2026-12-10T00:00:00Z',
      'last_used_at': null,
    };
    final fox = await _signedIn({
      'POST $_eu/v1/client/passkeys/register/start': (_) =>
          _json(200, challenge),
      'POST $_eu/v1/client/passkeys/register/finish': (_) =>
          _json(200, passkey),
      'GET $_eu/v1/client/passkeys': (_) => _json(200, {
            'data': [passkey]
          }),
      'PATCH $_eu/v1/client/passkeys/pk%2F1': (_) =>
          _json(200, {...passkey, 'name': 'Laptop'}),
      'DELETE $_eu/v1/client/passkeys/pk_1': (_) => _json(204, null),
      'POST $_eu/v1/client/sign_in/passkey': (_) => _json(200, challenge),
      'POST $_eu/v1/client/sign_in/passkey/verify': (_) =>
          _json(200, {'status': 'mfa_required', 'mfa_token': 'mfa_p'}),
      'POST $_eu/v1/client/sign_in/mfa/passkey': (_) => _json(200, challenge),
      'POST $_eu/v1/client/sign_in/mfa/passkey/verify': (_) =>
          _json(200, _session(n: 3)),
    }, calls);

    final start = await fox.startPasskeyRegistration();
    expect(start.passkeyToken, 'pkt_1');
    expect(start.options['publicKey']['rpId'], 'demo.example');
    expect(start.expiresIn, 300);
    expect(calls.last.rawBody, isEmpty);
    expect(calls.last.headers['authorization'], 'Bearer at1');

    final credential = {
      'id': 'cred',
      'type': 'public-key',
      'response': {'clientDataJSON': 'x'}
    };
    final saved = await fox.finishPasskeyRegistration(
        passkeyToken: 'pkt_1', credential: credential, name: 'Phone');
    expect(saved.backedUp, isTrue);
    expect(calls.last.body,
        {'passkey_token': 'pkt_1', 'credential': credential, 'name': 'Phone'});

    final list = await fox.listPasskeys();
    expect(list.single.id, 'pk_1');
    expect(
        (await fox.renamePasskey(id: 'pk/1', name: 'Laptop')).name, 'Laptop');
    expect(calls.last.body, {'name': 'Laptop'});
    await fox.deletePasskey(id: 'pk_1');
    expect(calls.last.method, 'DELETE');

    await fox.signOut();
    calls.clear();
    final signInChallenge = await fox.startPasskeySignIn();
    expect(signInChallenge.passkeyToken, 'pkt_1');
    expect(calls.last.rawBody, isEmpty);
    expect(calls.last.headers['x-fox-publishable-key'], 'pk_live_eu_x');
    expect(calls.last.headers.containsKey('authorization'), isFalse);
    final step = await fox.finishPasskeySignIn(
        passkeyToken: 'pkt_1', credential: credential);
    expect(step, isA<MfaRequired>());

    await fox.startPasskeyMfa(mfaToken: 'mfa_p');
    expect(calls.last.body, {'mfa_token': 'mfa_p'});
    final user = await fox.finishPasskeyMfa(
        mfaToken: 'mfa_p', passkeyToken: 'pkt_1', credential: credential);
    expect(user.id, 'usr_eu_1');
    expect(await fox.getToken(), 'at3');
  });

  test('hosted pages: PKCE, URL, state check, exchange, sign-out URL',
      () async {
    final pkce = FoxLoginClient.createPkce();
    expect(pkce.verifier, matches(RegExp(r'^[A-Za-z0-9_-]{43}$')));
    expect(
        pkce.challenge,
        base64Url
            .encode(sha256.convert(ascii.encode(pkce.verifier)).bytes)
            .replaceAll('=', ''));
    expect(FoxLoginClient.createPkce().verifier, isNot(pkce.verifier));

    final calls = <_Call>[];
    final fox = _client(_regions({
      'POST $_tr/v1/client/hosted/token': (_) =>
          _json(200, _session(region: 'TR', sid: 'ses_tr_9')),
    }, calls));

    final url = Uri.parse(fox.hostedSignInUrl(
        redirectUri: 'myapp://auth',
        state: 'st',
        codeChallenge: pkce.challenge,
        page: 'sign-up',
        locale: 'tr'));
    expect(url.toString(), startsWith('$_eu/hosted/sign-up?'));
    expect(url.queryParameters, {
      'publishable_key': 'pk_live_eu_x',
      'redirect_uri': 'myapp://auth',
      'state': 'st',
      'code_challenge': pkce.challenge,
      'code_challenge_method': 'S256',
      'locale': 'tr',
    });
    expect(
      () => fox.hostedSignInUrl(
          redirectUri: 'x', state: 's', codeChallenge: 'c', page: 'admin'),
      throwsA(isA<FoxLoginException>()
          .having((e) => e.details['field'], 'field', 'page')),
    );
    expect(
      () =>
          fox.hostedSignInUrl(redirectUri: 'x', state: '', codeChallenge: 'c'),
      throwsA(isA<FoxLoginException>()
          .having((e) => e.code, 'code', 'invalid_state')),
    );

    expect(await fox.hostedSignOutUrl(redirectUri: 'myapp://out'), isNull);
    expect(
        await fox.handleHostedRedirect(Uri.parse('myapp://auth?state=st'),
            state: 'st', codeVerifier: pkce.verifier, redirectUri: 'x'),
        isNull);
    await expectLater(
      fox.handleHostedRedirect(
          Uri.parse('myapp://auth?code=c1&state=other&fox_region=tr'),
          state: 'st',
          codeVerifier: pkce.verifier,
          redirectUri: 'myapp://auth'),
      throwsA(isA<FoxLoginException>()
          .having((e) => e.code, 'code', 'invalid_state')),
    );
    expect(calls, isEmpty);

    final result = await fox.handleHostedRedirect(
        Uri.parse('myapp://auth?code=c1&state=st&fox_region=tr'),
        state: 'st',
        codeVerifier: pkce.verifier,
        redirectUri: 'myapp://auth');
    expect(result, isA<SignInSuccess>());
    expect(calls.single.body, {
      'code': 'c1',
      'code_verifier': pkce.verifier,
      'redirect_uri': 'myapp://auth',
    });

    final out = Uri.parse(
        (await fox.hostedSignOutUrl(redirectUri: 'myapp://out', state: 's2'))!);
    expect(out.toString(), startsWith('$_tr/hosted/sign-out?'));
    expect(out.queryParameters['session_id'], 'ses_tr_9');
    expect(out.queryParameters['state'], 's2');
  });

  test('the session id survives a restart', () async {
    final storage = MemorySessionStorage();
    final routes = {
      'POST $_eu/v1/client/locate': (_Call _) =>
          _json(200, {'region': 'EU', 'host': _eu}),
      'POST $_eu/v1/client/sign_in': (_Call _) =>
          _json(200, _session(sid: 'ses_keep')),
    };
    final first = FoxLoginClient(
        publishableKey: 'pk_live_eu_x',
        baseUrl: _eu,
        regionHosts: {'EU': _eu, 'TR': _tr},
        storage: storage,
        httpClient: _regions(routes, []));
    await first.signIn(email: 'a@b.com', password: 'pw');

    final second = FoxLoginClient(
        publishableKey: 'pk_live_eu_x',
        baseUrl: _eu,
        regionHosts: {'EU': _eu, 'TR': _tr},
        storage: storage,
        httpClient: _regions(routes, []));
    final url = await second.hostedSignOutUrl(redirectUri: 'myapp://out');
    expect(Uri.parse(url!).queryParameters['session_id'], 'ses_keep');
  });
}
