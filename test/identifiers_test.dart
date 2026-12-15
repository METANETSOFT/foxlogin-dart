import 'dart:convert';

import 'package:foxlogin/foxlogin.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

// Flexible sign-in identifiers, offline: nullable email, phone / username
// identifiers, sign-up with any identifier, guests, the requirements
// outcome and its token, identifier changes, error codes.

const _eu = 'http://eu.test';
const _tr = 'http://tr.test';

Map<String, dynamic> _app({String? callingCode, bool guest = false}) => {
      'id': 'app_1',
      'name': 'Demo',
      'region': 'EU',
      'sign_in': {'password': true, 'sms': true, 'username': true},
      'providers': {},
      'user_fields': {
        'fields': {
          'email': {'mode': 'optional', 'editable': true},
          'phone': {'mode': 'on', 'editable': true},
        },
        'custom': [
          {
            'key': 'team',
            'label': 'Team',
            'type': 'text',
            'mode': 'off',
            'off_since': '2026-11-01T00:00:00Z',
          }
        ],
      },
      'identifiers': {
        'email': 'optional',
        'phone': 'optional',
        'username': 'required',
        'guest': guest,
        'default_calling_code': callingCode,
      },
      'country_restriction': {'mode': 'all', 'countries': []},
      'regions': {
        'hosts': {'EU': _eu, 'TR': _tr},
        'countries': {'TR': 'TR'},
        'default': 'EU',
      },
    };

Map<String, dynamic> _user({String region = 'EU'}) => {
      'id': 'usr_1',
      'region': region,
      'email': null,
      'email_verified': false,
      'phone': '+905321234567',
      'phone_verified': true,
      'username': 'ada',
      'identifiers': [
        {
          'id': 'idn_1',
          'kind': 'phone',
          'value': '+905321234567',
          'verified': true,
          'verified_at': '2026-12-13T00:00:00Z',
          'primary': true,
          'state': 'active',
          'source': 'user',
          'created_at': '2026-12-13T00:00:00Z',
        },
        {
          'id': 'idn_2',
          'kind': 'username',
          'value': 'ada',
          'verified': true,
          'verified_at': '2026-12-13T00:00:00Z',
          'primary': true,
          'state': 'active',
          'source': 'guest',
          'created_at': '2026-12-13T00:00:00Z',
        },
      ],
      'name': null,
      'country': 'TR',
      'status': 'active',
      'labels': <String, String>{},
      'created_at': '2026-12-13T00:00:00Z',
      'last_sign_in_at': null,
    };

Map<String, dynamic> _session({String access = 'at1'}) => {
      'user': _user(),
      'session_id': 'ses_1',
      'access_token': access,
      'refresh_token': 'rt1',
      'token_type': 'Bearer',
      'expires_in': 600,
    };

Map<String, dynamic> _requirements() => {
      ..._session(access: 'req_tok'),
      'status': 'requirements',
      'requirements': ['data_required', 'verification_required'],
      'details': {
        'fields': ['team'],
        'identifiers': ['email'],
        'verify': [],
      },
      'requirements_token': 'req_tok',
    };

class _Call {
  final String method;
  final String host;
  final String path;
  final Map<String, dynamic>? body;
  final String? auth;
  _Call(this.method, this.host, this.path, this.body, this.auth);
}

http.Response _json(int status, Object? body) =>
    http.Response(jsonEncode(body), status);

typedef _Handler = http.Response? Function(_Call call);

FoxLoginClient _client(List<_Call> calls,
    {_Handler? handler, String? callingCode, String locateRegion = 'EU'}) {
  final mock = MockClient((req) async {
    if (req.url.path == '/.well-known/foxlogin-configuration') {
      return http.Response('', 404);
    }
    if (req.url.path == '/v1/client/app') {
      return _json(200, _app(callingCode: callingCode));
    }
    final call = _Call(
      req.method,
      '${req.url.scheme}://${req.url.host}',
      req.url.path,
      req.body.isEmpty ? null : jsonDecode(req.body) as Map<String, dynamic>,
      req.headers['authorization'],
    );
    calls.add(call);
    final answered = handler?.call(call);
    if (answered != null) return answered;
    if (call.path == '/v1/client/locate') {
      return _json(200, {
        'region': locateRegion,
        'host': locateRegion == 'TR' ? _tr : _eu,
      });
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
  group('models', () {
    test('user without an email, with phone, username and identifiers', () {
      final u = FoxUser.fromJson(_user());
      expect(u.email, isNull);
      expect(u.emailVerified, isFalse);
      expect(u.phone, '+905321234567');
      expect(u.phoneVerified, isTrue);
      expect(u.username, 'ada');
      expect(u.identifiers, hasLength(2));
      expect(u.identifiers.first.kind, 'phone');
      expect(u.identifiers.first.primary, isTrue);
      expect(u.identifiers.last.source, 'guest');
      expect(u.frozen, isFalse);
      final again = FoxUser.fromJson(
          jsonDecode(jsonEncode(u.toJson())) as Map<String, dynamic>);
      expect(again.identifiers.map((i) => i.value), ['+905321234567', 'ada']);
    });

    test('older user objects still read', () {
      final u = FoxUser.fromJson({
        'id': 'usr_1',
        'region': 'EU',
        'email': 'a@b.co',
        'email_verified': true,
        'country': 'DE',
        'status': 'active',
        'created_at': 'x',
      });
      expect(u.email, 'a@b.co');
      expect(u.phone, isNull);
      expect(u.identifiers, isEmpty);
    });

    test('management user: frozen and identifier_change', () {
      final u = FoxUser.fromJson({
        ..._user(),
        'frozen': true,
        'identifier_change': {'kind': 'email', 'expires_at': 'x'},
      });
      expect(u.frozen, isTrue);
      expect(u.identifierChange?['kind'], 'email');
    });

    test('app config: identifiers, `on` = optional, email field, off_since',
        () {
      final c = FoxAppConfig.fromJson(_app(callingCode: '90', guest: true));
      expect(c.identifiers?.email, 'optional');
      expect(c.identifiers?.username, 'required');
      expect(c.identifiers?.guest, isTrue);
      expect(c.identifiers?.defaultCallingCode, '90');
      expect(c.fieldMode('email'), 'optional');
      expect(c.fieldMode('phone'), 'optional');
      expect(c.customFields.single.offSince, '2026-11-01T00:00:00Z');
      expect(c.smsSignIn, isTrue);
      expect(FoxAppConfig.fromJson({'id': 'a'}).identifiers, isNull);
    });

    test('classifyIdentifier follows the server sign-in box rule', () {
      expect(classifyIdentifier(' ada@example.com '),
          const FoxIdentifierKind('email', 'ada@example.com'));
      expect(classifyIdentifier('+90 (532) 123-45.67'),
          const FoxIdentifierKind('phone', '+905321234567'));
      expect(classifyIdentifier('05321234567', defaultCallingCode: '90'),
          const FoxIdentifierKind('phone', '+905321234567'));
      expect(classifyIdentifier('0049301234567', defaultCallingCode: '90'),
          const FoxIdentifierKind('phone', '+49301234567'));
      expect(classifyIdentifier('05321234567'),
          const FoxIdentifierKind('username', '05321234567'),
          reason: 'no calling code: numeric usernames stay usernames');
      expect(classifyIdentifier('12345', defaultCallingCode: '90'),
          const FoxIdentifierKind('username', '12345'));
      expect(classifyIdentifier('ada'),
          const FoxIdentifierKind('username', 'ada'));
    });

    test('requirements outcome parses', () {
      final r = RequirementsRequired.fromJson(_requirements());
      expect(r.requirementsToken, 'req_tok');
      expect(r.dataRequired, isTrue);
      expect(r.verificationRequired, isTrue);
      expect(r.mfaSetupRequired, isFalse);
      expect(r.missingFields, ['team']);
      expect(r.missingIdentifiers, ['email']);
      expect(r.user?.username, 'ada');
    });

    test('error code constants', () {
      expect(FoxErrorCodes.strongFactorRequired, 'strong_factor_required');
      expect(FoxErrorCodes.linkStale, 'link_stale');
      expect(FoxErrorCodes.identifiersFrozen, 'identifiers_frozen');
      expect(FoxErrorCodes.labelsNotAllowed, 'labels_not_allowed');
      expect(FoxErrorCodes.guestDisabled, 'guest_disabled');
      expect(
          FoxErrorCodes.identifierChangeRequired, 'identifier_change_required');
      expect(FoxErrorCodes.identifierChange2faRequired,
          'identifier_change_2fa_required');
      expect(
          FoxErrorCodes.customFieldNotDeletable, 'custom_field_not_deletable');
    });
  });

  group('sign-in', () {
    test('a phone identifier is located by phone (default calling code)',
        () async {
      final calls = <_Call>[];
      final fox = _client(calls,
          callingCode: '90',
          locateRegion: 'TR',
          handler: (c) =>
              c.path == '/v1/client/sign_in' ? _json(200, _session()) : null);
      final r = await fox.signIn(identifier: '0532 123 45 67', password: 'pw');
      expect(r, isA<SignInSuccess>());
      expect(calls.first.path, '/v1/client/locate');
      expect(calls.first.body, {'phone': '+905321234567'});
      expect(calls.last.host, _tr);
      expect(
          calls.last.body, {'identifier': '0532 123 45 67', 'password': 'pw'});
      expect(fox.user?.email, isNull);
    });

    test('requirements: nothing stored, token used for profile and complete',
        () async {
      final calls = <_Call>[];
      var completed = false;
      final fox = _client(calls, handler: (c) {
        switch (c.path) {
          case '/v1/client/sign_in':
            return _json(200, _requirements());
          case '/v1/client/profile':
            return _json(200, _user());
          case '/v1/client/requirements/complete':
            if (!completed) {
              completed = true;
              return _json(403, {
                'error': {
                  'code': 'requirements_pending',
                  'message': 'still',
                  'details': {
                    'requirements': ['verification_required'],
                    'details': {
                      'identifiers': ['email']
                    },
                  },
                }
              });
            }
            return _json(200, _session(access: 'full'));
        }
        return null;
      });
      final r = await fox.signIn(identifier: 'ada', password: 'pw');
      expect(r, isA<RequirementsRequired>());
      expect(fox.user, isNull, reason: 'a restricted sign-in is not stored');
      expect(fox.state, isA<SignedOut>());
      expect(await fox.getToken(), isNull);
      expect(fox.pendingRequirements?.requirementsToken, 'req_tok');

      await fox.updateProfile(profile: {'team': 'a'});
      final patch = calls.last;
      expect(patch.method, 'PATCH');
      expect(patch.auth, 'Bearer req_tok');

      final again = await fox.completeRequirements();
      expect(again, isA<RequirementsRequired>());
      expect((again as RequirementsRequired).requirements,
          ['verification_required']);
      expect(calls.last.auth, 'Bearer req_tok');

      final done = await fox.completeRequirements();
      expect(done, isA<SignInSuccess>());
      expect(await fox.getToken(), 'full');
      expect(fox.pendingRequirements, isNull);
    });

    test('sendSignInCode(identifier) and verifySignInCode', () async {
      final calls = <_Call>[];
      final fox = _client(calls, handler: (c) {
        if (c.path == '/v1/client/sign_in/code') {
          return _json(202, {'status': 'code_sent'});
        }
        if (c.path == '/v1/client/sign_in/code/verify') {
          return _json(200, _session());
        }
        return null;
      });
      await fox.sendSignInCode(identifier: '+905321234567');
      expect(calls.last.path, '/v1/client/sign_in/code');
      expect(calls.last.body, {'identifier': '+905321234567'});
      final r =
          await fox.verifySignInCode(identifier: '+905321234567', code: '1');
      expect(r, isA<SignInSuccess>());
      expect(calls.last.body, {'identifier': '+905321234567', 'code': '1'});
    });

    test('password reset by identifier', () async {
      final calls = <_Call>[];
      final fox = _client(calls,
          handler: (c) => c.path == '/v1/client/password_reset'
              ? _json(202, {'status': 'code_sent'})
              : null);
      expect(await fox.startPasswordReset(identifier: '+905321234567'),
          'code_sent');
      expect(calls.last.body, {'identifier': '+905321234567'});
    });

    test('locate(identifier:)', () async {
      final calls = <_Call>[];
      final fox = _client(calls, locateRegion: 'TR');
      final where = await fox.locate(identifier: 'ada');
      expect(where.region, 'TR');
      expect(calls.last.body, {'identifier': 'ada'});
    });
  });

  group('sign-up', () {
    test('phone sign-up answers verification_sent on the phone channel',
        () async {
      final calls = <_Call>[];
      final fox = _client(calls, handler: (c) {
        if (c.path == '/v1/client/sign_up') {
          return _json(
              202, {'status': 'verification_sent', 'channel': 'phone'});
        }
        if (c.path == '/v1/client/sign_up/verify') {
          return _json(200, _session());
        }
        return null;
      });
      final r = await fox.signUp(
          phone: '+90 532 123 45 67', password: 'pw', country: 'TR');
      expect(r.verificationSent, isTrue);
      expect(r.channel, 'phone');
      expect(calls.last.host, _tr);
      expect(calls.last.body,
          {'phone': '+905321234567', 'password': 'pw', 'country': 'TR'});
      final v = await fox.verifySignUp(phone: '+905321234567', code: '123456');
      expect(v, isA<SignInSuccess>());
      expect(calls.last.host, _tr, reason: 'the code is checked where sent');
      expect(calls.last.body, {'phone': '+905321234567', 'code': '123456'});
    });

    test('username-only sign-up signs in at once', () async {
      final calls = <_Call>[];
      final fox = _client(calls,
          handler: (c) =>
              c.path == '/v1/client/sign_up' ? _json(200, _session()) : null);
      final r =
          await fox.signUp(username: 'ada', password: 'pw', country: 'DE');
      expect(r.verificationSent, isFalse);
      expect(r.result, isA<SignInSuccess>());
      expect(fox.user?.username, 'ada');
      expect(calls.last.body!.containsKey('labels'), isFalse);
    });

    test('no identifier / a bad phone fail before sending', () async {
      final calls = <_Call>[];
      final fox = _client(calls);
      await expectLater(
          fox.signUp(country: 'DE', password: 'pw'),
          throwsA(isA<FoxLoginException>()
              .having((e) => e.code, 'code', 'missing_identifier')));
      await expectLater(
          fox.signUp(phone: '12', country: 'DE'),
          throwsA(isA<FoxLoginException>()
              .having((e) => e.code, 'code', 'invalid_phone')));
      expect(calls, isEmpty);
    });

    test('guest sign-up, and guest_disabled', () async {
      final calls = <_Call>[];
      var allowed = false;
      final fox = _client(calls, handler: (c) {
        if (c.path != '/v1/client/sign_up/guest') return null;
        if (!allowed) {
          return _json(403, {
            'error': {'code': 'guest_disabled', 'message': 'no guests'}
          });
        }
        return _json(200, _session());
      });
      await expectLater(
          fox.signUpAsGuest(country: 'DE'),
          throwsA(isA<FoxLoginException>()
              .having((e) => e.code, 'code', FoxErrorCodes.guestDisabled)
              .having((e) => e.status, 'status', 403)));
      allowed = true;
      expect(await fox.signUpAsGuest(country: 'DE'), isA<SignInSuccess>());
      expect(calls.last.body, {'country': 'DE'});
    });

    test('complete a username-only sign-up in steps', () async {
      final calls = <_Call>[];
      final fox = _client(calls,
          handler: (c) => c.path == '/v1/client/sign_up/complete'
              ? _json(200, _session())
              : null);
      final r = await fox.completeSignUp(
          username: 'ada', password: 'pw', country: 'DE');
      expect(r, isA<SignInSuccess>());
      expect(calls.last.body,
          {'password': 'pw', 'username': 'ada', 'country': 'DE'});
    });
  });

  group('identifier changes', () {
    Future<FoxLoginClient> signedIn(List<_Call> calls, _Handler handler) async {
      final fox = _client(calls,
          handler: (c) => c.path == '/v1/client/sign_in'
              ? _json(200, _session())
              : handler(c));
      await fox.signIn(identifier: 'ada', password: 'pw');
      return fox;
    }

    test('list, change flow, primary, cancel', () async {
      final calls = <_Call>[];
      final change = {
        'change': {
          'id': 'chg_1',
          'action': 'change',
          'kind': 'phone',
          'steps': [
            {'step': 'factor', 'done': false},
            {'step': 'new_code', 'done': false},
          ],
          'factors': ['totp', 'passkey'],
          'expires_at': '2026-12-13T01:00:00Z',
        }
      };
      final fox = await signedIn(calls, (c) {
        switch (c.path) {
          case '/v1/client/identifiers':
            return _json(200, {
              'identifiers': _user()['identifiers'],
              'factors': {'totp': true, 'passkey': false},
              'frozen': false,
            });
          case '/v1/client/identifiers/changes':
            return _json(201, change);
          case '/v1/client/identifiers/changes/chg_1/factor':
            return _json(200, change);
          case '/v1/client/identifiers/changes/chg_1/confirm':
            return _json(200, {
              'user': _user(),
              'identifiers': _user()['identifiers'],
            });
          case '/v1/client/identifiers/idn_1/primary':
            return _json(200, {'identifiers': _user()['identifiers']});
          case '/v1/client/identifiers/changes/chg_1':
            return http.Response('', 204);
        }
        return null;
      });
      final list = await fox.listIdentifiers();
      expect(list.identifiers, hasLength(2));
      expect(list.factors['totp'], isTrue);
      expect(calls.last.auth, 'Bearer at1');

      final ch = await fox.startIdentifierChange(
          action: 'change',
          kind: 'phone',
          identifierId: 'idn_1',
          value: '+905559998877');
      expect(ch.id, 'chg_1');
      expect(ch.pendingSteps, ['factor', 'new_code']);
      expect(calls.last.body, {
        'action': 'change',
        'kind': 'phone',
        'identifier_id': 'idn_1',
        'value': '+905559998877',
      });
      await fox.submitFactor('chg_1', totp: '222222');
      expect(calls.last.body, {'totp': '222222'});
      final done = await fox.confirmIdentifierChange('chg_1', code: '333333');
      expect(done.user?.phone, '+905321234567');
      await fox.makeIdentifierPrimary('idn_1');
      expect(calls.last.path, '/v1/client/identifiers/idn_1/primary');
      await fox.cancelIdentifierChange('chg_1');
      expect(calls.last.method, 'DELETE');
    });

    test('strong_factor_required surfaces with its factors', () async {
      final calls = <_Call>[];
      final fox = await signedIn(
          calls,
          (c) => c.path == '/v1/client/identifiers/changes'
              ? _json(403, {
                  'error': {
                    'code': 'strong_factor_required',
                    'message': 'enable an authenticator app or a passkey first',
                    'details': {
                      'factors': ['totp', 'passkey', 'recovery_codes']
                    },
                  }
                })
              : null);
      await expectLater(
          fox.startIdentifierChange(
              action: 'add', kind: 'email', value: 'x@y.z'),
          throwsA(isA<FoxLoginException>()
              .having((e) => e.code, 'code', FoxErrorCodes.strongFactorRequired)
              .having((e) => e.details['factors'], 'factors',
                  ['totp', 'passkey', 'recovery_codes'])));
    });

    test('updateProfile identifier change: 409 identifier_change_2fa_required',
        () async {
      final calls = <_Call>[];
      final fox = await signedIn(
          calls,
          (c) => c.path == '/v1/client/profile' && c.method == 'PATCH'
              ? _json(409, {
                  'error': {
                    'code': 'identifier_change_2fa_required',
                    'message': 'change the phone with a strong factor',
                    'details': {
                      'field': 'phone',
                      'factors': ['totp'],
                      'steps': ['factor', 'new_code'],
                    },
                  }
                })
              : null);
      await expectLater(
          fox.updateProfile(profile: {'phone': '+905559998877'}),
          throwsA(isA<FoxLoginException>()
              .having((e) => e.status, 'status', 409)
              .having((e) => e.code, 'code',
                  FoxErrorCodes.identifierChange2faRequired)
              .having((e) => e.details['field'], 'field', 'phone')
              .having((e) => e.details['factors'], 'factors', ['totp']).having(
                  (e) => e.details['steps'], 'steps', ['factor', 'new_code'])));
    });

    test('legacy old_code step: deprecated submitOldCode still works',
        () async {
      final calls = <_Call>[];
      final fox = await signedIn(
          calls,
          (c) => c.path == '/v1/client/identifiers/changes/chg_0/old_code'
              ? _json(200, {
                  'change': {
                    'id': 'chg_0',
                    'action': 'change',
                    'kind': 'email',
                    'steps': [
                      {'step': 'old_code', 'done': true},
                      {'step': 'factor', 'done': false},
                      {'step': 'new_code', 'done': false},
                    ],
                    'factors': ['totp'],
                  }
                })
              : null);
      // ignore: deprecated_member_use
      final ch = await fox.submitOldCode('chg_0', code: '111111');
      expect(calls.last.body, {'code': '111111'});
      expect(ch.pendingSteps, ['factor', 'new_code']);
    });

    test('dispute needs no sign-in', () async {
      final calls = <_Call>[];
      final fox = _client(calls,
          handler: (c) => c.path == '/v1/client/identifiers/dispute'
              ? _json(200, {'status': 'frozen', 'dispute_id': 'dsp_1'})
              : null);
      final r = await fox.disputeIdentifierChange(token: 'dsp_tok');
      expect(r['dispute_id'], 'dsp_1');
      expect(calls.last.auth, isNull);
      expect(calls.last.body, {'token': 'dsp_tok'});
    });
  });
}
