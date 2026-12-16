import 'dart:convert';

import 'package:foxlogin/foxlogin.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

// SDK contract 0.11: hosts and paths come from the discovery document
// (`/.well-known/foxlogin-configuration`), so regions and paths added after
// this package was released are used without an update.

const _wellKnown = '/.well-known/foxlogin-configuration';

Map<String, dynamic> _doc({
  Map<String, Map<String, dynamic>> regions = const {},
  Map<String, Map<String, dynamic>> operations = const {},
  String management = 'https://api.foxlogin.app',
}) =>
    {
      'version': 1,
      'issuer': 'https://api.foxlogin.app',
      'management_api': management,
      'callback': 'https://callback.foxlogin.app',
      'default_region': 'EU',
      'regions': {
        'EU': {
          'host': 'https://eu.auth.foxlogin.app',
          'jwks_uri': 'https://eu.auth.foxlogin.app/.well-known/jwks.json',
          'status': 'active'
        },
        ...regions,
      },
      'jwks_uris': ['https://eu.auth.foxlogin.app/.well-known/jwks.json'],
      'operations': {
        'client.sign_in': {
          'method': 'POST',
          'path': '/v1/client/sign_in',
          'server': 'region'
        },
        'hosted.sign_in': {
          'method': 'GET',
          'path': '/hosted/sign-in',
          'server': 'hosted'
        },
        ...operations,
      },
      'some_future_field': {'ignored': true},
    };

Map<String, Map<String, dynamic>> _us(String host) => {
      'US': {
        'host': host,
        'jwks_uri': '$host/.well-known/jwks.json',
        'status': 'active'
      }
    };

const _movedIp = {
  'client.ip': {'method': 'GET', 'path': '/v2/client/ip', 'server': 'region'}
};

Map<String, dynamic> _user(String region) => {
      'id': 'usr_${region.toLowerCase()}_1',
      'region': region,
      'email': 'ana@example.com',
      'email_verified': true,
      'name': 'Ana',
      'country': 'US',
      'status': 'active',
      'labels': <String, String>{},
      'created_at': '2026-12-02T00:00:00Z',
      'last_sign_in_at': null,
    };

Map<String, dynamic> _session(String region) => {
      'user': _user(region),
      'session_id': 'ses_1',
      'access_token': 'at1',
      'refresh_token': 'rt1',
      'token_type': 'Bearer',
      'expires_in': 600,
    };

const _ipAnswer = {
  'country': 'DE',
  'sign_up_allowed': true,
  'sign_in_allowed': true,
};

http.Response _json(int status, Object? body, {Map<String, String>? headers}) =>
    http.Response(body == null ? '' : jsonEncode(body), status,
        headers: {'content-type': 'application/json', ...?headers});

/// A fake network: the discovery document is answered by [discovery] (one
/// call per fetch); every other request by [api]. Every request is logged.
class _Net {
  final List<http.Request> log = [];
  http.Response Function(http.Request req) discovery;
  http.Response Function(http.Request req) api;

  _Net({required this.discovery, required this.api});

  List<http.Request> get fetches =>
      log.where((r) => r.url.path == _wellKnown).toList();
  List<http.Request> get calls =>
      log.where((r) => r.url.path != _wellKnown).toList();

  MockClient get client => MockClient((req) async {
        log.add(req);
        return req.url.path == _wellKnown ? discovery(req) : api(req);
      });
}

http.Response _ip(http.Request req) =>
    req.url.path == '/v1/client/ip' || req.url.path == '/v2/client/ip'
        ? _json(200, _ipAnswer)
        : _json(404, {
            'error': {
              'code': 'not_found',
              'message': 'no route ${req.url.path}'
            }
          });

/// Waits (up to 2 s) until [done] holds: for work the client does in the
/// background.
Future<void> _until(Future<bool> Function() done) async {
  for (var i = 0; i < 200; i++) {
    if (await done()) return;
    await Future<void>.delayed(const Duration(milliseconds: 10));
  }
  fail('timed out');
}

class _Clock {
  DateTime now = DateTime.utc(2026, 12, 11, 12);
  DateTime call() => now;
  void advance(Duration d) => now = now.add(d);
}

void main() {
  test('a region only in the document is used, without a code change',
      () async {
    const us = 'https://us1.auth.foxlogin.app';
    final net = _Net(
      discovery: (_) => _json(200, _doc(regions: _us(us))),
      api: (req) {
        switch (req.url.path) {
          case '/v1/client/locate':
            return _json(200, {'region': 'US'}); // names no host
          case '/v1/client/app':
            return _json(200, {'id': 'app_1', 'name': 'Demo', 'region': 'EU'});
          case '/v1/client/sign_in':
          case '/v1/client/profile':
            if (req.url.host != 'us1.auth.foxlogin.app') {
              return _json(401, {
                'error': {'code': 'invalid_token', 'message': 'wrong host'}
              });
            }
            return req.url.path == '/v1/client/sign_in'
                ? _json(200, _session('US'))
                : _json(200, _user('US'));
        }
        return _json(404, null);
      },
    );
    final fox =
        FoxLoginClient(publishableKey: 'pk_live_eu_x', httpClient: net.client);

    await fox.signIn(email: 'ana@example.com', password: 'pw');
    expect(net.calls.last.url.toString(), '$us/v1/client/sign_in');
    expect(await fox.accountHost(), us);
    await fox.getProfile();
    expect(net.calls.last.url.toString(), '$us/v1/client/profile');
    expect(net.fetches.single.url.toString(),
        'https://eu.auth.foxlogin.app$_wellKnown');
  });

  test('a path moved in the document is used by the typed method', () async {
    final net = _Net(
        discovery: (_) => _json(200, _doc(operations: _movedIp)), api: _ip);
    final fox =
        FoxLoginClient(publishableKey: 'pk_live_eu_x', httpClient: net.client);
    final ip = await fox.checkIp();
    expect(ip.country, 'DE');
    expect(net.calls.single.url.toString(),
        'https://eu.auth.foxlogin.app/v2/client/ip');
  });

  test('request() reaches an operation this package has no method for',
      () async {
    final net = _Net(
      discovery: (_) => _json(
          200,
          _doc(regions: _us('https://us1.auth.foxlogin.app'), operations: {
            'client.widgets.get': {
              'method': 'GET',
              'path': '/v1/client/widgets/{widget_id}',
              'server': 'region'
            },
          })),
      api: (req) {
        if (req.url.path == '/v1/client/sign_in') {
          return _json(200, _session('US'));
        }
        if (req.url.path == '/v1/client/locate') {
          return _json(200, {'region': 'US'});
        }
        if (req.url.path == '/v1/client/sessions/ses%201') {
          return http.Response('', 204);
        }
        return _json(200, {'id': 'w1', 'path': req.url.path});
      },
    );
    final fox =
        FoxLoginClient(publishableKey: 'pk_live_eu_x', httpClient: net.client);

    // Signed out: the entry host, with the publishable key.
    final w = await fox.request('client.widgets.get',
        params: {'widget_id': 'a/b c'}, query: {'expand': 'owner'});
    expect(w, {'id': 'w1', 'path': '/v1/client/widgets/a%2Fb%20c'});
    final sent = net.calls.last;
    expect(sent.method, 'GET');
    expect(sent.url.toString(),
        'https://eu.auth.foxlogin.app/v1/client/widgets/a%2Fb%20c?expand=owner');
    expect(sent.headers['x-fox-publishable-key'], 'pk_live_eu_x');
    expect(sent.headers['authorization'], isNull);

    // Signed in: the account's region, with the access token.
    await fox.signIn(email: 'ana@example.com', password: 'pw');
    await fox.request('client.widgets.get', params: {'widget_id': 'w1'});
    expect(net.calls.last.url.host, 'us1.auth.foxlogin.app');
    expect(net.calls.last.headers['authorization'], 'Bearer at1');

    await expectLater(
        fox.request('client.nothing'),
        throwsA(isA<FoxLoginException>()
            .having((e) => e.code, 'code', 'unknown_operation')));
    await expectLater(
        fox.request('client.widgets.get'),
        throwsA(isA<FoxLoginException>()
            .having((e) => e.code, 'code', 'invalid_request')));
    await expectLater(
        fox.request('hosted.sign_in'),
        throwsA(isA<FoxLoginException>()
            .having((e) => e.code, 'code', 'operation_not_callable')));
    expect(await fox.operationUrl('hosted.sign_in', query: {'locale': 'tr'}),
        'https://us1.auth.foxlogin.app/hosted/sign-in?locale=tr');
  });

  group('fallback', () {
    test('discovery down and no copy: the built-in hosts and paths', () async {
      final net = _Net(
          discovery: (_) => _json(503, {
                'error': {'code': 'discovery_unavailable', 'message': 'x'}
              }),
          api: _ip);
      final fox = FoxLoginClient(
          publishableKey: 'pk_live_eu_x', httpClient: net.client);
      await fox.checkIp();
      expect(net.calls.single.url.toString(),
          'https://eu.auth.foxlogin.app/v1/client/ip');
      expect(await fox.discovery(), isNull);
    });

    test('a network error on discovery does not fail the call', () async {
      final client = MockClient((req) async {
        if (req.url.path == _wellKnown) throw http.ClientException('down');
        return _ip(req);
      });
      final fox =
          FoxLoginClient(publishableKey: 'pk_live_eu_x', httpClient: client);
      expect((await fox.checkIp()).country, 'DE');
    });

    test('an expired copy is kept while the refresh fails', () async {
      final clock = _Clock();
      var up = true;
      final net = _Net(
          discovery: (_) => up
              ? _json(200, _doc(operations: _movedIp),
                  headers: {'cache-control': 'public, max-age=300'})
              : _json(503, null),
          api: _ip);
      final fox = FoxLoginClient(
          publishableKey: 'pk_live_eu_x',
          httpClient: net.client,
          clock: clock.call);
      await fox.checkIp();
      up = false;
      clock.advance(const Duration(seconds: 301));
      await fox.checkIp(); // stale copy, refresh in the background
      await fox.refreshDiscovery();
      await fox.checkIp();
      expect(net.fetches.length, greaterThanOrEqualTo(2));
      expect(net.calls.map((r) => r.url.path).toSet(), {'/v2/client/ip'});
    });

    test('a new client with the same storage uses the stored copy', () async {
      final storage = MemorySessionStorage();
      final first = _Net(
          discovery: (_) => _json(200, _doc(operations: _movedIp)), api: _ip);
      await FoxLoginClient(
              publishableKey: 'pk_live_eu_x',
              httpClient: first.client,
              storage: storage)
          .checkIp();

      final down = _Net(discovery: (_) => _json(503, null), api: _ip);
      final fox = FoxLoginClient(
          publishableKey: 'pk_live_eu_x',
          httpClient: down.client,
          storage: storage);
      await fox.checkIp();
      expect(down.calls.single.url.path, '/v2/client/ip');
    });
  });

  group('host check', () {
    test('a document naming a host outside foxlogin.app is refused', () async {
      final net = _Net(
        discovery: (_) => _json(
            200,
            _doc(
                regions: _us('https://evil.example.com'),
                operations: _movedIp)),
        api: _ip,
      );
      final fox = FoxLoginClient(
          publishableKey: 'pk_live_eu_x', httpClient: net.client);
      await fox.checkIp();
      expect(net.calls.single.url.toString(),
          'https://eu.auth.foxlogin.app/v1/client/ip',
          reason: 'the whole document is refused: built-ins');
      expect(await fox.discovery(), isNull);
    });

    test('a tampered refresh keeps the previous copy', () async {
      final clock = _Clock();
      var tampered = false;
      final net = _Net(
        discovery: (_) => _json(
            200,
            tampered
                ? _doc(management: 'https://api.evil.example')
                : _doc(operations: _movedIp)),
        api: _ip,
      );
      final fox = FoxLoginClient(
          publishableKey: 'pk_live_eu_x',
          httpClient: net.client,
          clock: clock.call);
      await fox.checkIp();
      tampered = true;
      clock.advance(const Duration(seconds: 301));
      final doc = await fox.refreshDiscovery();
      expect(doc!.managementApi, 'https://api.foxlogin.app');
      await fox.checkIp();
      expect(net.calls.last.url.path, '/v2/client/ip');
    });

    test('http://localhost only when allowed; allowedHosts admits a host', () {
      final strict = FoxHostPolicy(const []);
      expect(strict.allows('https://eu.auth.foxlogin.app'), isTrue);
      expect(strict.allows('https://foxlogin.app.evil.com'), isFalse);
      expect(strict.allows('http://eu.auth.foxlogin.app'), isFalse);
      expect(strict.allows('http://localhost:8081'), isFalse);
      expect(strict.allows('https://user@eu.auth.foxlogin.app'), isFalse);

      final local = FoxHostPolicy(const ['http://localhost']);
      expect(local.allows('http://localhost:9999'), isTrue);
      expect(local.allows('http://127.0.0.1:9999'), isFalse);

      final custom =
          FoxHostPolicy(const ['auth.example.com', 'http://10.0.0.5']);
      expect(custom.allows('https://us.auth.example.com'), isTrue);
      expect(custom.allows('http://us.auth.example.com'), isFalse);
      expect(custom.allows('http://10.0.0.5'), isFalse,
          reason: 'http only for localhost and 127.0.0.1');
    });

    test('a document naming localhost is used with baseUrl on localhost',
        () async {
      final net = _Net(
        discovery: (_) => _json(200,
            _doc(regions: _us('http://localhost:8082'), operations: _movedIp)),
        api: _ip,
      );
      final strict = FoxLoginClient(
          publishableKey: 'pk_live_eu_x', httpClient: net.client);
      expect(await strict.discovery(), isNull);

      final allowed = FoxLoginClient(
          publishableKey: 'pk_live_eu_x',
          baseUrl: 'http://localhost:8081',
          httpClient: net.client);
      expect((await allowed.discovery())!.regions['US']!.host,
          'http://localhost:8082');
      await allowed.checkIp();
      expect(
          net.calls.last.url.toString(), 'http://localhost:8081/v2/client/ip');
    });
  });

  test('revalidation sends If-None-Match; 304 keeps the copy', () async {
    final clock = _Clock();
    final net = _Net(
      discovery: (req) => req.headers['if-none-match'] == '"v1"'
          ? http.Response('', 304, headers: {'cache-control': 'max-age=60'})
          : _json(200, _doc(operations: _movedIp),
              headers: {'etag': '"v1"', 'cache-control': 'max-age=300'}),
      api: _ip,
    );
    final fox = FoxLoginClient(
        publishableKey: 'pk_live_eu_x',
        httpClient: net.client,
        clock: clock.call);
    await fox.checkIp();
    expect(net.fetches.single.headers['if-none-match'], isNull);

    clock.advance(const Duration(seconds: 301));
    await fox.refreshDiscovery();
    expect(net.fetches.length, 2);
    expect(net.fetches[1].headers['if-none-match'], '"v1"');
    await fox.checkIp();
    expect(net.calls.last.url.path, '/v2/client/ip');

    // The 304 started a new max-age (60 s): no fetch within it.
    clock.advance(const Duration(seconds: 30));
    await fox.checkIp();
    expect(net.fetches.length, 2);
  });

  test('the copy is used for its max-age, then fetched again', () async {
    final clock = _Clock();
    var version = 0;
    final net = _Net(
      discovery: (_) {
        version++;
        return _json(
            200,
            _doc(operations: {
              'client.ip': {
                'method': 'GET',
                'path': version == 1 ? '/v1/client/ip' : '/v2/client/ip',
                'server': 'region'
              }
            }),
            headers: {'cache-control': 'public, max-age=300'});
      },
      api: _ip,
    );
    final fox = FoxLoginClient(
        publishableKey: 'pk_live_eu_x',
        httpClient: net.client,
        clock: clock.call);
    await fox.checkIp();
    clock.advance(const Duration(seconds: 299));
    await fox.checkIp();
    expect(net.fetches.length, 1, reason: 'fresh for 300 s');

    clock.advance(const Duration(seconds: 2));
    await fox.checkIp(); // the stale copy, refreshed in the background
    await _until(() async =>
        (await fox.discovery())!.operations['client.ip']!.path ==
        '/v2/client/ip');
    expect(net.fetches.length, 2);
    await fox.checkIp();
    expect(net.calls.map((r) => r.url.path).toList(),
        ['/v1/client/ip', '/v1/client/ip', '/v1/client/ip', '/v2/client/ip']);
  });

  test('a region with a status this SDK does not know gets no new sign-ups',
      () async {
    final net = _Net(
      discovery: (_) => _json(
          200,
          _doc(regions: {
            'US': {'host': 'https://us1.auth.foxlogin.app', 'status': 'planned'}
          })),
      api: (req) => req.url.path == '/v1/client/app'
          ? _json(200, {
              'id': 'app_1',
              'name': 'Demo',
              'region': 'EU',
              'regions': {
                'hosts': <String, String>{},
                'countries': {'US': 'US'},
                'default': 'EU'
              },
            })
          : _json(202, {'status': 'verification_sent'}),
    );
    final fox =
        FoxLoginClient(publishableKey: 'pk_live_eu_x', httpClient: net.client);
    await fox.signUp(
        email: 'ana@example.com', password: 'pw-123456789', country: 'US');
    expect(net.calls.last.url.toString(),
        'https://eu.auth.foxlogin.app/v1/client/sign_up');
  });

  test('URL builders follow the document copy held', () async {
    final net = _Net(
      discovery: (_) => _json(
          200,
          _doc(operations: {
            'oauth.start': {
              'method': 'GET',
              'path': '/v2/oauth/{provider}/begin',
              'server': 'hosted'
            },
          })),
      api: _ip,
    );
    final fox =
        FoxLoginClient(publishableKey: 'pk_live_eu_x', httpClient: net.client);
    expect(fox.oauthSignInUrl(provider: 'github', redirectUri: 'app://a'),
        startsWith('https://eu.auth.foxlogin.app/v1/oauth/github/start?'),
        reason: 'before the first fetch: the built-in path');
    await fox.discovery();
    expect(fox.oauthSignInUrl(provider: 'github', redirectUri: 'app://a'),
        startsWith('https://eu.auth.foxlogin.app/v2/oauth/github/begin?'));
  });
}
