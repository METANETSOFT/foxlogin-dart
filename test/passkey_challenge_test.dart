import 'dart:convert';

import 'package:foxlogin/foxlogin.dart';
import 'package:test/test.dart';

void main() {
  test('publicKey and requestJson are the inner options native APIs take', () {
    final inner = {
      'challenge': 'Y2g',
      'rpId': 'example.com',
      'allowCredentials': []
    };
    final c = FoxPasskeyChallenge.fromJson({
      'passkey_token': 'pkt_1',
      'options': {'publicKey': inner, 'mediation': 'conditional'},
      'expires_in': 300,
    });
    expect(c.publicKey, inner);
    expect(jsonDecode(c.requestJson), inner);
    expect(c.options['mediation'], 'conditional');
  });

  test('options without publicKey are used as they are', () {
    final c = FoxPasskeyChallenge.fromJson({
      'passkey_token': 'pkt_1',
      'options': {'challenge': 'Y2g'},
    });
    expect(c.publicKey, {'challenge': 'Y2g'});
    expect(c.requestJson, '{"challenge":"Y2g"}');
  });
}
