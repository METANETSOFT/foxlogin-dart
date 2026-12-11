import 'dart:convert';

import 'package:foxlogin/foxlogin.dart';
import 'package:test/test.dart';

/// Label values are a string or a list of strings, wherever labels appear.
Map<String, dynamic> userJson(Object labels) => jsonDecode(jsonEncode({
      'id': 'usr_eu_1',
      'region': 'EU',
      'email': 'a@b.com',
      'email_verified': true,
      'name': null,
      'country': 'DE',
      'status': 'active',
      'labels': labels,
      'created_at': '2026-12-02T00:00:00Z',
      'last_sign_in_at': null,
    })) as Map<String, dynamic>;

Map<String, dynamic> invitationJson(Object labels) => jsonDecode(jsonEncode({
      'status': 'pending',
      'application': {'id': 'app_1', 'name': 'Anka'},
      'email': 'n@b.com',
      'country': 'TR',
      'labels': labels,
      'password': {'allowed': true, 'required': true},
      'user_fields': {'fields': <String, dynamic>{}, 'custom': <dynamic>[]},
    })) as Map<String, dynamic>;

const lists = {
  'store': 'kadikoy',
  'roles': ['owner', 'staff'],
  'none': <String>[],
};
const plain = {'store': 'kadikoy'};

void main() {
  test('a list-valued label decodes on a user and an invitation', () {
    final user = FoxUser.fromJson(userJson(lists));
    final invitation = FoxInvitationInfo.fromJson(invitationJson(lists));
    for (final labels in [user.labels, invitation.labels]) {
      expect(labels, lists);
      expect(labels['roles'], ['owner', 'staff']);
      expect(labels['store'], 'kadikoy');
    }
    expect(user.labels['roles'], isA<List<String>>());
    expect(invitation.labels['roles'], isA<List<String>>());
    expect(user.labelValues('roles'), ['owner', 'staff']);
    expect(user.label('roles'), isNull);
    expect(user.label('store'), 'kadikoy');
    expect(user.labelValues('store'), ['kadikoy']);
    expect(user.labelValues('none'), isEmpty);
    expect(user.labelValues('missing'), isEmpty);
    // The stored session keeps both shapes.
    expect(jsonDecode(jsonEncode(user.toJson()))['labels'], lists);
    expect(FoxUser.fromJson(userJson(user.toJson()['labels'] as Object)).labels,
        lists);
  });

  test('a string-valued label still decodes', () {
    expect(FoxUser.fromJson(userJson(plain)).labels, plain);
    expect(FoxInvitationInfo.fromJson(invitationJson(plain)).labels, plain);
    final String? store = FoxUser.fromJson(userJson(plain)).labels['store'];
    expect(store, 'kadikoy');
  });
}
