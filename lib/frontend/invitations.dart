/// Fox Login frontend feature: invitation links (look one up, accept it).
///
/// ```dart
/// import 'package:foxlogin/frontend.dart';
/// import 'package:foxlogin/frontend/invitations.dart';
///
/// final info = await fox.lookupInvitation(token: token);
/// ```
library foxlogin.frontend.invitations;

import '../src/client.dart';
import '../src/errors.dart';
import '../src/models.dart';

/// Invitations on [FoxLoginFrontend].
extension FoxInvitations on FoxLoginFrontend {
  /// What an invitation token (`fox_invitation` in the emailed link) stands
  /// for. Changes nothing.
  Future<FoxInvitationInfo> lookupInvitation({required String token}) async {
    final body = {'token': token};
    FoxInvitationInfo parse(dynamic json) =>
        FoxInvitationInfo.fromJson(Map<String, dynamic>.from(json as Map));
    final host = await hostOfToken(token, 'fit');
    try {
      return await postOp('client.invitations.lookup', body, parse, host: host);
    } on FoxLoginException catch (e) {
      final other = wrongRegionHost(e);
      if (other == null) rethrow;
      return postOp('client.invitations.lookup', body, parse, host: other);
    }
  }

  /// Accepts an invitation: creates the invited account and signs it in.
  /// [password] is needed when the lookup says
  /// [FoxInvitationInfo.passwordRequired]; [name] and [profile] carry the
  /// fields the invitation did not set. Resolves like [signIn].
  Future<SignInResult> acceptInvitation({
    required String token,
    String? password,
    String? name,
    Map<String, Object?>? profile,
  }) async {
    checkProfilePhone(profile);
    final body = {
      'token': token,
      if (password != null) 'password': password,
      if (name != null) 'name': name,
      if (profile != null) 'profile': profile,
    };
    final host = await hostOfToken(token, 'fit');
    try {
      return await completeSignIn('client.invitations.accept', body,
          host: host);
    } on FoxLoginException catch (e) {
      final other = wrongRegionHost(e);
      if (other == null) rethrow;
      return completeSignIn('client.invitations.accept', body, host: other);
    }
  }
}
