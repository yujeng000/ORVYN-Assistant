import '../session/session_manager.dart';

class AuthRequest {
  const AuthRequest({
    required this.clientId,
    required this.credentialId,
    required this.credentialProof,
  });

  final String clientId;
  final String credentialId;

  /// Opaque transient proof.
  ///
  /// It must not be logged or persisted by SessionManager.
  final String credentialProof;
}

class AuthResult {
  const AuthResult({
    required this.authenticated,
    required this.reason,
    this.session,
  });

  final bool authenticated;
  final String reason;
  final ClientSession? session;
}

abstract interface class AuthTransport {
  Future<AuthResult> openSession(
    AuthRequest request, {
    required Duration timeout,
  });
}

class AuthClient {
  factory AuthClient({
    required AuthTransport transport,
    required ClientSessionManager sessions,
    Duration timeout = const Duration(seconds: 10),
  }) {
    if (timeout <= Duration.zero) {
      throw ArgumentError('Authentication timeout must be positive.');
    }

    return AuthClient._(
      transport: transport,
      sessions: sessions,
      timeout: timeout,
    );
  }

  const AuthClient._({
    required this._transport,
    required this._sessions,
    required this.timeout,
  });

  final AuthTransport _transport;
  final ClientSessionManager _sessions;
  final Duration timeout;

  Future<AuthResult> authenticate(AuthRequest request) async {
    final result = await _transport.openSession(request, timeout: timeout);

    if (!result.authenticated || result.session == null) {
      return result;
    }

    if (result.session!.clientId != request.clientId) {
      return const AuthResult(
        authenticated: false,
        reason: 'Session identity mismatch.',
      );
    }

    _sessions.install(result.session!);
    return result;
  }
}
