enum ClientSessionStatus { active, revoked }

class ClientSession {
  ClientSession({
    required this.sessionId,
    required this.clientId,
    required this.createdAt,
    required this.expiresAt,
    required this.status,
  }) {
    if (sessionId.isEmpty || clientId.isEmpty) {
      throw ArgumentError('Session identifiers must not be empty.');
    }

    if (!createdAt.isUtc || !expiresAt.isUtc) {
      throw ArgumentError('Session timestamps must be UTC.');
    }

    if (!expiresAt.isAfter(createdAt)) {
      throw ArgumentError('Session expiration must be after creation.');
    }
  }

  final String sessionId;
  final String clientId;
  final DateTime createdAt;
  final DateTime expiresAt;
  final ClientSessionStatus status;

  bool isValidAt(DateTime now) {
    return status == ClientSessionStatus.active &&
        expiresAt.isAfter(now.toUtc());
  }
}

class SessionUnavailableException implements Exception {
  const SessionUnavailableException();
}

class ClientSessionManager {
  ClientSession? _session;

  ClientSession? get current => _session;

  void install(ClientSession session) {
    _session = session;
  }

  ClientSession requireActive({
    required String clientId,
    required DateTime now,
  }) {
    final session = _session;

    if (session == null ||
        session.clientId != clientId ||
        !session.isValidAt(now)) {
      throw const SessionUnavailableException();
    }

    return session;
  }

  void revoke() {
    final session = _session;

    if (session == null) {
      return;
    }

    _session = ClientSession(
      sessionId: session.sessionId,
      clientId: session.clientId,
      createdAt: session.createdAt,
      expiresAt: session.expiresAt,
      status: ClientSessionStatus.revoked,
    );
  }

  void clear() {
    _session = null;
  }
}
