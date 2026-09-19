import 'package:controller/core/auth/auth_client.dart';
import 'package:controller/core/identity/device_identity.dart';
import 'package:controller/core/session/session_manager.dart';
import 'package:flutter_test/flutter_test.dart';

final _now = DateTime.utc(2026, 9, 18, 7);

class MemoryDeviceIdentityStore implements DeviceIdentityStore {
  String? value;

  @override
  Future<String?> readClientId() async => value;

  @override
  Future<void> writeClientId(String clientId) async {
    value = clientId;
  }
}

class FakeAuthTransport implements AuthTransport {
  FakeAuthTransport(this.result);

  final AuthResult result;

  @override
  Future<AuthResult> openSession(
    AuthRequest request, {
    required Duration timeout,
  }) async {
    return result;
  }
}

ClientSession _session({
  String clientId = 'apk-device-1',
  DateTime? expiresAt,
}) {
  return ClientSession(
    sessionId: 'session-1',
    clientId: clientId,
    createdAt: _now,
    expiresAt: expiresAt ?? _now.add(const Duration(minutes: 10)),
    status: ClientSessionStatus.active,
  );
}

void main() {
  test('device identity remains stable', () async {
    final store = MemoryDeviceIdentityStore();

    final manager = DeviceIdentityManager(
      store: store,
      idFactory: () => 'device-stable-id',
    );

    final first = await manager.loadOrCreate();
    final second = await manager.loadOrCreate();

    expect(first.clientId, 'device-stable-id');
    expect(second.clientId, first.clientId);
  });

  test('device identity does not derive from username or IP', () async {
    final store = MemoryDeviceIdentityStore();

    final identity = await DeviceIdentityManager(
      store: store,
      idFactory: () => 'opaque-device-id',
    ).loadOrCreate();

    expect(identity.clientId, 'opaque-device-id');
    expect(identity.clientId.contains('@'), isFalse);
    expect(identity.clientId.contains('.'), isFalse);
  });

  test('valid authentication installs session', () async {
    final sessions = ClientSessionManager();

    final client = AuthClient(
      transport: FakeAuthTransport(
        AuthResult(
          authenticated: true,
          reason: 'Authenticated.',
          session: _session(),
        ),
      ),
      sessions: sessions,
    );

    final result = await client.authenticate(
      const AuthRequest(
        clientId: 'apk-device-1',
        credentialId: 'credential-1',
        credentialProof: 'runtime-proof',
      ),
    );

    expect(result.authenticated, isTrue);
    expect(sessions.current?.sessionId, 'session-1');
  });

  test('authentication identity mismatch fails closed', () async {
    final sessions = ClientSessionManager();

    final client = AuthClient(
      transport: FakeAuthTransport(
        AuthResult(
          authenticated: true,
          reason: 'Authenticated.',
          session: _session(clientId: 'different-device'),
        ),
      ),
      sessions: sessions,
    );

    final result = await client.authenticate(
      const AuthRequest(
        clientId: 'apk-device-1',
        credentialId: 'credential-1',
        credentialProof: 'runtime-proof',
      ),
    );

    expect(result.authenticated, isFalse);
    expect(sessions.current, isNull);
  });

  test('expired session cannot be used', () {
    final sessions = ClientSessionManager();

    sessions.install(_session(expiresAt: _now.add(const Duration(seconds: 1))));

    expect(
      () => sessions.requireActive(
        clientId: 'apk-device-1',
        now: _now.add(const Duration(seconds: 2)),
      ),
      throwsA(isA<SessionUnavailableException>()),
    );
  });

  test('revoked session cannot be used', () {
    final sessions = ClientSessionManager();
    sessions.install(_session());
    sessions.revoke();

    expect(
      () => sessions.requireActive(clientId: 'apk-device-1', now: _now),
      throwsA(isA<SessionUnavailableException>()),
    );
  });

  test('session model stores no credential proof', () {
    final session = _session();

    final representation = session.toString();

    expect(representation.contains('runtime-proof'), isFalse);
    expect(representation.contains('credentialProof'), isFalse);
  });
}
