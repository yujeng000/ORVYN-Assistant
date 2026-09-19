enum DeviceAuthorizationState { unknown, pairing, authorized, revoked, offline }

class DeviceIdentity {
  DeviceIdentity({required this.clientId, required this.authorizationState}) {
    if (clientId.isEmpty) {
      throw ArgumentError('Device clientId must not be empty.');
    }
  }

  final String clientId;
  final DeviceAuthorizationState authorizationState;
}

abstract interface class DeviceIdentityStore {
  Future<String?> readClientId();

  Future<void> writeClientId(String clientId);
}

typedef DeviceIdFactory = String Function();

class DeviceIdentityManager {
  factory DeviceIdentityManager({
    required DeviceIdentityStore store,
    required DeviceIdFactory idFactory,
  }) {
    return DeviceIdentityManager._(store: store, idFactory: idFactory);
  }

  const DeviceIdentityManager._({
    required this._store,
    required this._idFactory,
  });

  final DeviceIdentityStore _store;
  final DeviceIdFactory _idFactory;

  Future<DeviceIdentity> loadOrCreate() async {
    final existing = await _store.readClientId();

    if (existing != null && existing.isNotEmpty) {
      return DeviceIdentity(
        clientId: existing,
        authorizationState: DeviceAuthorizationState.unknown,
      );
    }

    final created = _idFactory();

    if (created.isEmpty) {
      throw StateError('Device identity factory returned an empty ID.');
    }

    await _store.writeClientId(created);

    return DeviceIdentity(
      clientId: created,
      authorizationState: DeviceAuthorizationState.unknown,
    );
  }
}
