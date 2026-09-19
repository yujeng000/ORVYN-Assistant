import 'package:controller/core/api/api_client.dart';
import 'package:controller/core/api/api_models.dart';
import 'package:controller/core/api/api_transport.dart';
import 'package:controller/core/approval/approval_query_client.dart';
import 'package:controller/core/session/session_manager.dart';
import 'package:flutter_test/flutter_test.dart';

final _now = DateTime.utc(2026, 9, 19, 1);

const _fingerprint =
    'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

class _FakeTransport implements ApiTransport {
  _FakeTransport(this._responses);

  final List<Object?> _responses;

  int calls = 0;
  ApiRequestModel? lastRequest;

  @override
  Future<Object?> send(
    ApiRequestModel request, {
    required Duration timeout,
  }) async {
    calls += 1;
    lastRequest = request;

    if (_responses.isEmpty) {
      throw StateError('No fake transport response configured.');
    }

    final response = _responses.removeAt(0);

    if (response is Exception) {
      throw response;
    }

    return response;
  }
}

ClientSessionManager _sessions({
  ClientSessionStatus status = ClientSessionStatus.active,
}) {
  final manager = ClientSessionManager();

  manager.install(
    ClientSession(
      sessionId: 'session-1',
      clientId: 'APK-ADMIN-01',
      createdAt: _now.subtract(const Duration(minutes: 1)),
      expiresAt: _now.add(const Duration(minutes: 10)),
      status: status,
    ),
  );

  return manager;
}

ApiResponseModel _response({
  ApiStatus status = ApiStatus.success,
  List<ApiParameter>? result,
  String protocolVersion = '1.0',
}) {
  return ApiResponseModel(
    protocolVersion: protocolVersion,
    requestId: 'request-1',
    status: status,
    timestamp: _now,
    result: result ?? _pendingResult(),
  );
}

List<ApiParameter> _pendingResult() {
  return [
    const ApiParameter(name: 'pending', value: true),
    const ApiParameter(name: 'pending_count', value: 1),
    const ApiParameter(name: 'request_id', value: 'privilege-1'),
    const ApiParameter(name: 'request_fingerprint', value: _fingerprint),
    const ApiParameter(name: 'tool_id', value: 'system.controlled.test'),
    const ApiParameter(
      name: 'capability',
      value: 'system.controlled.capability',
    ),
    const ApiParameter(name: 'risk_level', value: 'high'),
    const ApiParameter(name: 'privilege_level', value: 'admin'),
    const ApiParameter(name: 'reason', value: 'Explicit approval required.'),
    const ApiParameter(name: 'target', value: 'PC-01'),
    const ApiParameter(
      name: 'action_description',
      value: 'Perform controlled action.',
    ),
    const ApiParameter(name: 'status', value: 'pending'),
    ApiParameter(
      name: 'created_at',
      value: _now.subtract(const Duration(minutes: 1)).toIso8601String(),
    ),
    ApiParameter(
      name: 'expires_at',
      value: _now.add(const Duration(minutes: 5)).toIso8601String(),
    ),
    const ApiParameter(name: 'scope_count', value: 1),
    const ApiParameter(name: 'scope_0_name', value: 'resource'),
    const ApiParameter(name: 'scope_0_value', value: 'test-resource'),
  ];
}

ApprovalQueryClient _client(
  _FakeTransport transport, {
  ClientSessionManager? sessions,
}) {
  var requestCounter = 0;

  final apiClient = ApiClient(
    transport: transport,
    requestIdFactory: () {
      requestCounter += 1;
      return 'request-$requestCounter';
    },
    correlationIdFactory: () => 'correlation-1',
    clock: () => _now,
  );

  return ApprovalQueryClient(
    apiClient: apiClient,
    sessions: sessions ?? _sessions(),
    clientId: 'APK-ADMIN-01',
    clock: () => _now,
  );
}

void main() {
  test('pending query parses trusted approval metadata', () async {
    final transport = _FakeTransport([_response()]);

    final result = await _client(transport).readPending();

    expect(result.pendingCount, 1);
    expect(result.hasPending, isTrue);
    expect(result.request, isNotNull);

    final request = result.request!;

    expect(request.requestId, 'privilege-1');
    expect(request.requestFingerprint, _fingerprint);
    expect(request.toolId, 'system.controlled.test');
    expect(request.capability, 'system.controlled.capability');
    expect(request.riskLevel, 'high');
    expect(request.privilegeLevel, 'admin');
    expect(request.target, 'PC-01');
    expect(request.scope, hasLength(1));
    expect(request.scope.single.name, 'resource');
    expect(request.scope.single.value, 'test-resource');

    expect(transport.calls, 1);
    expect(transport.lastRequest?.action, 'api.privilege.pending.read');
    expect(transport.lastRequest?.payload.parameters, isEmpty);
  });

  test('no pending approval returns empty result', () async {
    final transport = _FakeTransport([
      _response(
        result: const [
          ApiParameter(name: 'pending', value: false),
          ApiParameter(name: 'pending_count', value: 0),
        ],
      ),
    ]);

    final result = await _client(transport).readPending();

    expect(result.pendingCount, 0);
    expect(result.hasPending, isFalse);
    expect(result.request, isNull);
  });

  test('read query uses safe retry for retryable transport failure', () async {
    final transport = _FakeTransport([
      const ApiTransportException(
        kind: ApiTransportFailureKind.connection,
        safeToRetry: true,
      ),
      _response(),
    ]);

    final result = await _client(transport).readPending();

    expect(result.hasPending, isTrue);
    expect(transport.calls, 2);
  });

  test('inactive session prevents transport request', () async {
    final transport = _FakeTransport([_response()]);

    final sessions = _sessions(status: ClientSessionStatus.revoked);

    expect(
      () => _client(transport, sessions: sessions).readPending(),
      throwsA(isA<SessionUnavailableException>()),
    );

    expect(transport.calls, 0);
  });

  test('non-success API response fails closed', () async {
    final transport = _FakeTransport([_response(status: ApiStatus.denied)]);

    expect(
      () => _client(transport).readPending(),
      throwsA(
        isA<ApprovalQueryException>().having(
          (error) => error.kind,
          'kind',
          ApprovalQueryFailureKind.apiRejected,
        ),
      ),
    );
  });

  test('protocol version mismatch fails closed', () async {
    final transport = _FakeTransport([_response(protocolVersion: '9.9')]);

    expect(
      () => _client(transport).readPending(),
      throwsA(
        isA<ApprovalQueryException>().having(
          (error) => error.kind,
          'kind',
          ApprovalQueryFailureKind.malformedResponse,
        ),
      ),
    );
  });

  test('duplicate response fields fail closed', () async {
    final result = _pendingResult()
      ..add(const ApiParameter(name: 'target', value: 'SPOOFED-PC'));

    final transport = _FakeTransport([_response(result: result)]);

    expect(
      () => _client(transport).readPending(),
      throwsA(isA<ApprovalQueryException>()),
    );
  });

  test('unexpected response fields fail closed', () async {
    final result = _pendingResult()
      ..add(const ApiParameter(name: 'approver_id', value: 'SPOOFED'));

    final transport = _FakeTransport([_response(result: result)]);

    expect(
      () => _client(transport).readPending(),
      throwsA(isA<ApprovalQueryException>()),
    );
  });

  test('server error field fails closed even on success response', () async {
    final transport = _FakeTransport([
      _response(
        result: const [
          ApiParameter(name: 'pending', value: false),
          ApiParameter(name: 'pending_count', value: 0),
          ApiParameter(name: 'error', value: 'Integrity failure.'),
        ],
      ),
    ]);

    expect(
      () => _client(transport).readPending(),
      throwsA(isA<ApprovalQueryException>()),
    );
  });

  test('invalid fingerprint fails closed', () async {
    final result = _pendingResult();

    final index = result.indexWhere(
      (item) => item.name == 'request_fingerprint',
    );

    result[index] = const ApiParameter(
      name: 'request_fingerprint',
      value: 'invalid',
    );

    final transport = _FakeTransport([_response(result: result)]);

    expect(
      () => _client(transport).readPending(),
      throwsA(isA<ApprovalQueryException>()),
    );
  });

  test('expired pending request fails closed', () async {
    final result = _pendingResult();

    final index = result.indexWhere((item) => item.name == 'expires_at');

    result[index] = ApiParameter(
      name: 'expires_at',
      value: _now.subtract(const Duration(seconds: 1)).toIso8601String(),
    );

    final transport = _FakeTransport([_response(result: result)]);

    expect(
      () => _client(transport).readPending(),
      throwsA(isA<ApprovalQueryException>()),
    );
  });

  test('scope count mismatch fails closed', () async {
    final result = _pendingResult();

    final index = result.indexWhere((item) => item.name == 'scope_count');

    result[index] = const ApiParameter(name: 'scope_count', value: 2);

    final transport = _FakeTransport([_response(result: result)]);

    expect(
      () => _client(transport).readPending(),
      throwsA(isA<ApprovalQueryException>()),
    );
  });

  test('pending false cannot claim nonzero count', () async {
    final transport = _FakeTransport([
      _response(
        result: const [
          ApiParameter(name: 'pending', value: false),
          ApiParameter(name: 'pending_count', value: 1),
        ],
      ),
    ]);

    expect(
      () => _client(transport).readPending(),
      throwsA(isA<ApprovalQueryException>()),
    );
  });
}
