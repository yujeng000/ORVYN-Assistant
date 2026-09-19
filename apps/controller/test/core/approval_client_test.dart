import 'package:controller/core/api/api_client.dart';
import 'package:controller/core/api/api_models.dart';
import 'package:controller/core/api/api_transport.dart';
import 'package:controller/core/approval/approval_client.dart';
import 'package:controller/core/approval/approval_models.dart';
import 'package:controller/core/session/session_manager.dart';
import 'package:flutter_test/flutter_test.dart';

final _now = DateTime.utc(2026, 9, 18, 12);

const _fingerprint =
    'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

class FakeApprovalTransport implements ApiTransport {
  FakeApprovalTransport(this.handler);

  final Future<Object?> Function(ApiRequestModel request) handler;

  int calls = 0;

  @override
  Future<Object?> send(ApiRequestModel request, {required Duration timeout}) {
    calls += 1;
    return handler(request);
  }
}

ApprovalRequestModel _request({
  ApprovalRequestStatus status = ApprovalRequestStatus.pending,
  DateTime? expiresAt,
}) {
  return ApprovalRequestModel(
    requestId: 'privilege-request-1',
    requestFingerprint: _fingerprint,
    toolId: 'system.test',
    capability: 'system.test.capability',
    riskLevel: 'high',
    privilegeLevel: 'admin',
    reason: 'Explicit test approval.',
    target: 'test-agent',
    actionDescription: 'Perform controlled test action.',
    scope: [ApprovalScopeItem(name: 'resource', value: 'test-resource')],
    createdAt: _now.subtract(const Duration(minutes: 1)),
    expiresAt: expiresAt ?? _now.add(const Duration(minutes: 5)),
    status: status,
  );
}

ClientSessionManager _sessions() {
  final sessions = ClientSessionManager();

  sessions.install(
    ClientSession(
      sessionId: 'session-1',
      clientId: 'apk-device-1',
      createdAt: _now.subtract(const Duration(minutes: 1)),
      expiresAt: _now.add(const Duration(minutes: 10)),
      status: ClientSessionStatus.active,
    ),
  );

  return sessions;
}

ApiClient _apiClient(ApiTransport transport) {
  return ApiClient(
    transport: transport,
    requestIdFactory: () => 'api-request-1',
    correlationIdFactory: () => 'correlation-1',
    clock: () => _now,
    requestTimeout: const Duration(milliseconds: 100),
  );
}

ApprovalClient _approvalClient(
  ApiTransport transport, {
  ClientSessionManager? sessions,
}) {
  return ApprovalClient(
    apiClient: _apiClient(transport),
    sessions: sessions ?? _sessions(),
    clientId: 'apk-device-1',
    clock: () => _now,
  );
}

ApiResponseModel _success(ApiRequestModel request) {
  return ApiResponseModel(
    protocolVersion: '1.0',
    requestId: request.requestId,
    status: ApiStatus.success,
    timestamp: _now,
  );
}

Map<String, Object?> _payload(ApiRequestModel request) {
  return {
    for (final parameter in request.payload.parameters)
      parameter.name: parameter.value,
  };
}

void main() {
  test('allow once sends only minimum authoritative decision fields', () async {
    late ApiRequestModel captured;

    final transport = FakeApprovalTransport((request) async {
      captured = request;
      return _success(request);
    });

    await _approvalClient(transport).allowOnce(_request());

    final payload = _payload(captured);

    expect(captured.action, 'api.privilege.approve');
    expect(payload.keys.toSet(), {
      'request_id',
      'request_fingerprint',
      'decision',
    });

    expect(payload['request_id'], 'privilege-request-1');
    expect(payload['request_fingerprint'], _fingerprint);
    expect(payload['decision'], 'allow_once');

    expect(payload.containsKey('approver_id'), isFalse);
    expect(payload.containsKey('target'), isFalse);
    expect(payload.containsKey('capability'), isFalse);
    expect(payload.containsKey('risk_level'), isFalse);
    expect(payload.containsKey('privilege_level'), isFalse);
    expect(payload.containsKey('scope'), isFalse);
  });

  test('deny uses explicit deny action and decision', () async {
    late ApiRequestModel captured;

    final transport = FakeApprovalTransport((request) async {
      captured = request;
      return _success(request);
    });

    await _approvalClient(transport).deny(_request());

    expect(captured.action, 'api.privilege.deny');
    expect(_payload(captured)['decision'], 'deny');
  });

  test('revoke is only allowed for approved or executing request', () async {
    late ApiRequestModel captured;

    final transport = FakeApprovalTransport((request) async {
      captured = request;
      return _success(request);
    });

    await _approvalClient(
      transport,
    ).revoke(_request(status: ApprovalRequestStatus.approved));

    expect(captured.action, 'api.privilege.revoke');
    expect(_payload(captured)['decision'], 'revoke');
  });

  test('approval decision is never automatically retried', () async {
    final transport = FakeApprovalTransport(
      (_) async => throw const ApiTransportException(
        kind: ApiTransportFailureKind.connection,
        safeToRetry: true,
      ),
    );

    await expectLater(
      _approvalClient(transport).allowOnce(_request()),
      throwsA(isA<ApiClientException>()),
    );

    expect(transport.calls, 1);
  });

  test('expired approval request fails before transport', () async {
    final transport = FakeApprovalTransport(
      (request) async => _success(request),
    );

    await expectLater(
      _approvalClient(transport).allowOnce(
        _request(expiresAt: _now.subtract(const Duration(seconds: 1))),
      ),
      throwsA(
        isA<ApprovalClientException>().having(
          (error) => error.kind,
          'kind',
          ApprovalClientFailureKind.requestExpired,
        ),
      ),
    );

    expect(transport.calls, 0);
  });

  test('inactive session fails before transport', () async {
    final transport = FakeApprovalTransport(
      (request) async => _success(request),
    );

    final sessions = ClientSessionManager();

    await expectLater(
      _approvalClient(transport, sessions: sessions).allowOnce(_request()),
      throwsA(isA<SessionUnavailableException>()),
    );

    expect(transport.calls, 0);
  });

  test('pending request cannot be revoked', () async {
    final transport = FakeApprovalTransport(
      (request) async => _success(request),
    );

    await expectLater(
      _approvalClient(transport).revoke(_request()),
      throwsA(
        isA<ApprovalClientException>().having(
          (error) => error.kind,
          'kind',
          ApprovalClientFailureKind.invalidState,
        ),
      ),
    );

    expect(transport.calls, 0);
  });

  test('malformed fingerprint is rejected by request model', () {
    expect(
      () => ApprovalRequestModel(
        requestId: 'request-1',
        requestFingerprint: 'not-a-valid-fingerprint',
        toolId: 'tool',
        capability: 'capability',
        riskLevel: 'high',
        privilegeLevel: 'admin',
        reason: 'reason',
        target: 'target',
        actionDescription: 'description',
        scope: const [],
        createdAt: _now,
        expiresAt: _now.add(const Duration(minutes: 1)),
        status: ApprovalRequestStatus.pending,
      ),
      throwsArgumentError,
    );
  });
}
