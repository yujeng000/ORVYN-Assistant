import 'package:controller/core/api/api_client.dart';
import 'package:controller/core/api/api_models.dart';
import 'package:controller/core/api/api_transport.dart';
import 'package:flutter_test/flutter_test.dart';

final _now = DateTime.utc(2026, 9, 18, 7);

class FakeTransport implements ApiTransport {
  FakeTransport(this.handler);

  final Future<Object?> Function(ApiRequestModel request) handler;

  int calls = 0;

  @override
  Future<Object?> send(ApiRequestModel request, {required Duration timeout}) {
    calls += 1;
    return handler(request);
  }
}

ApiResponseModel _success(ApiRequestModel request) {
  return ApiResponseModel(
    protocolVersion: '1.0',
    requestId: request.requestId,
    status: ApiStatus.success,
    timestamp: _now,
  );
}

ApiClient _client(ApiTransport transport) {
  return ApiClient(
    transport: transport,
    requestIdFactory: () => 'request-1',
    correlationIdFactory: () => 'correlation-1',
    clock: () => _now,
    requestTimeout: const Duration(milliseconds: 100),
    maxReadAttempts: 2,
  );
}

void main() {
  test('authenticated request model is sent with IDs', () async {
    late ApiRequestModel captured;

    final transport = FakeTransport((request) async {
      captured = request;
      return _success(request);
    });

    final response = await _client(transport).send(
      clientId: 'apk-device-1',
      sessionId: 'session-1',
      action: 'api.status.read',
    );

    expect(response.status, ApiStatus.success);
    expect(captured.requestId, 'request-1');
    expect(captured.correlationId, 'correlation-1');
    expect(captured.clientId, 'apk-device-1');
    expect(captured.sessionId, 'session-1');
  });

  test('malformed response fails closed', () async {
    final transport = FakeTransport(
      (_) async => <String, Object?>{'invalid': true},
    );

    expect(
      () => _client(transport).send(
        clientId: 'apk-device-1',
        sessionId: 'session-1',
        action: 'api.status.read',
      ),
      throwsA(
        isA<ApiClientException>().having(
          (error) => error.kind,
          'kind',
          ApiClientFailureKind.malformedResponse,
        ),
      ),
    );
  });

  test('response request ID mismatch fails closed', () async {
    final transport = FakeTransport(
      (_) async => ApiResponseModel(
        protocolVersion: '1.0',
        requestId: 'different-request',
        status: ApiStatus.success,
        timestamp: _now,
      ),
    );

    expect(
      () => _client(transport).send(
        clientId: 'apk-device-1',
        sessionId: 'session-1',
        action: 'api.status.read',
      ),
      throwsA(
        isA<ApiClientException>().having(
          (error) => error.kind,
          'kind',
          ApiClientFailureKind.requestMismatch,
        ),
      ),
    );
  });

  test('safe read retries only to bounded limit', () async {
    final transport = FakeTransport(
      (_) async => throw const ApiTransportException(
        kind: ApiTransportFailureKind.connection,
        safeToRetry: true,
      ),
    );

    await expectLater(
      _client(transport).send(
        clientId: 'apk-device-1',
        sessionId: 'session-1',
        action: 'api.status.read',
        retryMode: ApiRetryMode.safeRead,
      ),
      throwsA(isA<ApiClientException>()),
    );

    expect(transport.calls, 2);
  });

  test('non-idempotent request is never auto retried', () async {
    final transport = FakeTransport(
      (_) async => throw const ApiTransportException(
        kind: ApiTransportFailureKind.connection,
        safeToRetry: true,
      ),
    );

    await expectLater(
      _client(transport).send(
        clientId: 'apk-device-1',
        sessionId: 'session-1',
        action: 'api.privilege.approve',
      ),
      throwsA(isA<ApiClientException>()),
    );

    expect(transport.calls, 1);
  });
}
