import 'dart:async';

import 'api_models.dart';
import 'api_transport.dart';

enum ApiRetryMode { none, safeRead }

enum ApiClientFailureKind {
  timeout,
  offline,
  connection,
  malformedResponse,
  requestMismatch,
}

class ApiClientException implements Exception {
  const ApiClientException(this.kind);

  final ApiClientFailureKind kind;
}

typedef StringFactory = String Function();
typedef UtcClock = DateTime Function();

class ApiClient {
  factory ApiClient({
    required ApiTransport transport,
    required StringFactory requestIdFactory,
    required StringFactory correlationIdFactory,
    required UtcClock clock,
    String protocolVersion = '1.0',
    Duration requestTimeout = const Duration(seconds: 10),
    int maxReadAttempts = 2,
  }) {
    if (maxReadAttempts < 1 || maxReadAttempts > 3) {
      throw ArgumentError('maxReadAttempts must be between 1 and 3.');
    }

    if (requestTimeout <= Duration.zero) {
      throw ArgumentError('requestTimeout must be positive.');
    }

    return ApiClient._(
      transport: transport,
      requestIdFactory: requestIdFactory,
      correlationIdFactory: correlationIdFactory,
      clock: clock,
      protocolVersion: protocolVersion,
      requestTimeout: requestTimeout,
      maxReadAttempts: maxReadAttempts,
    );
  }

  const ApiClient._({
    required this._transport,
    required this._requestIdFactory,
    required this._correlationIdFactory,
    required this._clock,
    required this.protocolVersion,
    required this.requestTimeout,
    required this.maxReadAttempts,
  });

  final ApiTransport _transport;
  final StringFactory _requestIdFactory;
  final StringFactory _correlationIdFactory;
  final UtcClock _clock;

  final String protocolVersion;
  final Duration requestTimeout;
  final int maxReadAttempts;

  Future<ApiResponseModel> send({
    required String clientId,
    required String sessionId,
    required String action,
    ApiPayload? payload,
    ApiRetryMode retryMode = ApiRetryMode.none,
  }) async {
    final request = ApiRequestModel(
      protocolVersion: protocolVersion,
      requestId: _requestIdFactory(),
      correlationId: _correlationIdFactory(),
      clientId: clientId,
      sessionId: sessionId,
      timestamp: _clock().toUtc(),
      action: action,
      payload: payload,
    );

    final allowedAttempts = retryMode == ApiRetryMode.safeRead
        ? maxReadAttempts
        : 1;

    for (var attempt = 1; attempt <= allowedAttempts; attempt++) {
      try {
        final rawResponse = await _transport
            .send(request, timeout: requestTimeout)
            .timeout(requestTimeout);

        if (rawResponse is! ApiResponseModel) {
          throw const ApiClientException(
            ApiClientFailureKind.malformedResponse,
          );
        }

        if (rawResponse.requestId != request.requestId) {
          throw const ApiClientException(ApiClientFailureKind.requestMismatch);
        }

        return rawResponse;
      } on TimeoutException {
        if (attempt == allowedAttempts) {
          throw const ApiClientException(ApiClientFailureKind.timeout);
        }
      } on ApiTransportException catch (error) {
        final canRetry =
            retryMode == ApiRetryMode.safeRead &&
            error.safeToRetry &&
            attempt < allowedAttempts;

        if (canRetry) {
          continue;
        }

        throw ApiClientException(
          error.kind == ApiTransportFailureKind.offline
              ? ApiClientFailureKind.offline
              : ApiClientFailureKind.connection,
        );
      }
    }

    throw const ApiClientException(ApiClientFailureKind.connection);
  }
}
