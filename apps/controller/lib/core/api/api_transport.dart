import 'api_models.dart';

enum ApiTransportFailureKind { connection, offline, protocol }

class ApiTransportException implements Exception {
  const ApiTransportException({required this.kind, required this.safeToRetry});

  final ApiTransportFailureKind kind;
  final bool safeToRetry;
}

abstract interface class ApiTransport {
  Future<Object?> send(ApiRequestModel request, {required Duration timeout});
}
