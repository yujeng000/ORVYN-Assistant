enum ApiStatus { success, denied, error, rateLimited }

enum ApiErrorCode {
  invalidRequest,
  authenticationFailed,
  authorizationDenied,
  policyDenied,
  rateLimited,
  toolNotFound,
  internalError,
}

class ApiParameter {
  const ApiParameter({required this.name, required this.value})
    : assert(name != '');

  final String name;
  final Object? value;
}

class ApiPayload {
  ApiPayload({List<ApiParameter> parameters = const []})
    : parameters = List.unmodifiable(parameters) {
    final names = <String>{};

    for (final parameter in this.parameters) {
      if (!names.add(parameter.name)) {
        throw ArgumentError('Duplicate API parameter names are not allowed.');
      }
    }
  }

  final List<ApiParameter> parameters;
}

class ApiRequestModel {
  ApiRequestModel({
    required this.protocolVersion,
    required this.requestId,
    required this.correlationId,
    required this.clientId,
    required this.sessionId,
    required this.timestamp,
    required this.action,
    ApiPayload? payload,
  }) : payload = payload ?? ApiPayload() {
    if (protocolVersion.isEmpty ||
        requestId.isEmpty ||
        correlationId.isEmpty ||
        clientId.isEmpty ||
        sessionId.isEmpty ||
        action.isEmpty) {
      throw ArgumentError('API request identifiers must not be empty.');
    }

    if (!timestamp.isUtc) {
      throw ArgumentError('API request timestamp must be UTC.');
    }
  }

  final String protocolVersion;
  final String requestId;

  /// Client-side correlation metadata.
  ///
  /// Phase 6 currently makes request_id authoritative on the server.
  /// This field is not yet claimed to be part of a real wire protocol.
  final String correlationId;

  final String clientId;
  final String sessionId;
  final DateTime timestamp;
  final String action;
  final ApiPayload payload;
}

class ApiResponseModel {
  ApiResponseModel({
    required this.protocolVersion,
    required this.requestId,
    required this.status,
    required this.timestamp,
    List<ApiParameter> result = const [],
    this.errorCode,
    this.errorMessage,
  }) : result = List.unmodifiable(result) {
    if (protocolVersion.isEmpty || requestId.isEmpty) {
      throw ArgumentError('API response identifiers must not be empty.');
    }

    if (!timestamp.isUtc) {
      throw ArgumentError('API response timestamp must be UTC.');
    }
  }

  final String protocolVersion;
  final String requestId;
  final ApiStatus status;
  final DateTime timestamp;
  final List<ApiParameter> result;
  final ApiErrorCode? errorCode;
  final String? errorMessage;
}
