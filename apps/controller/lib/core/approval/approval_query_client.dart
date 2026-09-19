import '../api/api_client.dart';
import '../api/api_models.dart';
import '../session/session_manager.dart';
import 'approval_models.dart';

enum ApprovalQueryFailureKind { apiRejected, malformedResponse }

class ApprovalQueryException implements Exception {
  const ApprovalQueryException(this.kind);

  final ApprovalQueryFailureKind kind;
}

class PendingApprovalQueryResult {
  const PendingApprovalQueryResult({
    required this.pendingCount,
    required this.request,
  });

  final int pendingCount;
  final ApprovalRequestModel? request;

  bool get hasPending => request != null;
}

class ApprovalQueryClient {
  factory ApprovalQueryClient({
    required ApiClient apiClient,
    required ClientSessionManager sessions,
    required String clientId,
    required UtcClock clock,
  }) {
    if (clientId.trim().isEmpty) {
      throw ArgumentError('Approval query client identity must not be empty.');
    }

    return ApprovalQueryClient._(apiClient, sessions, clientId, clock);
  }

  const ApprovalQueryClient._(
    this._apiClient,
    this._sessions,
    this._clientId,
    this._clock,
  );

  static const String _pendingReadAction = 'api.privilege.pending.read';

  final ApiClient _apiClient;
  final ClientSessionManager _sessions;
  final String _clientId;
  final UtcClock _clock;

  Future<PendingApprovalQueryResult> readPending() async {
    final now = _clock().toUtc();

    final session = _sessions.requireActive(clientId: _clientId, now: now);

    final response = await _apiClient.send(
      clientId: _clientId,
      sessionId: session.sessionId,
      action: _pendingReadAction,
      retryMode: ApiRetryMode.safeRead,
    );

    if (response.protocolVersion != _apiClient.protocolVersion) {
      throw const ApprovalQueryException(
        ApprovalQueryFailureKind.malformedResponse,
      );
    }

    if (response.status != ApiStatus.success) {
      throw const ApprovalQueryException(ApprovalQueryFailureKind.apiRejected);
    }

    return _parseResponse(response.result, now: now);
  }

  static PendingApprovalQueryResult _parseResponse(
    List<ApiParameter> parameters, {
    required DateTime now,
  }) {
    final fields = <String, Object?>{};

    for (final parameter in parameters) {
      if (fields.containsKey(parameter.name)) {
        throw const ApprovalQueryException(
          ApprovalQueryFailureKind.malformedResponse,
        );
      }

      fields[parameter.name] = parameter.value;
    }

    if (fields.containsKey('error')) {
      throw const ApprovalQueryException(
        ApprovalQueryFailureKind.malformedResponse,
      );
    }

    final pending = fields['pending'];
    final pendingCount = fields['pending_count'];

    if (pending is! bool || pendingCount is! int || pendingCount < 0) {
      throw const ApprovalQueryException(
        ApprovalQueryFailureKind.malformedResponse,
      );
    }

    if (!pending) {
      if (pendingCount != 0 ||
          fields.length != 2 ||
          !fields.containsKey('pending') ||
          !fields.containsKey('pending_count')) {
        throw const ApprovalQueryException(
          ApprovalQueryFailureKind.malformedResponse,
        );
      }

      return const PendingApprovalQueryResult(pendingCount: 0, request: null);
    }

    if (pendingCount < 1) {
      throw const ApprovalQueryException(
        ApprovalQueryFailureKind.malformedResponse,
      );
    }

    final scopeCount = fields['scope_count'];

    if (scopeCount is! int || scopeCount < 0) {
      throw const ApprovalQueryException(
        ApprovalQueryFailureKind.malformedResponse,
      );
    }

    final expectedNames = <String>{
      'pending',
      'pending_count',
      'request_id',
      'request_fingerprint',
      'tool_id',
      'capability',
      'risk_level',
      'privilege_level',
      'reason',
      'target',
      'action_description',
      'status',
      'created_at',
      'expires_at',
      'scope_count',
    };

    for (var index = 0; index < scopeCount; index++) {
      expectedNames
        ..add('scope_${index}_name')
        ..add('scope_${index}_value');
    }

    if (fields.length != expectedNames.length ||
        !fields.keys.every(expectedNames.contains)) {
      throw const ApprovalQueryException(
        ApprovalQueryFailureKind.malformedResponse,
      );
    }

    String requireString(String name) {
      final value = fields[name];

      if (value is! String || value.trim().isEmpty) {
        throw const ApprovalQueryException(
          ApprovalQueryFailureKind.malformedResponse,
        );
      }

      return value;
    }

    final statusValue = requireString('status');

    if (statusValue != 'pending') {
      throw const ApprovalQueryException(
        ApprovalQueryFailureKind.malformedResponse,
      );
    }

    final createdAt = DateTime.tryParse(requireString('created_at'));
    final expiresAt = DateTime.tryParse(requireString('expires_at'));

    if (createdAt == null ||
        expiresAt == null ||
        !createdAt.isUtc ||
        !expiresAt.isUtc) {
      throw const ApprovalQueryException(
        ApprovalQueryFailureKind.malformedResponse,
      );
    }

    final scope = <ApprovalScopeItem>[];

    for (var index = 0; index < scopeCount; index++) {
      final name = requireString('scope_${index}_name');
      final value = fields['scope_${index}_value'];

      try {
        scope.add(ApprovalScopeItem(name: name, value: value));
      } on ArgumentError {
        throw const ApprovalQueryException(
          ApprovalQueryFailureKind.malformedResponse,
        );
      }
    }

    try {
      final request = ApprovalRequestModel(
        requestId: requireString('request_id'),
        requestFingerprint: requireString('request_fingerprint'),
        toolId: requireString('tool_id'),
        capability: requireString('capability'),
        riskLevel: requireString('risk_level'),
        privilegeLevel: requireString('privilege_level'),
        reason: requireString('reason'),
        target: requireString('target'),
        actionDescription: requireString('action_description'),
        scope: scope,
        createdAt: createdAt,
        expiresAt: expiresAt,
        status: ApprovalRequestStatus.pending,
      );

      if (!request.isPendingAt(now)) {
        throw const ApprovalQueryException(
          ApprovalQueryFailureKind.malformedResponse,
        );
      }

      return PendingApprovalQueryResult(
        pendingCount: pendingCount,
        request: request,
      );
    } on ApprovalQueryException {
      rethrow;
    } on ArgumentError {
      throw const ApprovalQueryException(
        ApprovalQueryFailureKind.malformedResponse,
      );
    }
  }
}
