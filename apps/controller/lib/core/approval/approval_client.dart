import '../api/api_client.dart';
import '../api/api_models.dart';
import '../session/session_manager.dart';
import 'approval_models.dart';

enum ApprovalClientFailureKind { requestExpired, invalidState }

class ApprovalClientException implements Exception {
  const ApprovalClientException(this.kind);

  final ApprovalClientFailureKind kind;
}

enum ApprovalDecision { allowOnce, deny, revoke }

class ApprovalClient {
  factory ApprovalClient({
    required ApiClient apiClient,
    required ClientSessionManager sessions,
    required String clientId,
    required UtcClock clock,
  }) {
    if (clientId.trim().isEmpty) {
      throw ArgumentError('Approval client identity must not be empty.');
    }

    return ApprovalClient._(apiClient, sessions, clientId, clock);
  }

  const ApprovalClient._(
    this._apiClient,
    this._sessions,
    this._clientId,
    this._clock,
  );

  static const String _approveAction = 'api.privilege.approve';
  static const String _denyAction = 'api.privilege.deny';
  static const String _revokeAction = 'api.privilege.revoke';

  final ApiClient _apiClient;
  final ClientSessionManager _sessions;
  final String _clientId;
  final UtcClock _clock;

  Future<ApiResponseModel> allowOnce(ApprovalRequestModel request) {
    return _sendDecision(request, decision: ApprovalDecision.allowOnce);
  }

  Future<ApiResponseModel> deny(ApprovalRequestModel request) {
    return _sendDecision(request, decision: ApprovalDecision.deny);
  }

  Future<ApiResponseModel> revoke(ApprovalRequestModel request) {
    return _sendDecision(request, decision: ApprovalDecision.revoke);
  }

  Future<ApiResponseModel> _sendDecision(
    ApprovalRequestModel request, {
    required ApprovalDecision decision,
  }) async {
    final now = _clock().toUtc();

    if (request.isExpiredAt(now)) {
      throw const ApprovalClientException(
        ApprovalClientFailureKind.requestExpired,
      );
    }

    final validState = switch (decision) {
      ApprovalDecision.allowOnce ||
      ApprovalDecision.deny => request.status == ApprovalRequestStatus.pending,
      ApprovalDecision.revoke => request.canRevokeAt(now),
    };

    if (!validState) {
      throw const ApprovalClientException(
        ApprovalClientFailureKind.invalidState,
      );
    }

    final session = _sessions.requireActive(clientId: _clientId, now: now);

    final action = switch (decision) {
      ApprovalDecision.allowOnce => _approveAction,
      ApprovalDecision.deny => _denyAction,
      ApprovalDecision.revoke => _revokeAction,
    };

    final decisionValue = switch (decision) {
      ApprovalDecision.allowOnce => 'allow_once',
      ApprovalDecision.deny => 'deny',
      ApprovalDecision.revoke => 'revoke',
    };

    return _apiClient.send(
      clientId: _clientId,
      sessionId: session.sessionId,
      action: action,
      retryMode: ApiRetryMode.none,
      payload: ApiPayload(
        parameters: [
          ApiParameter(name: 'request_id', value: request.requestId),
          ApiParameter(
            name: 'request_fingerprint',
            value: request.requestFingerprint,
          ),
          ApiParameter(name: 'decision', value: decisionValue),
        ],
      ),
    );
  }
}
