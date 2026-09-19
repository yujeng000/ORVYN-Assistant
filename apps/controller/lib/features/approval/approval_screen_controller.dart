import '../../core/api/api_models.dart';
import '../../core/approval/approval_client.dart';
import '../../core/approval/approval_models.dart';
import '../../core/approval/approval_query_client.dart';

abstract interface class ApprovalScreenController {
  Future<PendingApprovalQueryResult> readPending();

  Future<ApiResponseModel> allowOnce(ApprovalRequestModel request);

  Future<ApiResponseModel> deny(ApprovalRequestModel request);

  Future<ApiResponseModel> revoke(ApprovalRequestModel request);
}

class LiveApprovalScreenController implements ApprovalScreenController {
  const LiveApprovalScreenController({
    required this._queryClient,
    required this._approvalClient,
  });

  final ApprovalQueryClient _queryClient;
  final ApprovalClient _approvalClient;

  @override
  Future<PendingApprovalQueryResult> readPending() {
    return _queryClient.readPending();
  }

  @override
  Future<ApiResponseModel> allowOnce(ApprovalRequestModel request) {
    return _approvalClient.allowOnce(request);
  }

  @override
  Future<ApiResponseModel> deny(ApprovalRequestModel request) {
    return _approvalClient.deny(request);
  }

  @override
  Future<ApiResponseModel> revoke(ApprovalRequestModel request) {
    return _approvalClient.revoke(request);
  }
}
