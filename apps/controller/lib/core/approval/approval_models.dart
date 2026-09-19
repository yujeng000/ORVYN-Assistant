enum ApprovalRequestStatus {
  pending,
  approved,
  denied,
  expired,
  revoked,
  executing,
  completed,
  failed,
}

class ApprovalScopeItem {
  ApprovalScopeItem({required this.name, required this.value}) {
    if (name.trim().isEmpty) {
      throw ArgumentError('Approval scope name must not be empty.');
    }

    if (value != null &&
        value is! String &&
        value is! int &&
        value is! double &&
        value is! bool) {
      throw ArgumentError('Approval scope value must be an API scalar.');
    }
  }

  final String name;
  final Object? value;
}

class ApprovalRequestModel {
  ApprovalRequestModel({
    required this.requestId,
    required this.requestFingerprint,
    required this.toolId,
    required this.capability,
    required this.riskLevel,
    required this.privilegeLevel,
    required this.reason,
    required this.target,
    required this.actionDescription,
    required List<ApprovalScopeItem> scope,
    required this.createdAt,
    required this.expiresAt,
    required this.status,
  }) : scope = List.unmodifiable(scope) {
    for (final value in <String>[
      requestId,
      requestFingerprint,
      toolId,
      capability,
      riskLevel,
      privilegeLevel,
      reason,
      target,
      actionDescription,
    ]) {
      if (value.trim().isEmpty) {
        throw ArgumentError('Approval request fields must not be empty.');
      }
    }

    final fingerprintPattern = RegExp(r'^[0-9a-f]{64}$');

    if (!fingerprintPattern.hasMatch(requestFingerprint)) {
      throw ArgumentError('Approval request fingerprint must be SHA-256 hex.');
    }

    if (!createdAt.isUtc || !expiresAt.isUtc) {
      throw ArgumentError('Approval request timestamps must be UTC.');
    }

    if (!expiresAt.isAfter(createdAt)) {
      throw ArgumentError('Approval expiration must be after creation.');
    }

    final scopeNames = <String>{};

    for (final item in this.scope) {
      if (!scopeNames.add(item.name)) {
        throw ArgumentError('Duplicate approval scope names are not allowed.');
      }
    }
  }

  final String requestId;
  final String requestFingerprint;

  /// Display-only metadata received from the trusted server.
  ///
  /// The APK must never use these fields as authority when sending a
  /// privilege decision back to ORVYN.
  final String toolId;
  final String capability;
  final String riskLevel;
  final String privilegeLevel;
  final String reason;
  final String target;
  final String actionDescription;
  final List<ApprovalScopeItem> scope;

  final DateTime createdAt;
  final DateTime expiresAt;
  final ApprovalRequestStatus status;

  bool isExpiredAt(DateTime now) {
    return !expiresAt.isAfter(now.toUtc());
  }

  bool isPendingAt(DateTime now) {
    return status == ApprovalRequestStatus.pending && !isExpiredAt(now);
  }

  bool canRevokeAt(DateTime now) {
    if (isExpiredAt(now)) {
      return false;
    }

    return status == ApprovalRequestStatus.approved ||
        status == ApprovalRequestStatus.executing;
  }
}
