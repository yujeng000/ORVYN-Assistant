import 'package:flutter/material.dart';

import '../../core/approval/approval_models.dart';

class ApprovalRequestCard extends StatelessWidget {
  const ApprovalRequestCard({
    required this.request,
    required this.now,
    this.onAllowOnce,
    this.onDeny,
    this.onRevoke,
    super.key,
  });

  final ApprovalRequestModel request;

  /// Injected instead of DateTime.now() so expiry/state rendering remains
  /// deterministic and testable.
  final DateTime now;

  final VoidCallback? onAllowOnce;
  final VoidCallback? onDeny;
  final VoidCallback? onRevoke;

  @override
  Widget build(BuildContext context) {
    final evaluationTime = now.toUtc();
    final canDecide = request.isPendingAt(evaluationTime);
    final canRevoke = request.canRevokeAt(evaluationTime);

    return Card(
      child: Padding(
        padding: const EdgeInsets.all(20),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(
              'Privileged Action Request',
              style: Theme.of(context).textTheme.titleLarge,
            ),
            const SizedBox(height: 16),
            _SecurityField(label: 'Status', value: request.status.name),
            _SecurityField(label: 'Request ID', value: request.requestId),
            _SecurityField(
              label: 'Fingerprint',
              value: request.requestFingerprint,
            ),
            _SecurityField(label: 'Tool', value: request.toolId),
            _SecurityField(label: 'Capability', value: request.capability),
            _SecurityField(label: 'Risk', value: request.riskLevel),
            _SecurityField(label: 'Privilege', value: request.privilegeLevel),
            _SecurityField(label: 'Target', value: request.target),
            _SecurityField(label: 'Reason', value: request.reason),
            _SecurityField(label: 'Action', value: request.actionDescription),
            _SecurityField(
              label: 'Created',
              value: request.createdAt.toIso8601String(),
            ),
            _SecurityField(
              label: 'Expires',
              value: request.expiresAt.toIso8601String(),
            ),
            const SizedBox(height: 12),
            Text('Scope', style: Theme.of(context).textTheme.titleMedium),
            const SizedBox(height: 8),
            if (request.scope.isEmpty)
              const Text('No scope items.')
            else
              ...request.scope.map(
                (item) => _SecurityField(
                  label: item.name,
                  value: item.value?.toString() ?? 'null',
                ),
              ),
            const SizedBox(height: 20),
            if (canDecide)
              Row(
                children: [
                  Expanded(
                    child: OutlinedButton(
                      onPressed: onDeny,
                      child: const Text('Deny'),
                    ),
                  ),
                  const SizedBox(width: 12),
                  Expanded(
                    child: FilledButton(
                      onPressed: onAllowOnce,
                      child: const Text('Allow once'),
                    ),
                  ),
                ],
              ),
            if (canRevoke)
              FilledButton.tonal(
                onPressed: onRevoke,
                child: const Text('Revoke approval'),
              ),
            if (!canDecide && !canRevoke)
              const Text(
                'No approval action is available for this request.',
                textAlign: TextAlign.center,
              ),
          ],
        ),
      ),
    );
  }
}

class _SecurityField extends StatelessWidget {
  const _SecurityField({required this.label, required this.value});

  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 10),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(
            width: 110,
            child: Text(label, style: Theme.of(context).textTheme.labelLarge),
          ),
          const SizedBox(width: 12),
          Expanded(child: SelectableText(value)),
        ],
      ),
    );
  }
}
