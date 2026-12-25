import 'package:flutter/material.dart';

import '../approval/approval_screen.dart';
import '../approval/approval_screen_controller.dart';

class ControllerHomeScreen extends StatelessWidget {
  const ControllerHomeScreen({
    required this.clock,
    this.approvalController,
    super.key,
  });

  final DateTime Function() clock;
  final ApprovalScreenController? approvalController;

  @override
  Widget build(BuildContext context) {
    final approvalsAvailable = approvalController != null;

    return Scaffold(
      appBar: AppBar(title: const Text('ALCYONE Controller')),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          Text(
            'Secure Controller',
            style: Theme.of(context).textTheme.headlineSmall,
          ),
          const SizedBox(height: 8),
          const Text('Remote control interface for the ALCYONE Home Server.'),
          const SizedBox(height: 24),
          const _StatusCard(
            title: 'Home Server',
            status: 'Not connected',
            description: 'No production transport is configured in this build.',
          ),
          const SizedBox(height: 12),
          const _StatusCard(
            title: 'ALCYONE',
            status: 'Unknown',
            description:
                'Runtime status is unavailable until an authenticated '
                'server connection is configured.',
          ),
          const SizedBox(height: 12),
          const _StatusCard(
            title: 'Agents',
            status: 'Unknown',
            description:
                'Agent status is obtained only through the Home Server.',
          ),
          const SizedBox(height: 12),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    'Privileged approvals',
                    style: Theme.of(context).textTheme.titleMedium,
                  ),
                  const SizedBox(height: 8),
                  Text(
                    approvalsAvailable
                        ? 'Authenticated approval interface is available.'
                        : 'Approval API transport is not configured '
                              'on this build.',
                  ),
                  const SizedBox(height: 16),
                  FilledButton.icon(
                    onPressed: approvalsAvailable
                        ? () => _openApprovals(context)
                        : null,
                    icon: const Icon(Icons.verified_user_outlined),
                    label: const Text('Open approvals'),
                  ),
                ],
              ),
            ),
          ),
          const SizedBox(height: 24),
          const Text(
            'The controller does not grant privileges. '
            'Authorization remains enforced by the ALCYONE Home Server.',
          ),
        ],
      ),
    );
  }

  Future<void> _openApprovals(BuildContext context) async {
    final controller = approvalController;

    if (controller == null) {
      return;
    }

    await Navigator.of(context).push<void>(
      MaterialPageRoute<void>(
        builder: (_) => ApprovalScreen(controller: controller, clock: clock),
      ),
    );
  }
}

class _StatusCard extends StatelessWidget {
  const _StatusCard({
    required this.title,
    required this.status,
    required this.description,
  });

  final String title;
  final String status;
  final String description;

  @override
  Widget build(BuildContext context) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(title, style: Theme.of(context).textTheme.titleMedium),
            const SizedBox(height: 6),
            Text('Status: $status'),
            const SizedBox(height: 6),
            Text(description),
          ],
        ),
      ),
    );
  }
}
