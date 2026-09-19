import 'package:flutter/material.dart';

import '../../core/api/api_models.dart';
import '../../core/approval/approval_models.dart';
import 'approval_request_card.dart';
import 'approval_screen_controller.dart';

class ApprovalScreen extends StatefulWidget {
  const ApprovalScreen({
    required this.controller,
    required this.clock,
    super.key,
  });

  final ApprovalScreenController controller;
  final DateTime Function() clock;

  @override
  State<ApprovalScreen> createState() => _ApprovalScreenState();
}

class _ApprovalScreenState extends State<ApprovalScreen> {
  ApprovalRequestModel? _request;
  int _pendingCount = 0;

  bool _loading = true;
  bool _processing = false;
  bool _failed = false;

  @override
  void initState() {
    super.initState();
    _refresh();
  }

  Future<void> _refresh() async {
    if (mounted) {
      setState(() {
        _loading = true;
        _failed = false;
      });
    }

    try {
      final result = await widget.controller.readPending();

      if (!mounted) {
        return;
      }

      setState(() {
        _request = result.request;
        _pendingCount = result.pendingCount;
        _loading = false;
        _failed = false;
      });
    } catch (_) {
      if (!mounted) {
        return;
      }

      setState(() {
        _request = null;
        _pendingCount = 0;
        _loading = false;
        _failed = true;
      });
    }
  }

  Future<void> _performDecision(
    Future<ApiResponseModel> Function(ApprovalRequestModel request) operation,
  ) async {
    final request = _request;

    if (request == null || _processing) {
      return;
    }

    setState(() {
      _processing = true;
      _failed = false;
    });

    try {
      final response = await operation(request);

      if (response.status != ApiStatus.success) {
        throw const _ApprovalDecisionRejected();
      }

      if (!mounted) {
        return;
      }

      setState(() {
        _processing = false;
      });

      await _refresh();
    } catch (_) {
      if (!mounted) {
        return;
      }

      setState(() {
        _processing = false;
        _failed = true;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('Approvals'),
        actions: [
          IconButton(
            tooltip: 'Refresh',
            onPressed: _loading || _processing ? null : _refresh,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: _buildBody(),
    );
  }

  Widget _buildBody() {
    if (_loading) {
      return const Center(child: CircularProgressIndicator());
    }

    if (_failed) {
      return Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              const Icon(Icons.error_outline),
              const SizedBox(height: 12),
              const Text(
                'Approval data could not be loaded or processed safely.',
                textAlign: TextAlign.center,
              ),
              const SizedBox(height: 16),
              FilledButton(
                onPressed: _processing ? null : _refresh,
                child: const Text('Retry'),
              ),
            ],
          ),
        ),
      );
    }

    final request = _request;

    if (request == null) {
      return const Center(child: Text('No pending approvals.'));
    }

    return Stack(
      children: [
        ListView(
          padding: const EdgeInsets.all(16),
          children: [
            Text(
              'Pending approvals: $_pendingCount',
              style: Theme.of(context).textTheme.titleMedium,
            ),
            const SizedBox(height: 12),
            ApprovalRequestCard(
              request: request,
              now: widget.clock().toUtc(),
              onAllowOnce: _processing
                  ? null
                  : () => _performDecision(widget.controller.allowOnce),
              onDeny: _processing
                  ? null
                  : () => _performDecision(widget.controller.deny),
              onRevoke: _processing
                  ? null
                  : () => _performDecision(widget.controller.revoke),
            ),
          ],
        ),
        if (_processing)
          const Align(
            alignment: Alignment.topCenter,
            child: LinearProgressIndicator(),
          ),
      ],
    );
  }
}

class _ApprovalDecisionRejected implements Exception {
  const _ApprovalDecisionRejected();
}
