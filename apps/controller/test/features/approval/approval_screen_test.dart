import 'package:controller/core/api/api_models.dart';
import 'package:controller/core/approval/approval_models.dart';
import 'package:controller/core/approval/approval_query_client.dart';
import 'package:controller/features/approval/approval_screen.dart';
import 'package:controller/features/approval/approval_screen_controller.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

final _now = DateTime.utc(2026, 9, 19, 2);

const _fingerprint =
    'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

ApprovalRequestModel _request({
  ApprovalRequestStatus status = ApprovalRequestStatus.pending,
}) {
  return ApprovalRequestModel(
    requestId: 'privilege-1',
    requestFingerprint: _fingerprint,
    toolId: 'system.controlled.test',
    capability: 'system.controlled.capability',
    riskLevel: 'high',
    privilegeLevel: 'admin',
    reason: 'Explicit user approval required.',
    target: 'PC-01',
    actionDescription: 'Perform controlled action.',
    scope: [ApprovalScopeItem(name: 'resource', value: 'test-resource')],
    createdAt: _now.subtract(const Duration(minutes: 1)),
    expiresAt: _now.add(const Duration(minutes: 5)),
    status: status,
  );
}

ApiResponseModel _successResponse() {
  return ApiResponseModel(
    protocolVersion: '1.0',
    requestId: 'api-request-1',
    status: ApiStatus.success,
    timestamp: _now,
  );
}

ApiResponseModel _deniedResponse() {
  return ApiResponseModel(
    protocolVersion: '1.0',
    requestId: 'api-request-1',
    status: ApiStatus.denied,
    timestamp: _now,
  );
}

class _FakeController implements ApprovalScreenController {
  _FakeController({required this._reads, ApiResponseModel? decisionResponse})
    : _decisionResponse = decisionResponse ?? _successResponse();

  final List<PendingApprovalQueryResult> _reads;
  final ApiResponseModel _decisionResponse;

  int readCalls = 0;
  int allowCalls = 0;
  int denyCalls = 0;
  int revokeCalls = 0;

  bool failRead = false;

  @override
  Future<PendingApprovalQueryResult> readPending() async {
    readCalls += 1;

    if (failRead) {
      throw StateError('SECRET_INTERNAL_ERROR_SHOULD_NOT_BE_DISPLAYED');
    }

    if (_reads.isEmpty) {
      return const PendingApprovalQueryResult(pendingCount: 0, request: null);
    }

    return _reads.removeAt(0);
  }

  @override
  Future<ApiResponseModel> allowOnce(ApprovalRequestModel request) async {
    allowCalls += 1;
    return _decisionResponse;
  }

  @override
  Future<ApiResponseModel> deny(ApprovalRequestModel request) async {
    denyCalls += 1;
    return _decisionResponse;
  }

  @override
  Future<ApiResponseModel> revoke(ApprovalRequestModel request) async {
    revokeCalls += 1;
    return _decisionResponse;
  }
}

Widget _app(ApprovalScreenController controller) {
  return MaterialApp(
    home: ApprovalScreen(controller: controller, clock: () => _now),
  );
}

void main() {
  testWidgets('loads and displays pending approval', (tester) async {
    final controller = _FakeController(
      reads: [PendingApprovalQueryResult(pendingCount: 1, request: _request())],
    );

    await tester.pumpWidget(_app(controller));
    await tester.pumpAndSettle();

    expect(find.text('Pending approvals: 1'), findsOneWidget);
    expect(find.text('privilege-1'), findsOneWidget);
    expect(controller.readCalls, 1);
  });

  testWidgets('shows empty state when no approval is pending', (tester) async {
    final controller = _FakeController(
      reads: [
          const PendingApprovalQueryResult(
            pendingCount: 0,
            request: null,
          ),
        ],
    );

    await tester.pumpWidget(_app(controller));
    await tester.pumpAndSettle();

    expect(find.text('No pending approvals.'), findsOneWidget);
  });

  testWidgets('load failure exposes only safe error message', (tester) async {
    final controller = _FakeController(reads: const [])..failRead = true;

    await tester.pumpWidget(_app(controller));
    await tester.pumpAndSettle();

    expect(
      find.text('Approval data could not be loaded or processed safely.'),
      findsOneWidget,
    );

    expect(
      find.text('SECRET_INTERNAL_ERROR_SHOULD_NOT_BE_DISPLAYED'),
      findsNothing,
    );
  });

  testWidgets('allow once sends decision then refreshes', (tester) async {
    final controller = _FakeController(
      reads: [
        PendingApprovalQueryResult(pendingCount: 1, request: _request()),
        const PendingApprovalQueryResult(pendingCount: 0, request: null),
      ],
    );

    await tester.pumpWidget(_app(controller));
    await tester.pumpAndSettle();

    final allow = find.text('Allow once');

    await tester.ensureVisible(allow);
    await tester.pumpAndSettle();
    await tester.tap(allow);
    await tester.pumpAndSettle();

    expect(controller.allowCalls, 1);
    expect(controller.readCalls, 2);

    expect(find.text('No pending approvals.'), findsOneWidget);
  });

  testWidgets('deny sends decision then refreshes', (tester) async {
    final controller = _FakeController(
      reads: [
        PendingApprovalQueryResult(pendingCount: 1, request: _request()),
        const PendingApprovalQueryResult(pendingCount: 0, request: null),
      ],
    );

    await tester.pumpWidget(_app(controller));
    await tester.pumpAndSettle();

    final deny = find.text('Deny');

    await tester.ensureVisible(deny);
    await tester.pumpAndSettle();
    await tester.tap(deny);
    await tester.pumpAndSettle();

    expect(controller.denyCalls, 1);
    expect(controller.readCalls, 2);
  });

  testWidgets('revoke is wired for revocable request states', (tester) async {
    final controller = _FakeController(
      reads: [
        PendingApprovalQueryResult(
          pendingCount: 1,
          request: _request(status: ApprovalRequestStatus.approved),
        ),
        const PendingApprovalQueryResult(pendingCount: 0, request: null),
      ],
    );

    await tester.pumpWidget(_app(controller));
    await tester.pumpAndSettle();

    final revoke = find.text('Revoke approval');

    await tester.ensureVisible(revoke);
    await tester.pumpAndSettle();
    await tester.tap(revoke);
    await tester.pumpAndSettle();

    expect(controller.revokeCalls, 1);
  });

  testWidgets('rejected decision fails closed', (tester) async {
    final controller = _FakeController(
      reads: [PendingApprovalQueryResult(pendingCount: 1, request: _request())],
      decisionResponse: _deniedResponse(),
    );

    await tester.pumpWidget(_app(controller));
    await tester.pumpAndSettle();

    final allow = find.text('Allow once');

    await tester.ensureVisible(allow);
    await tester.pumpAndSettle();
    await tester.tap(allow);
    await tester.pumpAndSettle();

    expect(controller.allowCalls, 1);
    expect(controller.readCalls, 1);

    expect(
      find.text('Approval data could not be loaded or processed safely.'),
      findsOneWidget,
    );
  });
}
