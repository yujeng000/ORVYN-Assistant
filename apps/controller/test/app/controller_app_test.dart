import 'package:controller/app/controller_app.dart';
import 'package:controller/core/api/api_models.dart';
import 'package:controller/core/approval/approval_models.dart';
import 'package:controller/core/approval/approval_query_client.dart';
import 'package:controller/features/approval/approval_screen_controller.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

final _now = DateTime.utc(2026, 9, 19, 3);

class _FakeApprovalController implements ApprovalScreenController {
  int readCalls = 0;

  @override
  Future<PendingApprovalQueryResult> readPending() async {
    readCalls += 1;

    return const PendingApprovalQueryResult(pendingCount: 0, request: null);
  }

  @override
  Future<ApiResponseModel> allowOnce(ApprovalRequestModel request) async {
    return _deniedResponse();
  }

  @override
  Future<ApiResponseModel> deny(ApprovalRequestModel request) async {
    return _deniedResponse();
  }

  @override
  Future<ApiResponseModel> revoke(ApprovalRequestModel request) async {
    return _deniedResponse();
  }

  ApiResponseModel _deniedResponse() {
    return ApiResponseModel(
      protocolVersion: '1.0',
      requestId: 'unused',
      status: ApiStatus.denied,
      timestamp: _now,
    );
  }
}

void main() {
  testWidgets('shows honest disconnected state without configured transport', (
    tester,
  ) async {
    await tester.pumpWidget(OrvynControllerApp(clock: () => _now));

    await tester.pumpAndSettle();

    expect(find.text('ALCYONE Controller'), findsOneWidget);

    expect(find.text('Status: Not connected'), findsOneWidget);

    await tester.scrollUntilVisible(
      find.text('Approval API transport is not configured on this build.'),
      250,
    );
    await tester.pumpAndSettle();

    expect(
      find.text('Approval API transport is not configured on this build.'),
      findsOneWidget,
    );
  });

  testWidgets('approval navigation is disabled without controller', (
    tester,
  ) async {
    await tester.pumpWidget(OrvynControllerApp(clock: () => _now));

    await tester.pumpAndSettle();

    await tester.scrollUntilVisible(find.text('Open approvals'), 250);
    await tester.pumpAndSettle();

    final button = tester.widget<FilledButton>(
      find.widgetWithText(FilledButton, 'Open approvals'),
    );

    expect(button.onPressed, isNull);
  });

  testWidgets('configured approval controller opens approval screen', (
    tester,
  ) async {
    final controller = _FakeApprovalController();

    await tester.pumpWidget(
      OrvynControllerApp(clock: () => _now, approvalController: controller),
    );

    await tester.pumpAndSettle();

    await tester.scrollUntilVisible(find.text('Open approvals'), 250);
    await tester.pumpAndSettle();

    final openApprovals = find.text('Open approvals');

    await tester.tap(openApprovals);
    await tester.pumpAndSettle();

    expect(find.text('Approvals'), findsOneWidget);

    expect(find.text('No pending approvals.'), findsOneWidget);

    expect(controller.readCalls, 1);
  });
}
