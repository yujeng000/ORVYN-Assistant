import 'package:controller/core/approval/approval_models.dart';
import 'package:controller/features/approval/approval_request_card.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

final _now = DateTime.utc(2026, 9, 18, 20);

const _fingerprint =
    'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

ApprovalRequestModel _request({
  ApprovalRequestStatus status = ApprovalRequestStatus.pending,
  DateTime? expiresAt,
}) {
  return ApprovalRequestModel(
    requestId: 'privilege-request-1',
    requestFingerprint: _fingerprint,
    toolId: 'system.controlled.test',
    capability: 'system.controlled.capability',
    riskLevel: 'high',
    privilegeLevel: 'admin',
    reason: 'User confirmation is required.',
    target: 'PC-01',
    actionDescription: 'Perform controlled privileged action.',
    scope: [ApprovalScopeItem(name: 'resource', value: 'test-resource')],
    createdAt: _now.subtract(const Duration(minutes: 1)),
    expiresAt: expiresAt ?? _now.add(const Duration(minutes: 5)),
    status: status,
  );
}

Widget _app(
  ApprovalRequestModel request, {
  VoidCallback? onAllowOnce,
  VoidCallback? onDeny,
  VoidCallback? onRevoke,
}) {
  return MaterialApp(
    home: Scaffold(
      body: SingleChildScrollView(
        child: ApprovalRequestCard(
          request: request,
          now: _now,
          onAllowOnce: onAllowOnce,
          onDeny: onDeny,
          onRevoke: onRevoke,
        ),
      ),
    ),
  );
}

void main() {
  testWidgets(
    'approval card displays security-relevant immutable request fields',
    (tester) async {
      await tester.pumpWidget(_app(_request()));

      expect(find.text('Privileged Action Request'), findsOneWidget);
      expect(find.text('privilege-request-1'), findsOneWidget);
      expect(find.text(_fingerprint), findsOneWidget);
      expect(find.text('system.controlled.test'), findsOneWidget);
      expect(find.text('system.controlled.capability'), findsOneWidget);
      expect(find.text('high'), findsOneWidget);
      expect(find.text('admin'), findsOneWidget);
      expect(find.text('PC-01'), findsOneWidget);
      expect(find.text('User confirmation is required.'), findsOneWidget);
      expect(
        find.text('Perform controlled privileged action.'),
        findsOneWidget,
      );
      expect(find.text('resource'), findsOneWidget);
      expect(find.text('test-resource'), findsOneWidget);
    },
  );

  testWidgets('pending request exposes deny and allow once only', (
    tester,
  ) async {
    await tester.pumpWidget(_app(_request()));

    expect(find.text('Deny'), findsOneWidget);
    expect(find.text('Allow once'), findsOneWidget);
    expect(find.text('Revoke approval'), findsNothing);
  });

  testWidgets('approved request exposes revoke only', (tester) async {
    await tester.pumpWidget(
      _app(_request(status: ApprovalRequestStatus.approved)),
    );

    expect(find.text('Deny'), findsNothing);
    expect(find.text('Allow once'), findsNothing);
    expect(find.text('Revoke approval'), findsOneWidget);
  });

  testWidgets('executing request may expose revoke', (tester) async {
    await tester.pumpWidget(
      _app(_request(status: ApprovalRequestStatus.executing)),
    );

    expect(find.text('Revoke approval'), findsOneWidget);
  });

  testWidgets('expired request exposes no approval action', (tester) async {
    await tester.pumpWidget(
      _app(_request(expiresAt: _now.subtract(const Duration(seconds: 1)))),
    );

    expect(find.text('Deny'), findsNothing);
    expect(find.text('Allow once'), findsNothing);
    expect(find.text('Revoke approval'), findsNothing);

    expect(
      find.text('No approval action is available for this request.'),
      findsOneWidget,
    );
  });

  testWidgets('allow and deny actions invoke callbacks only', (tester) async {
    var allowed = 0;
    var denied = 0;

    await tester.pumpWidget(
      _app(
        _request(),
        onAllowOnce: () => allowed += 1,
        onDeny: () => denied += 1,
      ),
    );

    final allowButton = find.text('Allow once');
    await tester.ensureVisible(allowButton);
    await tester.pumpAndSettle();
    await tester.tap(allowButton);
    await tester.pump();

    expect(allowed, 1);
    expect(denied, 0);

    final denyButton = find.text('Deny');
    await tester.ensureVisible(denyButton);
    await tester.pumpAndSettle();
    await tester.tap(denyButton);
    await tester.pump();

    expect(allowed, 1);
    expect(denied, 1);
  });

  testWidgets('revoke action invokes revoke callback', (tester) async {
    var revoked = 0;

    await tester.pumpWidget(
      _app(
        _request(status: ApprovalRequestStatus.approved),
        onRevoke: () => revoked += 1,
      ),
    );

    final revokeButton = find.text('Revoke approval');
    await tester.ensureVisible(revokeButton);
    await tester.pumpAndSettle();
    await tester.tap(revokeButton);
    await tester.pump();

    expect(revoked, 1);
  });

  testWidgets('approval card has no editable request fields', (tester) async {
    await tester.pumpWidget(_app(_request()));

    expect(find.byType(TextField), findsNothing);
    expect(find.byType(TextFormField), findsNothing);
  });
}
