import 'package:controller/app/controller_app.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  testWidgets('application starts in honest disconnected state', (
    tester,
  ) async {
    await tester.pumpWidget(
      OrvynControllerApp(clock: () => DateTime.utc(2026, 9, 19, 4)),
    );

    await tester.pumpAndSettle();

    expect(find.text('ALCYONE Controller'), findsOneWidget);

    expect(find.text('Secure Controller'), findsOneWidget);

    expect(find.text('Status: Not connected'), findsOneWidget);
  });
}
