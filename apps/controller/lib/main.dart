import 'package:flutter/material.dart';

import 'app/controller_app.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();

  runApp(OrvynControllerApp(clock: () => DateTime.now().toUtc()));
}
