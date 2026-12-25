import 'package:flutter/material.dart';

import '../features/approval/approval_screen_controller.dart';
import '../features/home/controller_home_screen.dart';

class OrvynControllerApp extends StatelessWidget {
  const OrvynControllerApp({
    required this.clock,
    this.approvalController,
    super.key,
  });

  final DateTime Function() clock;
  final ApprovalScreenController? approvalController;

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'ALCYONE Controller',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(useMaterial3: true),
      home: ControllerHomeScreen(
        clock: clock,
        approvalController: approvalController,
      ),
    );
  }
}
