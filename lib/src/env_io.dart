import 'dart:io' show Platform;

/// The process environment (Dart VM, Flutter on mobile and desktop).
Map<String, String> processEnvironment() => Platform.environment;
