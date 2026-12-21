import 'package:bonded_app/services/app_settings_service.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('captive-portal toggles default off and are independent', () {
    const settings = AppSettings();
    expect(settings.captivePortalAutoAccept, isFalse);
    expect(settings.captivePortalCapture, isFalse);

    final captureOnly = settings.copyWith(captivePortalCapture: true);
    expect(captureOnly.captivePortalCapture, isTrue);
    expect(captureOnly.captivePortalAutoAccept, isFalse);

    final acceptOnly = settings.copyWith(captivePortalAutoAccept: true);
    expect(acceptOnly.captivePortalAutoAccept, isTrue);
    expect(acceptOnly.captivePortalCapture, isFalse);
  });
}
