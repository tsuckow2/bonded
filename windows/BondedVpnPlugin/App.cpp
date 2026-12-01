// App.cpp — foreground application entry point (4.104).
//
// Code-only XAML application: starts the Application object
// (BondedVpnPlugin.App, see App.h) and lets the framework drive
// it. There is no App.xaml — the foreground app is a stub (see
// App.h) and the VPN plugin runs in the background task.

#include "pch.h"
#include "App.h"

using namespace winrt;
using namespace Windows::UI::Xaml;

int __stdcall wWinMain(HINSTANCE, HINSTANCE, PWSTR, int)
{
    init_apartment();
    Application::Start([](auto&&) { make<winrt::BondedVpnPlugin::implementation::App>(); });
    return 0;
}
