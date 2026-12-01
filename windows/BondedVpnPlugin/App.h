// App.h — minimal foreground application stub (4.104).
//
// A UWP package must declare an Application; the VPN plugin itself
// runs in the vpnClient background task (see the manifest), not in
// the foreground app. This stub exists only so the package is
// well-formed: on launch it shows nothing. The management UI
// (pairing, paths, settings — the Flutter Windows runner) is a
// later slice and replaces this stub.

#pragma once

#include "pch.h"

namespace winrt::BondedVpnPlugin::implementation
{
    struct App : winrt::Windows::UI::Xaml::ApplicationT<App>
    {
        App() = default;

        void OnLaunched(winrt::Windows::ApplicationModel::Activation::LaunchActivatedEventArgs const&)
        {
            // Foreground stub: the plugin runs in the background
            // task. The management UI slice gives this a window.
        }
    };
}

namespace winrt::BondedVpnPlugin::factory_implementation
{
    struct App : AppT<App, implementation::App>
    {
    };
}
