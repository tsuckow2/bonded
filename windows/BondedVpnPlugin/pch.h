// pch.h — precompiled header for the Bonded UWP VPN plugin (4.104).
#pragma once

#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.ApplicationModel.Activation.h>
#include <winrt/Windows.Networking.h>
#include <winrt/Windows.Networking.Vpn.h>
#include <winrt/Windows.Storage.h>
#include <winrt/Windows.Storage.Streams.h>
#include <winrt/Windows.UI.Xaml.h>

// FAILED() for COM HRESULT checks.
#include <winerror.h>

// IBufferByteAccess: the COM interface for direct byte access to a
// WinRT IBuffer (used to copy packet bytes in/out of
// VpnPacketBuffer objects without a DataReader/DataWriter round
// trip). Declared in robuffer.h, part of the Windows SDK.
#include <robuffer.h>

#include <cstring>
#include <mutex>
#include <string>
#include <vector>
