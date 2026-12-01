// BondedVpnPlugin.cpp — IVpnPlugIn implementation over the C-ABI FFI (4.104).
//
// Wiring (see the header for the threading contract):
//   Connect     -> bonded_session_start (config JSON from the
//                  management app, see ReadSessionConfig)
//   Disconnect  -> bonded_session_stop (+ channel Stop once the
//                  channel is started — not yet, see below)
//   Encapsulate -> bonded_tun_handle_outbound, one call per L3
//                  packet the framework hands us
//   Decapsulate -> bonded_tun_poll_inbound, drained into fresh
//                  receive buffers from the framework's pool
//
// KNOWN GAP (skeleton): Connect starts the FFI session but does
// NOT start the VpnChannel (StartExistingTransports). Starting the
// channel needs the tunnel interface address, routes, DNS, and MTU
// — the assignment the server makes for the tunnel — and the FFI
// does not expose it yet (the snapshot has no tunnel-address
// field). The follow-up slice adds a tunnel-address surface to
// the FFI and starts the channel here, before Connect returns
// (the framework requires the channel to be started before
// Connect returns). Until then this plugin proves the shape —
// project structure, entry points, FFI linkage, packet movement —
// not a live tunnel.

#include "pch.h"
#include "BondedVpnPlugin.h"

#include <bonded_ffi_desktop.h>

#include <fstream>
#include <sstream>

using namespace winrt;
using namespace Windows::Foundation;
using namespace Windows::Networking::Vpn;
using namespace Windows::Storage;
using namespace Windows::Storage::Streams;

namespace winrt::BondedVpnPlugin::implementation
{
    namespace
    {
        // The management app (future Flutter Windows UI) writes the
        // session config here after pairing, mirroring how the macOS
        // provider shares state with its app through the app group
        // (4.97). The file is one JSON object with the keys from
        // bonded_ffi_desktop.h (serverAddress, serverPublicKey,
        // storageDir, ...). The plugin only reads it; pairing and
        // profile management live in the app, not the plugin.
        constexpr wchar_t kSessionConfigFileName[] = L"bonded-session.json";

        // Max packets drained from the FFI inbound queue per
        // Decapsulate call, so one call cannot starve the framework.
        constexpr int kMaxPacketsPerDecapsulate = 64;

        // Read the FFI last-error string (query-size convention).
        std::string LastErrorString()
        {
            int needed = bonded_session_last_error(nullptr, 0);
            if (needed <= 0)
            {
                return {};
            }
            std::string message(static_cast<size_t>(needed) + 1, '\0');
            int written = bonded_session_last_error(message.data(), message.size());
            if (written <= 0)
            {
                return {};
            }
            message.resize(static_cast<size_t>(written));
            return message;
        }

        // Copy the bytes of a WinRT buffer out through
        // IBufferByteAccess. Returns false when the buffer has no
        // byte access (never expected for a VpnPacketBuffer).
        bool ReadBufferBytes(IBuffer const& buffer, uint8_t const*& data, uint32_t& length)
        {
            length = buffer.Length();
            if (length == 0)
            {
                data = nullptr;
                return true;
            }
            com_ptr<::IBufferByteAccess> byteAccess = buffer.as<::IBufferByteAccess>();
            if (!byteAccess)
            {
                return false;
            }
            byte* raw = nullptr;
            if (FAILED(byteAccess->Buffer(&raw)) || raw == nullptr)
            {
                return false;
            }
            data = raw;
            return true;
        }

        // Copy bytes into a WinRT buffer, sizing it first. Fails
        // when the bytes do not fit the buffer's capacity.
        bool WriteBufferBytes(IBuffer const& buffer, uint8_t const* data, uint32_t length)
        {
            if (length > buffer.Capacity())
            {
                return false;
            }
            buffer.Length(length);
            if (length == 0)
            {
                return true;
            }
            com_ptr<::IBufferByteAccess> byteAccess = buffer.as<::IBufferByteAccess>();
            if (!byteAccess)
            {
                return false;
            }
            byte* raw = nullptr;
            if (FAILED(byteAccess->Buffer(&raw)) || raw == nullptr)
            {
                return false;
            }
            std::memcpy(raw, data, length);
            return true;
        }
    } // namespace

    void BondedVpnPlugin::Log(hstring const& message)
    {
        if (m_channel)
        {
            m_channel.LogDiagnosticMessage(message);
        }
    }

    bool BondedVpnPlugin::ReadSessionConfig(std::string& configJson)
    {
        try
        {
            StorageFolder folder = ApplicationData::Current().LocalFolder();
            std::wstring path = folder.Path().c_str();
            path += L"\\";
            path += kSessionConfigFileName;
            std::ifstream in(path, std::ios::binary);
            if (!in)
            {
                return false;
            }
            std::ostringstream contents;
            contents << in.rdbuf();
            configJson = contents.str();
            return !configJson.empty();
        }
        catch (...)
        {
            return false;
        }
    }

    void BondedVpnPlugin::Connect(VpnChannel const& channel)
    {
        std::lock_guard<std::mutex> lock(m_sessionMutex);
        m_channel = channel;
        Log(L"Bonded: Connect");

        if (bonded_ffi_api_version() != 1)
        {
            channel.TerminateConnection(L"Bonded: unsupported FFI API version");
            return;
        }

        std::string configJson;
        if (!ReadSessionConfig(configJson))
        {
            channel.TerminateConnection(
                L"Bonded: no session config (bonded-session.json missing — "
                L"pair in the Bonded app first)");
            return;
        }

        int rc = bonded_session_start(configJson.c_str());
        if (rc != BONDED_OK)
        {
            std::string detail = LastErrorString();
            hstring message = L"Bonded: session start failed";
            if (!detail.empty())
            {
                message = message + L": " + to_hstring(detail);
            }
            channel.TerminateConnection(message);
            return;
        }

        Log(L"Bonded: session started");
        // Channel start is the known gap (see the file header):
        // StartExistingTransports needs the tunnel address the FFI
        // does not expose yet, so m_channelStarted stays false and
        // Disconnect skips channel.Stop().
    }

    void BondedVpnPlugin::Disconnect(VpnChannel const& channel)
    {
        std::lock_guard<std::mutex> lock(m_sessionMutex);
        Log(L"Bonded: Disconnect");
        bonded_session_stop();
        if (m_channelStarted && m_channel)
        {
            m_channel.Stop();
            m_channelStarted = false;
        }
        if (m_channel == channel)
        {
            m_channel = nullptr;
        }
    }

    void BondedVpnPlugin::Encapsulate(
        VpnChannel const& /*channel*/,
        VpnPacketBufferList const& packets,
        VpnPacketBufferList const& /*encapsulatedPackets*/)
    {
        // Outbound L3 packets from the local stack go straight into
        // the core: the core encapsulates them on its own transports
        // (QUIC / WSS / WireGuard), so there is no outer packet for
        // the framework to send — encapsulatedPackets stays empty.
        // (The framework reuses the input buffers after this call
        // returns, so bytes are copied synchronously below.)
        for (uint32_t i = 0; i < packets.Size(); ++i)
        {
            VpnPacketBuffer packet = packets.GetAt(i);
            uint8_t const* data = nullptr;
            uint32_t length = 0;
            if (!ReadBufferBytes(packet.Buffer(), data, length))
            {
                continue;
            }
            if (length == 0)
            {
                continue;
            }
            bonded_tun_handle_outbound(data, length);
        }
    }

    void BondedVpnPlugin::Decapsulate(
        VpnChannel const& channel,
        VpnPacketBuffer const& /*encapBuffer*/,
        VpnPacketBufferList const& decapsulatedPackets,
        VpnPacketBufferList const& /*controlPacketsToSend*/)
    {
        // encapBuffer is a datagram the framework received on the
        // outer tunnel transport. Bonded's core receives on its own
        // transports, not the framework's, so there is nothing to
        // decapsulate from it — inbound packets come from the FFI
        // queue instead.
        //
        // The pool buffer's capacity bounds the drain: poll leaves
        // an oversized packet queued (BONDED_ERR_BUFFER_TOO_SMALL),
        // so sizing the scratch to the pool capacity means a packet
        // that does not fit simply waits for the next call instead
        // of being dropped. (In practice the tunnel MTU is at most
        // 1400 bytes, well under a pool buffer.)
        VpnPacketBuffer probe = channel.GetVpnReceivePacketBuffer();
        if (!probe)
        {
            return;
        }
        uint32_t capacity = probe.Buffer().Capacity();
        if (capacity == 0)
        {
            return;
        }
        std::vector<uint8_t> scratch(capacity);
        for (int n = 0; n < kMaxPacketsPerDecapsulate; ++n)
        {
            int rc = bonded_tun_poll_inbound(scratch.data(), scratch.size());
            if (rc <= 0)
            {
                // 0: queue empty. NO_SESSION: no session running.
                // BUFFER_TOO_SMALL: front packet exceeds the pool
                // buffer — it stays queued; stop here.
                break;
            }
            VpnPacketBuffer packet = channel.GetVpnReceivePacketBuffer();
            if (!packet)
            {
                break;
            }
            if (!WriteBufferBytes(packet.Buffer(), scratch.data(), static_cast<uint32_t>(rc)))
            {
                break;
            }
            decapsulatedPackets.Append(packet);
        }
    }

    VpnPacketBuffer BondedVpnPlugin::GetKeepAlivePayload(VpnChannel const& /*channel*/)
    {
        // Bonded's transports keep themselves alive (QUIC PING /
        // WireGuard handshake); the framework has no keep-alive
        // payload to send for this protocol. Returning null means
        // "no keep-alive packet".
        return nullptr;
    }
} // namespace winrt::BondedVpnPlugin::implementation
