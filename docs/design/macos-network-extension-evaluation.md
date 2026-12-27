# macOS Native Network Extension (`WireGuardKit`) Evaluation

**Status**: Evaluation only (`v0.5.0`) — no Network Extension code is included in this repository.

## 1. Why Evaluate Network Extension?
WireGuard Switch on macOS currently drives `wg-quick` and `/sbin/route` via `osascript ... with administrator privileges`:
- **Strengths**: Zero Apple Developer fee, works with ad-hoc signing, keeps Tailscale and MagicDNS untouched (`Table = off`), single-prompt connect/switch/repair batches, easy debugging via `netstat`.
- **Limitations**:
  1. Every connect, switch, route repair, and `Quit & Restore` requires a Touch ID / password prompt.
  2. True per-app routing on macOS is unavailable without privileged system APIs.

## 2. Apple Platform Requirements
Shipping a native macOS VPN System Extension requires:
1. **Paid Apple Developer Program membership** (USD \$99/year).
2. **Developer ID Application** certificate and **App Group** + **System Extension** + **Network Extension (`packet-tunnel-provider`)** entitlements approved in the Apple Developer Portal.
3. **Hardened Runtime** + **Apple Notarization** (`notarytool`) + stapling (`stapler`) — ad-hoc signed builds cannot activate System Extensions without disabling SIP.
4. **User approval flow**: macOS prompts the user once in *System Settings → Privacy & Security / Login Items & Extensions* to enable the System Extension and once to allow adding a VPN configuration.

## 3. Architecture with `WireGuardKit`
- **Host macOS App (Swift / AppKit)** or thin wrapper embedded inside `WireguardSplitTunnel.app/Contents/MacOS/` containing the `.systemextension` bundle at `Contents/Library/SystemExtensions/`.
- **`WireGuardKit` (MIT license)**: Uses `wireguard-go` inside an `NEPacketTunnelProvider` process managed by `launchd` / `NetworkExtension.framework`.
- **IPC with .NET Avalonia UI**: The existing `WireguardSplitTunnel.UI` communicates via a scoped Unix domain socket / XPC helper (strictly authenticating peer code signature and team ID) to start/stop the tunnel, push updated `/32` AI `includedRoutes` (`NEIPv4Settings`), and read handshake/byte counters directly with zero elevation prompts.
- **Per-App Routing Note**:
  - `NEPacketTunnelProvider` supports domain/IP routing (`includedRoutes` / `excludedRoutes`) natively and zero-prompt dynamic route updates.
  - True per-process routing requires **`NEAppProxyProvider`** (transparent proxy) or **`NEFilterDataProvider`**, which adds significant TCP/UDP/QUIC proxy complexity, breaks some apps using raw sockets or pinned certs, and still requires per-app signing/bundle-ID matching.

## 4. Comparison of Alternatives

| Approach | Zero-Password Connect | Dynamic IP Updates | True Per-App Routing | Signing / Cost | Security Risk | Tailscale Coexistence |
| --- | :---: | :---: | :---: | --- | --- | --- |
| **Current `wg-quick` + Prompt-First (`v0.4`/`v0.5`)** | No (1 prompt) | Prompted / Wake-Auto | No | Free (ad-hoc) | Low (no standing root daemon) | High (`Table=off`, verified) |
| **Privileged `LaunchDaemon` Root Helper (`SMAppService`)** | Yes | Yes | No | Developer ID recommended | **High** (permanent root attack surface; requires strict XPC caller verification) | High |
| **`sudoers` Passwordless Rules** | Yes | Yes | No | Free | **Critical** (`/sbin/route` args cannot be safely locked down) | Fragile |
| **Native `NEPacketTunnelProvider` (`WireGuardKit`)** | Yes | Yes (silent) | Domain/IP native; Per-app needs `NEAppProxyProvider` | Developer ID + Notarization (\$99/yr) | Low (Apple-sandboxed System Extension) | Very High (native `includedRoutes`) |

## 5. Recommendation
1. **Short/Medium term (current `v0.5.0`)**: Keep the hardened `wg-quick` + single-prompt batched architecture. With `v0.4.0` prompt-first healing and `v0.5.0` single-prompt node switching, daily friction is minimal and attack surface stays low.
2. **Do NOT implement `sudoers` or an unsigned root `LaunchDaemon`**.
3. **Long term (`v1.0` candidate if a Developer ID account is available)**: Build a standalone Swift **`NEPacketTunnelProvider` (`WireGuardKit`)** companion System Extension solely for **zero-prompt connect + silent `/32` `includedRoutes` updates**, deferring `NEAppProxyProvider` per-app routing unless a concrete non-domain requirement emerges.
