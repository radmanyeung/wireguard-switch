# WireGuard Switch v0.5.0

## Highlights
- **Multi-Profile Manager & Quick Switching**: Manage discovered WireGuard `.conf` profiles with custom display names, inferred/editable region tags, and favorites (metadata only — config contents and private keys are never copied). Profiles sort favorites first and reachable servers fastest-first. Switch profiles live from the Dashboard dropdown or the **Menu Bar → Switch VPN Profile** submenu (single password prompt on macOS via batched `down` + `up` + `/32` routes), with the active connected/target node displayed in a Dashboard pill bar and the Menu Bar status item.
- **Endpoint Latency Probing & Connect Fastest**: Concurrent ICMP endpoint latency estimator (3 samples per profile, median RTT, max 4 parallel, max 30 profiles) without requiring elevation or exposing endpoint addresses. Includes a live speed-test progress bar, completion/top-3 fastest summary strip, and fresh-result reuse when clicking **⚡ Fastest** on Dashboard or Menu Bar.
- **macOS Network Extension Evaluation**: Adds [macos-network-extension-evaluation.md](design/macos-network-extension-evaluation.md) comparing `WireGuardKit` (`NEPacketTunnelProvider` / `NEAppProxyProvider`) against root helpers, `sudoers`, and the current prompt-first `wg-quick` design.

## Notes
- `state.json` remains Schema v1 compatible (`RollbackCompatibleFromVersion: 0.2.0`).
- macOS users on `v0.4.0` can upgrade directly inside the app via **Settings → Install Update**.
