# WireGuard Switch v0.3.0

## Highlights
- **Unified Avalonia UI (`WireguardSplitTunnel.UI`)**: Shared cross-platform Dashboard, Rules, Monitor, and Settings experience across macOS and Windows, with automatic Light/Dark theme and live Traditional Chinese / English switching.
- **AI Split Tunnel First**: Independent toggles for ChatGPT/OpenAI, Claude/Anthropic, Google Gemini (optional `accounts.google.com`), Grok/xAI (excludes `x.com`), and Perplexity, plus custom domains with shared-domain reference counting and single-batch route application.
- **Single-Prompt macOS Connect & Truthful Health Verification**: Batches `wg-quick up` and `/sbin/route` additions into one elevation prompt on macOS, verifies `/32` routes and Tailscale coexistence before showing `Connected`, and detects Tailscale Exit Node conflicts safely.
- **Menu Bar & System Tray Quick Control**: Hide the window to the Menu Bar / System Tray while keeping AI split tunneling active; use **Quit & Restore** (or `Cmd+Q`) for verified route cleanup.
- **Two-Tier Monitoring**: Lightweight `NetworkInterface` counters power the Dashboard sparkline; detailed socket/process inspection runs only when the Monitor tab is open.
- **Safer Settings & Full Windows Compatibility**: Moves Full Tunnel (Raw Config) under collapsed **Settings → Advanced & Troubleshooting**. Preserves `WireguardSplitTunnel.App.exe`, `state.json` Schema v1 rollback compatibility (`RollbackCompatibleFromVersion: 0.2.0`), transactional Windows auto-updates, NordVPN Config Test, close-disconnect recovery, and subprocess TCP destination learning.

## Notes
- On macOS, update anytime via `scripts/install-mac.sh`. True per-app routing on macOS remains unavailable without a signed Apple Network Extension entitlement.
- Windows self-contained packages and native tests are built and verified in GitHub Actions (`windows-latest`).
