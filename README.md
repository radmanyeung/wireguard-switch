# WireGuard Domain + Software Split Tunnel (Windows 11)

Windows GUI tool to manage split tunnel for domain rules + software rules with WireGuard.

An Apple Silicon macOS release is also available for tunnel control, domain
routes, and network monitoring.

## What's new in v0.5.0 (Profiles, Latency Probe & NE Evaluation)

- **Multi-profile manager & live switching**: Customize display names, region
  tags, and favorites without copying `.conf` contents or keys. Switch profiles
  from the Dashboard or Menu Bar (single prompt on macOS).
- **Endpoint latency probing & Connect Fastest**: Non-privileged median ICMP
  probing selects the fastest reachable server without exposing endpoint IPs.
- **macOS Network Extension evaluation**: Documents `WireGuardKit` /
  `NEPacketTunnelProvider` feasibility and security tradeoffs in
  `docs/design/macos-network-extension-evaluation.md`.

## What's new in v0.4.0 (Network Stability & Mac In-App Updates)

- **Wake & network-change self-healing**: Automatically checks AI `/32` routes
  and domain IP drift after sleep/wake, network changes, default-route changes,
  and on a configurable 5 / 10 / 30 minute interval.
- **Prompt-first macOS repair**: Defaults to **Prompt me** (1 password batch on
  click), with optional **Auto** limited to wake/network changes (10 min
  cooldown). Windows repairs silently using its existing elevated pipeline.
- **Tunnel stall & DNS / MagicDNS health**: Detects silent stalls (macOS AI-IP
  ping + RX counter inactivity; Windows `latest-handshakes` age), stale VPN
  DNS, missing MagicDNS, and mid-session Tailscale Exit Node conflicts.
- **macOS in-app updater**: Verifies GitHub Releases SHA-256 digest, bundle
  identity/version, and `codesign`, disconnects cleanly before replacing, and
  rolls back automatically on failure.

## What's new in v0.3.0 (Unified Avalonia UI)

- **Shared cross-platform Dashboard**: Both macOS and Windows now share one
  modern Avalonia 11 UI (`WireguardSplitTunnel.UI`) with Light/Dark theme
  support and live Traditional Chinese / English switching.
- **Single-prompt AI Split Tunnel & truthful health verification**: On macOS,
  `wgst-split` startup and AI `/32` routes are batched into a single admin
  prompt, and the Dashboard reports `Connected` only after routes are verified.
- **Independent AI service toggles with batch apply**: Toggle ChatGPT/OpenAI,
  Claude/Anthropic, Google Gemini (with optional `accounts.google.com`),
  Grok/xAI (excludes `x.com`), and Perplexity independently, with
  shared-domain reference counting and custom domains.
- **Menu Bar / System Tray quick control**: Closing the window can hide it to
  the Menu Bar / System Tray while keeping the tunnel connected; choosing
  **Quit & Restore** cleanly restores routes and removes app-owned tunnels.
- **Two-tier monitoring & safer Advanced settings**: Lightweight traffic
  counters drive the Dashboard sparkline, detailed socket monitoring runs only
  on the Monitor tab, and Full Tunnel (Raw Config) lives inside
  **Settings -> Advanced & Troubleshooting**.
- **Full Windows compatibility**: Retains `WireguardSplitTunnel.App.exe`,
  `state.json` Schema v1 backward rollback compatibility, transactional
  auto-updates, NordVPN **Test Config**, close-time disconnect verification,
  and subprocess TCP destination learning.

## One-click install (new PC)
1. Double-click `install.cmd` from a Release, a GitHub source ZIP, or by itself.
2. Approve UAC when prompted.

`install.cmd` forwards parameters to `scripts\install.ps1`.

Installer bootstrap does:
- auto-elevate to Administrator
- check/install missing `WireGuard` (official signed MSI, silent install)
- validate a complete local v0.2.10-or-newer Release, or download one complete
  stable Release when files are missing, damaged, or came from a source ZIP
- use the self-contained Windows package; no .NET SDK is required
- copy the validated Release to `C:\Program Files\WireguardSplitTunnel\`
- create desktop shortcuts (unless skipped)
- stop only the verified app process through the installer-maintenance channel,
  while leaving the WireGuard tunnel service and current tunnel running
- stage and atomically switch the full install, preserving a rollback backup
- launch the installed app and wait up to 60 seconds for its versioned startup
  acknowledgement before reporting success

## New-machine install checklist (Windows)

Lessons from real fresh-machine installs:

1. **WireGuard for Windows** is installed automatically since v0.2.8: the
   installer downloads the official MSI, checks its Authenticode signature
   (WireGuard LLC), and installs it silently. This needs internet access.
   You can also install it yourself first (https://www.wireguard.com/install/).
2. Use the Release ZIP when available. Since v0.2.10, the GitHub source ZIP or
   a standalone copy of the current `install.cmd` also downloads the complete
   official Release automatically.
3. A complete local Release can install offline when WireGuard is already
   present. When package files or WireGuard are missing, internet access is
   required; a failed download leaves the existing installation in place.
4. Double-click `install.cmd` and approve the UAC prompt. The `install.cmd`
   window stays open on failure so you can read the error. Since v0.2.9 the
   elevated (UAC) window also stays open and shows the detailed reason when
   the protected install step fails; earlier versions closed it immediately
   and only reported `Protected installer failed with exit code 1`. The
   non-elevated phase is also logged to
   `%LOCALAPPDATA%\WireguardSplitTunnel\logs\`.
   Since v0.2.10, reinstall and upgrade use a complete staged directory swap.
   The installer asks a current app to exit in maintenance mode and has an
   exact-process fallback for older releases, so the app need not be closed
   first. Settings and logs are preserved, startup failure restores the prior
   version, and interrupted transactions recover on the next run. The
   installer never downgrades a healthy newer installation.
5. After a successful install, start the app from the **desktop shortcut**
   (or `C:\Program Files\WireguardSplitTunnel\start.cmd`). The `start.cmd`
   in the extracted folder is not an entry point and always refuses.
6. Put your `.conf` files in
   `C:\Program Files\WireGuard\Data\Configurations\` (or pick any file with
   the app's **Browse** button), then click **Refresh Configs** in the app.
   Configs whose `AllowedIPs` would trigger the WireGuard kill switch are
   sanitized automatically; the original file is never modified.

## Test selected config (Windows)

**Test Config** accepts only the currently selected plaintext, single-peer
NordVPN `.conf` file. It rejects `.conf.dpapi` files, multiple peers,
non-NordVPN endpoints, unsupported fields, and configuration hooks. Before any
network change, it shows the selected full path and warns that internet access
may be interrupted while running WireGuard tunnel services are stopped and
restored. The default answer is **No**.

After confirmation, the app downloads NordVPN metadata, saves a protected
backup and recovery journal, and stops the originally running WireGuard tunnel
services. It tests the original server first, then, if necessary, at most three
validated same-country recommendations; an exact duplicate of the original is
skipped. Each probe uses a separately owned temporary tunnel. A server passes
only when that tunnel records a fresh handshake for the expected peer, an IPv4
HTTPS request bound to the configuration's VPN source address succeeds through
the temporary `/32` probe route, and Cloudflare's trace reports the expected
country. A passing original is `Healthy` and is not edited.

If the original fails but a candidate passes, the app rechecks the selected
file's identity and content, atomically changes only the `[Peer]` `Endpoint`
and `PublicKey` values, and verifies the saved replacement. Other fields,
comments, formatting, and encoding are retained. A concurrent edit or file
substitution blocks replacement and recycling so the newer file is preserved.
`Healthy` and `Repaired` results never offer deletion.

Cleanup removes each owned probe route and temporary tunnel before restarting
only the originally running services recorded with matching identities. If
owned cleanup, service identity checks, or restoration verification fails, the
app reports failure rather than claiming that networking was restored.

Only an `Unrepaired` result offers to move the exact tested file to the Recycle
Bin. That prompt includes its full path and defaults to **No**. Cancellation,
parse or metadata failures, and workflow or restoration failures do not offer
recycling. A changed file is not recycled. After confirmed recycling, the app
clears the saved selection; if that state cannot be saved, it reports the
problem instead of pretending the selection was cleared.

Backups and recovery records are stored in:

```text
%LOCALAPPDATA%\WireguardSplitTunnel\config-check\<32-character-session-id>\
```

The restricted session directory contains `original.bin` (the exact pre-test
copy), `journal.json`, and, as applicable, `displaced.bin` (the pre-repair
copy), `attempt.json`, or `recycle.json`. Replacement staging and recycle
quarantine paths are also recorded in the journals. On startup, before
auto-enable, route renewal, DNS learning, or software reapply, the app discovers
all incomplete journals and resumes replacement, service, and recycle recovery
from their protected identities even when a source is missing or unparseable.
Completed journals are skipped. The shared routing gate remains held through
service restoration and any applicable route renewal, and a repaired config's
sanitized derived copy is reconciled before its original service restarts.

Ambiguous, unrelated, or changed content is retained for manual review. If
recovery cannot complete, automatic enable and startup routing work remain
paused, the status and app log explain how to retry, and no journal or artifact
is deleted to clear the blockage. Restart the app to retry recovery; preserve
these files rather than deleting them. An incomplete journal also blocks another
check until recovery completes.

Offline unit and contract tests use fake adapters/processes and synthetic
temporary files. They do not prove a real NordVPN handshake, HTTPS egress or
country result, live service/routing restoration, or Recycle Bin behavior.

## If someone downloads from GitHub
- If they download the repository source (`Code` -> `Download ZIP`), they should extract it first, then run `install.cmd`.
- After install finishes, start the app from the desktop shortcut (or `start.cmd` inside the installed copy at `C:\Program Files\WireguardSplitTunnel`). The `start.cmd` in the downloaded/extracted folder is not a launch entry point and will refuse to start by design.
- On first launch, select a WireGuard `.conf` or `.conf.dpapi` file, then click `Enable Now`.
- If the target PC already has a published `WireguardSplitTunnel\WireguardSplitTunnel.App.exe`, install will use it.
- If the local package is incomplete, install fetches and validates one full
  GitHub Release. It does not compile source or require a .NET SDK.

## If someone downloads from Releases
- Download the latest `wireguard-split-tunnel-win-x64.zip` from GitHub Releases.
- Extract the ZIP first.
- Run `install.cmd` from the extracted folder.
- After install finishes, start the app from the desktop shortcut (or `start.cmd` inside `C:\Program Files\WireguardSplitTunnel`), not from the extracted folder.
- The Release ZIP includes the published app, helper scripts, and installer/startup wrappers.
- Installer will automatically try to remove the Windows download block (`Unblock-File`) from the extracted release files.

## Windows automatic updates (v0.2.0 and later)

Version `0.2.0` is the first updater-capable Release. An existing `v0.1.9` or
older installation cannot bootstrap this feature by itself: download the
verified `v0.2.0` Windows Release, extract it to a fresh folder, and run
`install.cmd` once. Later stable Releases can then update automatically.

Automatic updates are enabled by default. The Windows app checks GitHub stable
Releases at most once every 24 hours, downloads and validates an available
update in the background, and shows its current status. Use the **Automatically
update from GitHub Releases** preference to control scheduled checks or **Check
now** to run one check immediately. A manual check still works while scheduled
checks are disabled. Typical statuses include checking, downloading, ready to
install, up to date, an error, or `RecoveryBlocked`.

A ready update is installed only after an eligible, elevated, normal app close.
A crash, forced termination, Windows session ending, reboot, or a non-elevated
run does not authorize installation. On deliberate user close, existing route
cleanup must finish first, followed by verified tunnel disconnect and final
state save; only then can the app authorize and start the protected updater.
A failed close or **Close anyway** never authorizes installation. The app
deliberately does not reopen itself after a close-time update; start it normally
next time, when the new version performs its health check and either commits or
rolls back safely.

Updater diagnostics are written to:

```text
%LOCALAPPDATA%\WireguardSplitTunnel\logs\updater.log
```

If startup reports `RecoveryBlocked`, do not delete the protected transaction
or replace files by hand. Download a freshly extracted, verified Windows
Release and explicitly run:

```bat
install.cmd -RepairBlockedUpdate
```

The repair validates the bundled Release, clears only the active pointer, and
keeps the blocked transaction evidence for diagnosis. During an online update,
the current GitHub Release API response supplies the trusted asset digest; the
downloaded ZIP and fixed-name `.sha256` sidecar must both match it. This detects
corruption and mixed-up downloads, but is not independent publisher signing.
Authenticode signing remains a future hardening option.

The macOS package has no in-app automatic updater. Use the one-line installer
below for both install and update.

## macOS Apple Silicon release

Download `wireguard-split-tunnel-mac-arm64.zip` from GitHub Releases and extract
it first. The package is for Apple Silicon Macs and is self-contained, so the
.NET SDK is not required.

### One-line install / update

```bash
curl -fsSL https://raw.githubusercontent.com/radmanyeung/wireguard-switch/main/scripts/install-mac.sh | bash
```

This downloads the latest Release, installs it to
`~/Applications/wireguard-split-tunnel-mac-arm64`, and removes the macOS
quarantine flag. Re-run the same command anytime to update. Then open the app:

```bash
open "$HOME/Applications/wireguard-split-tunnel-mac-arm64/WireguardSplitTunnel.app"
```

The rest of this section covers the manual alternative and first-time setup.

The release does not include a WireGuard `.conf` file. Configurations normally
contain private keys, so download or export a real configuration from your VPN
provider or WireGuard server and keep it private.

Install the required command-line tools, create the configuration directory,
and copy your configuration into it:

```bash
brew install wireguard-tools bash
sudo mkdir -p /opt/homebrew/etc/wireguard
sudo cp "/path/to/your-vpn.conf" /opt/homebrew/etc/wireguard/
sudo chown "$USER" /opt/homebrew/etc/wireguard/*.conf
sudo chmod 600 /opt/homebrew/etc/wireguard/*.conf
```

The config must be owned by your user account (not root) so the app can read
it to build its split-tunnel variant; mode 600 keeps it private.

Replace `/path/to/your-vpn.conf` with the real path to your configuration. Then
check the dependencies from the extracted release folder:

```bash
cd "$HOME/Downloads/wireguard-split-tunnel-mac-arm64"
./check-mac-deps.sh
```

When the check reports that all dependencies are available, open the app:

```bash
open "Start WireGuard Split Tunnel.command"
```

You can also double-click `Start WireGuard Split Tunnel.command` in Finder. The
launcher removes the macOS quarantine flag when possible, opens
`WireguardSplitTunnel.app`, and falls back to the direct executable if Finder
cannot open the app.

On first launch, macOS may block this private, non-notarized build. Right-click
`WireguardSplitTunnel.app`, choose **Open**, and confirm **Open** again. If the
app is still quarantined, run:

```bash
xattr -dr com.apple.quarantine WireguardSplitTunnel.app
open WireguardSplitTunnel.app
```

If Finder still says the application cannot be opened, launch its executable
directly from Terminal:

```bash
"$HOME/Downloads/wireguard-split-tunnel-mac-arm64/WireguardSplitTunnel.app/Contents/MacOS/WireguardSplitTunnel"
```

Inside the app, the easiest path is now:

1. Disconnect the official WireGuard app if it is connected. Ordinary Tailscale
   and MagicDNS can stay connected, but Tailscale **Exit Node must be off**.
   Start AI VPN refuses to run while an Exit Node or another full-tunnel VPN
   owns the default route.
2. Choose a config from `/opt/homebrew/etc/wireguard`.
3. Click **Start AI VPN** and approve the macOS administrator prompt.

Start AI VPN creates a split tunnel: only the AI Services Bundle domains go
through WireGuard; all other traffic and system DNS stay on your normal
network. The tunnel runs under the name `wgst-split` (a derived copy of your
config with `Table = off`); your original config file is never modified.

When Tailscale is connected without an Exit Node, the app keeps Tailscale and
MagicDNS unchanged. Status, AI routes, Monitor, and cleanup are pinned to the
named `wgst-split` tunnel and never fall back to Tailscale's `utun` interface.

If the app opens but the tunnel will not enable, this is a tunnel-setup issue,
not an app-launch issue. Run `./check-mac-deps.sh` again, confirm that a real
`.conf` file exists in `/opt/homebrew/etc/wireguard`, and verify its permissions
with `ls -l /opt/homebrew/etc/wireguard/*.conf`.

## Optional installer switches
- `install.cmd -NoPostInstallSelfTest`
- `install.cmd -SkipPublish`
- `install.cmd -NoDesktopShortcut`

Examples:
```bat
install.cmd -NoPostInstallSelfTest
install.cmd -SkipPublish -NoDesktopShortcut
```

## Start / test
- Start app: double-click `start.cmd` (or `start-admin.cmd`)
- When UAC prompt appears, click **Yes**
- Run tests: double-click `test.cmd`
- If startup, install, testing, or diagnostics closes immediately, check
  `%LOCALAPPDATA%\WireguardSplitTunnel\logs\` for:
  - `install.cmd.log`
  - `install.ps1.log`
  - `start.cmd.log`
  - `start-admin.cmd.log`
  - `start-safe.cmd.log`
  - `start.ps1.log`
  - `test.cmd.log`
  - `diagnose.cmd.log`
- You can also run `diagnose.cmd` to capture current app / WireGuard / route status into a log file.

## Routing behavior (current)
- GUI uses one unified global mode for both Domain + Software.
- Mode `1 = Use WireGuard`:
  - traffic defaults to WireGuard.
- Mode `2 = Bypass WireGuard` (OR mode):
  - enabled software rules learn observed public TCP/IPv4 destination addresses
    and add WireGuard host routes. `Include subprocesses` includes observed
    descendants, including grandchildren.
  - Domain Rules continue to add their resolved destination routes.
  - traffic without a matching destination route uses the normal network.
  - app maintains both `WG /1` and `Bypass /1` routes (dual `/1`) for stability.

Software learning runs every two seconds while the elevated app is open, even
when Monitor is stopped. The Software Rules page shows learned destination and
child-process counts. Turn off or remove a rule to release its software-only
routes; routes still needed by another software or domain rule remain.

This is destination-based routing, not a per-process leak prevention mechanism.
Other applications connecting to a learned IP also use its VPN route. The first
connection can precede discovery, short-lived processes may be missed, and UDP
and IPv6 are not covered. Existing TCP connections can retain their original
source address; reconnect the affected application to verify new connections.
VPN-default mode does not support inverse software destination learning.

### Closing the Windows app and using WireGuard directly

The [v0.2.13 release](https://github.com/radmanyeung/wireguard-switch/releases/tag/v0.2.13)
exit-routing repair adds cleanup tracking for the physical default
route and bypass `/1` pair. Installing this repair preserves the saved rules and
does not change the original WireGuard configuration.

On a deliberate user close, existing application-managed route cleanup runs
first. The app then stops and uninstalls **all** installed `WireGuardTunnel$`
services, including tunnels created outside this app. If no tunnel services are
installed, no elevation is requested for tunnel disconnect. The app saves final
application state, authorizes an eligible staged update, and completes normal
close only after it has verified that every targeted service is absent.

Enable **Restore normal routing when app exits** to release the physical network
bypass `/1` routes and restore the previous physical default-route metric before
tunnel disconnect. This preference controls route cleanup, not whether a
deliberate user close disconnects tunnels. Cleanup also runs when the WireGuard
adapter has already disconnected. Closing the app first cancels startup DNS
renewal and pending software work, then waits for their routing locks before
restoring routes. This also covers closing the window immediately after launch
while DNS resolution is still busy. An upgrade migrates the complete pair of
metric-5 bypass `/1` routes left by older versions on the normal gateway. Rules
and settings stay saved for the next app launch. With restoration disabled,
app-owned split-tunnel routes remain in place, but a successful user close still
removes the tunnel services.

If route cleanup, service enumeration, elevated helper launch, service stop, or
verification fails, normal close and update authorization stop. The failure
dialog lists the exact unresolved service names when targets remain and offers
**Retry**, **Close anyway**, or Cancel. **Close anyway** must be separately
confirmed; it closes without another cleanup attempt, does not authorize a
staged update or mark cleanup successful, and retains any existing cleanup
journal for reconciliation. Cancel keeps the app open.

Installer-maintenance close preserves tunnels: it bypasses tunnel enumeration,
stop operations, and the user-close journal. Other deliberate user closes do not
inherit this exception.

Before the first tunnel mutation, the app records the exact close targets and
any pending Enable Now tunnel identity in a durable journal. After an
interrupted deliberate close, the next startup reconciles only the recorded
targets and any recorded pending Enable Now tunnel before automatic enable or
route renewal, and before DNS, software, or update startup work. It does not
stop an unrelated service first observed after the interruption. Unresolved
reconciliation retains the journal and leaves those startup stages blocked.
Task Manager termination, power loss, or a crash before a close request is
outside this guarantee because no deliberate-close operation was recorded.

After a successful close, activating a full-tunnel configuration in WireGuard
can take over internet routing again. A configuration that contains only
selected `AllowedIPs` remains split-tunnel; closing this app does not change
your original `.conf` file.

Offline tests do not prove live service removal, route restoration, updater
handoff, or network restoration. They use fake service/process boundaries and
temporary files; real elevated operations require separately authorized live
validation.

For applications such as Antigravity that check location during startup or
sign-in, the software list alone cannot guarantee that the first request uses
the VPN. The learner covers observed TCP/IPv4 destinations and descendants;
it does not cover IPv6, UDP, or a separate browser's sign-in requests. For a
full-tunnel check, close this app with restoration enabled, activate your
full-tunnel WireGuard configuration, then completely restart Antigravity and
retry. A country-related message alone does not prove a routing failure;
confirm the application's new socket source and the exact error.
Google also checks the country associated with the account; a VPN connection
does not guarantee account eligibility. Check the
[official Antigravity FAQ](https://antigravity.google/docs/faq#what-is-google-antigravitys-geographical-availability)
and the country shown on Google's Terms of Service page if the same location
message persists with a verified full-tunnel connection.

On Windows, Monitor shows the socket's **Source** address and classifies its
recognized source interface. It does not relabel an existing physical-source
connection as VPN merely because a destination route was added. Unknown sources
remain `Unknown`; source binding is not packet-capture proof of egress.

## Self-test outputs
- `Software Self Test` includes:
  - enabled rule count
  - executable path status
  - firewall rule key match (`WGST-Software-*`)
  - effective Mode 2 profile
  - `WG /1 present` and `Bypass /1 present`
  - configuration status `PASS/WARNING/FAIL`, learned destinations and owned routes
  - an explicit reminder that firewall/route presence does not verify packet egress

### Explicit live software-routing acceptance probe

After building `tools/WireguardSplitTunnel.SoftwareRouting.Probe`, run its EXE
as Administrator with `--live GB <new-evidence-directory>` (replace `GB` with the
active WireGuard interface). It opens controlled child TCP connections to
`1.0.0.1:443`, verifies that enabling descendant observation learns the address,
adds one exact temporary VPN host route, checks the reconnected socket source and
an HTTPS peer response, then removes only the route it created. An already-routed
baseline is rejected. Results and cleanup debt stay in the supplied directory.
It does not restart WireGuard or close application sessions. This probe must be
run explicitly; ordinary unit tests never modify live routes.

## Developer run (optional)
```powershell
pwsh -File .\scripts\build.ps1
pwsh -File .\scripts\start.ps1
pwsh -File .\scripts\test.ps1
```

## GitHub Releases prebuilt
- Fixed source: stable Releases from `radmanyeung/wireguard-switch`.
- Bootstrap requires the exact Windows archive
  `wireguard-split-tunnel-win-x64.zip` and its exact `.sha256` sidecar.
- Repository and direct-asset environment overrides are intentionally not
  accepted by the secure bootstrap, updater, or blocked-recovery flow.

## Release automation (update prebuilt)
A maintainer may manually push a tag that exactly matches the
`VersionPrefix` in `Directory.Build.props`. GitHub Actions tests and validates
both platform packages, then one final job publishes the Release assets.
Creating or pushing a tag is never performed by the app's automatic updater and
remains an explicit maintainer action.

Recommended when sharing with other people:
- Create a new tag after user-facing fixes, so GitHub Releases contains the latest prebuilt.
- Tell users to download the latest Release asset when you want the simplest install path (`extract -> install.cmd`).

Example maintainer commands (replace the version deliberately):
```powershell
git tag -a v0.2.0 -m "Release v0.2.0"
git push origin v0.2.0
```

Links:
- Releases: https://github.com/radmanyeung/wireguard-switch/releases
- Actions: https://github.com/radmanyeung/wireguard-switch/actions
