using System.ComponentModel;

namespace WireguardSplitTunnel.Core.Localization;

public static class LocalizationCatalog
{
    public const string TraditionalChinese = "zh-Hant";
    public const string English = "en";

    private static readonly IReadOnlyDictionary<string, string> ZhHantStrings =
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            // Navigation
            ["nav.dashboard"] = "首頁",
            ["nav.rules"] = "分流規則",
            ["nav.monitor"] = "監控",
            ["nav.settings"] = "設定",

            // Common actions
            ["action.connect"] = "一鍵開啟 AI 分流",
            ["action.disconnect"] = "中斷連線",
            ["action.connecting"] = "連線中…",
            ["action.retry"] = "重試連線",
            ["action.apply_changes"] = "立即套用",
            ["action.discard"] = "放棄",
            ["action.add"] = "新增",
            ["action.remove"] = "移除",
            ["action.refresh"] = "重新整理",
            ["action.browse"] = "選擇…",
            ["action.open_dashboard"] = "開啟主視窗",
            ["action.quit_restore"] = "退出並還原網絡",
            ["action.repair_now"] = "執行修復",
            ["action.check_update"] = "檢查更新",
            ["action.cleanup_tunnel"] = "清除殘留 Tunnel",
            ["action.show_domains"] = "展開域名",
            ["action.hide_domains"] = "收合域名",
            ["action.enable_full_tunnel"] = "啟用全域 VPN",
            ["action.test_config"] = "測試設定檔",

            // Connection status & descriptions
            ["status.disconnected"] = "已斷線",
            ["status.connecting"] = "啟動中…",
            ["status.verifying"] = "驗證路由中…",
            ["status.connected"] = "已連線 · AI 分流生效",
            ["status.blocked_exit_node"] = "已攔截 · 偵測到 Exit Node",
            ["status.route_apply_failed"] = "未生效 · 路由套用失敗",
            ["status.disconnecting"] = "中斷中…",
            ["desc.disconnected"] = "所有流量按原本網絡直連；Tailscale 與 MagicDNS 維持不變。",
            ["desc.connecting"] = "正在以單次提權批次啟動隧道並套用 AI /32 路由。",
            ["desc.verifying"] = "正在驗證路由表項與隧道介面狀態，確認後才會顯示已連線。",
            ["desc.connected"] = "隧道、Tailscale 共存與 AI /32 路由皆已通過驗證。",
            ["desc.blocked_exit_node"] = "目前預設路由由 Tailscale Exit Node 或其他全域 VPN 接管；請關閉後再重試。",
            ["desc.route_apply_failed"] = "隧道或路由寫入未完成，目前 AI 流量仍行緊原本網絡，未顯示已連線以免誤判。",
            ["desc.disconnecting"] = "正在移除本程式建立的 AI 路由並停止專用隧道。",

            // Dashboard & AI Services
            ["dashboard.profile_label"] = "WireGuard 設定檔（僅作 AI 分流）",
            ["dashboard.active_node_label"] = "目前連線節點",
            ["dashboard.connecting_node_label"] = "目標連線節點",
            ["dashboard.traffic_title"] = "即時流量",
            ["dashboard.vpn_rate"] = "AI VPN",
            ["dashboard.direct_rate"] = "直連 / 一般",
            ["dashboard.spark_note"] = "輕量介面計數（零 Subprocess）",
            ["dashboard.single_prompt_mac"] = "單次密碼提權",
            ["dashboard.single_prompt_win"] = "單次 UAC 提權",
            ["ai.title"] = "AI 智能分流服務",
            ["ai.subtitle_mac"] = "已連線時切換開關會先暫存，一次「立即套用」只彈 1 次密碼",
            ["ai.subtitle_win"] = "已連線時切換開關會先暫存，一次「立即套用」批次更新路由",
            ["ai.pending_changes"] = "有 {0} 項分流變更待套用 · 批次更新路由（只需 1 次授權）",
            ["ai.active_summary"] = "{0} / {1} 啟用 · {2} 域名",
            ["ai.custom_placeholder"] = "輸入自訂域名，例如 api.mistral.ai 或 *.cursor.sh",
            ["ai.status_on"] = "ON · 經 VPN",
            ["ai.status_off"] = "OFF · 直連",
            ["service.grok.note"] = "預設不含 x.com（避免整站分流）",
            ["service.gemini.optional_google_auth"] = "可選共用登入域名 accounts.google.com",

            // Health Checks
            ["health.title"] = "網絡健康與共存驗證",
            ["health.ok"] = "全部正常",
            ["health.standby"] = "待命",
            ["health.warning"] = "需注意",
            ["health.error"] = "未通過",
            ["health.item.tunnel"] = "Tunnel 與 Source Probe",
            ["health.item.tailscale"] = "Tailscale 共存狀態",
            ["health.item.dns"] = "DNS 與 MagicDNS 完整性",
            ["health.item.routes"] = "AI 路由表已驗證",

            // Rules
            ["rules.refcount_title"] = "共用域名引用計數（Reference Count）",
            ["rules.refcount_sub"] = "關閉單一 AI 服務唔會誤刪其他啟用服務仲用緊嘅驗證或登入域名。",
            ["rules.custom_title"] = "自訂域名清單",
            ["rules.custom_empty"] = "暫未新增自訂域名。",
            ["rules.software_title"] = "軟件分流（Per-App Routing）",
            ["rules.software_mac_badge"] = "macOS 暫不支援",
            ["rules.software_mac_desc"] = "macOS 真正的按 App 分流需要已簽名的 Apple Network Extension entitlement，目前僅支援域名分流。",
            ["rules.software_win_badge"] = "TCP Destination Learner 啟用中",
            ["rules.software_win_desc"] = "保留 Windows 現有的軟件子程序動態學習目的地 IP 分流能力。",

            // Monitor
            ["monitor.title"] = "即時連線活動",
            ["monitor.banner"] = "雙層監控：詳細 Socket 與進程清單只會在此頁開啟時運作，離開自動暫停以節省 CPU。",
            ["monitor.filter_all"] = "全部",
            ["monitor.filter_vpn"] = "AI VPN",
            ["monitor.filter_other"] = "一般 / Tailscale",
            ["monitor.col_process"] = "進程 / App",
            ["monitor.col_domain"] = "目標域名 / IP",
            ["monitor.col_route"] = "路由",
            ["monitor.col_source"] = "來源介面 / IP",
            ["monitor.col_conns"] = "連線數",
            ["monitor.empty"] = "目前無符合條件的連線。",

            // Settings & Advanced
            ["settings.general"] = "一般設定",
            ["settings.language"] = "介面語言",
            ["settings.theme"] = "外觀主題",
            ["settings.theme_desc"] = "自動跟隨系統 Light / Dark Mode",
            ["settings.close_tray_mac"] = "關閉主視窗時縮入 Menu Bar",
            ["settings.close_tray_win"] = "關閉主視窗時縮入 System Tray",
            ["settings.close_tray_desc"] = "關閉視窗只會隱藏介面並保持 AI 分流連線；真正退出請於常駐列選取「退出」。",
            ["settings.restore_exit"] = "退出程式時自動還原路由與 DNS",
            ["settings.restore_exit_desc"] = "僅清理本程式擁有的 AI 路由與 DNS 備份，絕不觸碰 Tailscale。",
            ["settings.env_title"] = "設定檔與自動更新",
            ["settings.config_dir"] = "設定檔掃描目錄",
            ["settings.extra_folders"] = "額外掃描資料夾",
            ["settings.updater_title"] = "GitHub Releases 自動更新",
            ["settings.auto_update"] = "自動檢查並更新（GitHub Releases）",
            ["settings.updater_mac_desc"] = "檢查最新穩定版本並引導使用 install-mac.sh 安全更新。",
            ["settings.updater_win_desc"] = "使用 Transactional 自動更新（SHA-256 驗證 + 失敗自動回滾）。",
            ["advanced.title"] = "進階與緊急修復",
            ["advanced.badge"] = "預設收合",
            ["advanced.repair_title"] = "強制修復路由與系統 DNS",
            ["advanced.repair_desc"] = "移除本程式建立的 AI 路由並還原 DNS 備份，不會影響 Tailscale。",
            ["advanced.full_tunnel_title"] = "全域 VPN 模式（Full Tunnel — Raw Config）",
            ["advanced.full_tunnel_desc"] = "已由主畫面移至此處，避免誤觸接管全機流量、系統 DNS 或中斷 Tailscale。",
            ["advanced.full_tunnel_warn"] = "高風險",
            ["advanced.unlock_full_tunnel"] = "我明白此模式會接管全機流量與 DNS，並可能影響 Tailscale",

            // Tray / Menu Bar
            ["tray.ai_toggles"] = "AI 分流開關",
            ["tray.apply_batch"] = "批次套用變更（{0}）",
            ["tray.tailscale_ok"] = "Tailscale 共存正常",
            ["tray.tailscale_standby"] = "Tailscale 正常待機",
            ["tray.tailscale_conflict"] = "Exit Node 衝突",
            ["tray.no_routes"] = "0 條 AI 路由生效",
            ["tray.heal_routes"] = "修復 AI 路由（1 次密碼）",
            ["tray.degraded"] = "需修復 · 檢查路由或隧道",

            // v0.4.0 Stability, Self-Healing & Mac In-App Update
            ["status.degraded"] = "需注意 · 建議修復連線",
            ["desc.degraded"] = "隧道仍在線，但偵測到路由缺失、DNS 異常、斷流或 Exit Node 衝突。",
            ["action.heal_routes_mac"] = "修復 AI 路由（1 次密碼）",
            ["action.heal_routes_win"] = "修復 AI 路由",
            ["action.install_update"] = "立即更新",
            ["heal.banner_title"] = "偵測到 AI 路由或隧道需要修復",
            ["heal.banner_missing"] = "缺失 {0} 條 AI /32 路由",
            ["heal.banner_new_ips"] = "發現 {0} 個新 AI IP",
            ["heal.banner_tunnel_missing"] = "wgst-split 隧道已中斷（將重新啟動）",
            ["heal.banner_stalled"] = "隧道暫無回應／收發停滯，建議修復或重連",
            ["heal.exit_node_live_title"] = "偵測到連線中途開啟 Exit Node",
            ["heal.exit_node_live_body"] = "目前預設路由已改為另一條 VPN（可能為 Tailscale Exit Node），建議先關閉 Exit Node 或中斷 AI 分流。",
            ["settings.heal_title"] = "穩定性與自動修復",
            ["settings.heal_mode"] = "macOS 修復模式",
            ["settings.heal_mode_desc_mac"] = "「提示我」只在你按下時彈 1 次密碼；「自動」僅在喚醒或轉網絡後觸發（每 10 分鐘最多 1 次）。",
            ["settings.heal_mode_off"] = "關閉（只作偵測）",
            ["settings.heal_mode_prompt"] = "提示我（建議）",
            ["settings.heal_mode_auto"] = "自動（限喚醒／轉網絡後）",
            ["settings.refresh_interval"] = "AI IP 漂移檢查頻率",
            ["settings.refresh_5m"] = "每 5 分鐘",
            ["settings.refresh_10m"] = "每 10 分鐘",
            ["settings.refresh_30m"] = "每 30 分鐘",

            // v0.5.0 Profiles, Latency Probing & Connect Fastest
            ["action.probe_latency"] = "測速",
            ["action.probing_latency"] = "測速中…",
            ["action.connect_fastest"] = "⚡ 連最快節點",
            ["profile.unreachable"] = "無法測速",
            ["profile.no_reachable"] = "未搵到可達嘅 VPN 節點（可能封鎖 ICMP）。",
            ["profile.switched"] = "已切換節點至 {0}",
            ["settings.profiles_title"] = "VPN 節點管理",
            ["settings.profiles_desc"] = "自訂顯示名稱、地區標籤同最愛節點；只儲存非敏感顯示資訊，唔會複製任何 .conf 或私鑰。",
            ["settings.profile_col_fav"] = "最愛",
            ["settings.profile_col_name"] = "顯示名稱",
            ["settings.profile_col_region"] = "地區",
            ["settings.profile_col_latency"] = "延遲",
            ["tray.switch_profile"] = "切換 VPN 節點",
            ["tray.connect_fastest"] = "⚡ 連最快節點",
            ["latency.testing_progress"] = "正在測速 {0} 個節點，請稍候…",
            ["latency.done_summary"] = "✓ 測速完成（{0} / {1} 可達 · {2}）",
            ["latency.done_none"] = "! 測速完成（0 / {0} 可達 — 節點可能封鎖 Ping）",
            ["latency.top_fastest"] = "最快：{0}"
        };

    private static readonly IReadOnlyDictionary<string, string> EnglishStrings =
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            // Navigation
            ["nav.dashboard"] = "Dashboard",
            ["nav.rules"] = "Rules",
            ["nav.monitor"] = "Monitor",
            ["nav.settings"] = "Settings",

            // Common actions
            ["action.connect"] = "Connect AI VPN",
            ["action.disconnect"] = "Disconnect",
            ["action.connecting"] = "Connecting…",
            ["action.retry"] = "Retry",
            ["action.apply_changes"] = "Apply Now",
            ["action.discard"] = "Discard",
            ["action.add"] = "Add",
            ["action.remove"] = "Remove",
            ["action.refresh"] = "Refresh",
            ["action.browse"] = "Browse…",
            ["action.open_dashboard"] = "Open Dashboard",
            ["action.quit_restore"] = "Quit & Restore",
            ["action.repair_now"] = "Repair Now",
            ["action.check_update"] = "Check Now",
            ["action.cleanup_tunnel"] = "Clean Tunnel",
            ["action.show_domains"] = "Show domains",
            ["action.hide_domains"] = "Hide domains",
            ["action.enable_full_tunnel"] = "Enable Full Tunnel",
            ["action.test_config"] = "Test Config",

            // Connection status & descriptions
            ["status.disconnected"] = "Disconnected",
            ["status.connecting"] = "Connecting…",
            ["status.verifying"] = "Verifying Routes…",
            ["status.connected"] = "Connected · AI Split Active",
            ["status.blocked_exit_node"] = "Blocked · Exit Node Detected",
            ["status.route_apply_failed"] = "Not Active · Route Apply Failed",
            ["status.disconnecting"] = "Disconnecting…",
            ["desc.disconnected"] = "Traffic uses your normal network; Tailscale and MagicDNS remain unchanged.",
            ["desc.connecting"] = "Starting the split tunnel and applying AI /32 routes in a single elevation batch.",
            ["desc.verifying"] = "Verifying routing table entries and tunnel state before showing Connected.",
            ["desc.connected"] = "Tunnel, Tailscale coexistence, and AI /32 host routes are verified.",
            ["desc.blocked_exit_node"] = "Default route is owned by Tailscale Exit Node or another full-tunnel VPN. Turn it off and retry.",
            ["desc.route_apply_failed"] = "Tunnel or route application did not complete; AI traffic still uses the normal network.",
            ["desc.disconnecting"] = "Removing app-owned AI routes and stopping the dedicated tunnel.",

            // Dashboard & AI Services
            ["dashboard.profile_label"] = "WireGuard Profile (AI Split Only)",
            ["dashboard.active_node_label"] = "Connected Node",
            ["dashboard.connecting_node_label"] = "Target Node",
            ["dashboard.traffic_title"] = "Live Traffic",
            ["dashboard.vpn_rate"] = "AI VPN",
            ["dashboard.direct_rate"] = "Direct / Normal",
            ["dashboard.spark_note"] = "Lightweight interface counters (no subprocesses)",
            ["dashboard.single_prompt_mac"] = "1 Password Prompt",
            ["dashboard.single_prompt_win"] = "1 UAC Prompt",
            ["ai.title"] = "AI Split Tunnel Services",
            ["ai.subtitle_mac"] = "Toggles stage cleanly while connected so one Apply uses a single password prompt",
            ["ai.subtitle_win"] = "Toggles stage cleanly while connected so one Apply updates routes in a single batch",
            ["ai.pending_changes"] = "{0} pending split-tunnel change(s) · apply in one batch (1 elevation prompt)",
            ["ai.active_summary"] = "{0} / {1} active · {2} domains",
            ["ai.custom_placeholder"] = "Add custom domain, e.g. api.mistral.ai or *.cursor.sh",
            ["ai.status_on"] = "ON · VPN",
            ["ai.status_off"] = "OFF · Direct",
            ["service.grok.note"] = "Excludes x.com by default",
            ["service.gemini.optional_google_auth"] = "Optional shared sign-in domain accounts.google.com",

            // Health Checks
            ["health.title"] = "Network Health & Coexistence",
            ["health.ok"] = "All Healthy",
            ["health.standby"] = "Standby",
            ["health.warning"] = "Attention",
            ["health.error"] = "Failed",
            ["health.item.tunnel"] = "Tunnel & Source Probe",
            ["health.item.tailscale"] = "Tailscale Coexistence",
            ["health.item.dns"] = "DNS & MagicDNS Integrity",
            ["health.item.routes"] = "AI Routes Verified",

            // Rules
            ["rules.refcount_title"] = "Shared-Domain Reference Counts",
            ["rules.refcount_sub"] = "Turning off one AI service never deletes shared auth or challenge domains still used by another.",
            ["rules.custom_title"] = "Custom Domains",
            ["rules.custom_empty"] = "No custom domains added yet.",
            ["rules.software_title"] = "Per-App Software Rules",
            ["rules.software_mac_badge"] = "Unavailable on macOS",
            ["rules.software_mac_desc"] = "True per-app routing on macOS requires a signed Apple Network Extension entitlement; only domain split tunneling is active.",
            ["rules.software_win_badge"] = "TCP Destination Learner Active",
            ["rules.software_win_desc"] = "Preserves Windows subprocess TCP destination learning.",

            // Monitor
            ["monitor.title"] = "Active Connections",
            ["monitor.banner"] = "Two-tier monitoring: detailed socket and process inspection runs only while this tab is open.",
            ["monitor.filter_all"] = "All",
            ["monitor.filter_vpn"] = "AI VPN",
            ["monitor.filter_other"] = "Direct / Tailscale",
            ["monitor.col_process"] = "Process / App",
            ["monitor.col_domain"] = "Domain / IP",
            ["monitor.col_route"] = "Route",
            ["monitor.col_source"] = "Source / Interface",
            ["monitor.col_conns"] = "Conns",
            ["monitor.empty"] = "No matching connections.",

            // Settings & Advanced
            ["settings.general"] = "General",
            ["settings.language"] = "Interface Language",
            ["settings.theme"] = "Appearance",
            ["settings.theme_desc"] = "Follows system Light / Dark Mode",
            ["settings.close_tray_mac"] = "Hide window to Menu Bar on close",
            ["settings.close_tray_win"] = "Hide window to System Tray on close",
            ["settings.close_tray_desc"] = "Closing the window keeps the AI split tunnel active. Use Quit in the tray menu to disconnect and exit.",
            ["settings.restore_exit"] = "Restore normal routing and DNS on quit",
            ["settings.restore_exit_desc"] = "Cleans up only app-owned AI routes and DNS journal entries. Tailscale is never modified.",
            ["settings.env_title"] = "Config Directory & Updates",
            ["settings.config_dir"] = "Scanned Config Directory",
            ["settings.extra_folders"] = "Extra Scan Folders",
            ["settings.updater_title"] = "GitHub Releases Auto-Update",
            ["settings.auto_update"] = "Automatically update from GitHub Releases",
            ["settings.updater_mac_desc"] = "Checks the latest stable release and guides upgrading via install-mac.sh.",
            ["settings.updater_win_desc"] = "Uses transactional auto-updates with SHA-256 verification and automatic rollback.",
            ["advanced.title"] = "Advanced & Troubleshooting",
            ["advanced.badge"] = "Collapsed by default",
            ["advanced.repair_title"] = "Force Repair Routes & DNS",
            ["advanced.repair_desc"] = "Removes app-owned AI routes and restores DNS backup entries without touching Tailscale.",
            ["advanced.full_tunnel_title"] = "Full Tunnel Mode (Raw Config)",
            ["advanced.full_tunnel_desc"] = "Moved off the Dashboard so daily users cannot accidentally route all traffic and DNS through WireGuard.",
            ["advanced.full_tunnel_warn"] = "High Risk",
            ["advanced.unlock_full_tunnel"] = "I understand this routes all traffic and DNS and may disrupt Tailscale",

            // Tray / Menu Bar
            ["tray.ai_toggles"] = "AI Service Toggles",
            ["tray.apply_batch"] = "Apply Changes ({0})",
            ["tray.tailscale_ok"] = "Tailscale coexist OK",
            ["tray.tailscale_standby"] = "Tailscale standby",
            ["tray.tailscale_conflict"] = "Exit Node conflict",
            ["tray.no_routes"] = "0 AI routes applied",
            ["tray.heal_routes"] = "Repair AI Routes (1 Password)",
            ["tray.degraded"] = "Needs repair · check tunnel/routes",

            // v0.4.0 Stability, Self-Healing & Mac In-App Update
            ["status.degraded"] = "Degraded · Repair Recommended",
            ["desc.degraded"] = "Tunnel is up, but missing routes, DNS failure, stall, or an Exit Node conflict was detected.",
            ["action.heal_routes_mac"] = "Repair AI Routes (1 Password)",
            ["action.heal_routes_win"] = "Repair AI Routes",
            ["action.install_update"] = "Install Update",
            ["heal.banner_title"] = "AI routes or tunnel need repair",
            ["heal.banner_missing"] = "{0} AI /32 route(s) missing",
            ["heal.banner_new_ips"] = "{0} new AI IP(s) detected",
            ["heal.banner_tunnel_missing"] = "wgst-split tunnel dropped (will reconnect)",
            ["heal.banner_stalled"] = "Tunnel appears stalled; repair or reconnect recommended",
            ["heal.exit_node_live_title"] = "Exit Node Activated Mid-Session",
            ["heal.exit_node_live_body"] = "Another VPN (such as Tailscale Exit Node) took over the default route. Turn off Exit Node or disconnect AI split tunnel.",
            ["settings.heal_title"] = "Stability & Self-Healing",
            ["settings.heal_mode"] = "macOS Repair Mode",
            ["settings.heal_mode_desc_mac"] = "Prompt asks only when you click (1 password). Auto runs only after wake or network change (max once per 10 min).",
            ["settings.heal_mode_off"] = "Off (detect only)",
            ["settings.heal_mode_prompt"] = "Prompt me (recommended)",
            ["settings.heal_mode_auto"] = "Auto (wake / network change only)",
            ["settings.refresh_interval"] = "AI IP Drift Check Interval",
            ["settings.refresh_5m"] = "Every 5 min",
            ["settings.refresh_10m"] = "Every 10 min",
            ["settings.refresh_30m"] = "Every 30 min",

            // v0.5.0 Profiles, Latency Probing & Connect Fastest
            ["action.probe_latency"] = "Test Speed",
            ["action.probing_latency"] = "Testing…",
            ["action.connect_fastest"] = "⚡ Fastest",
            ["profile.unreachable"] = "Unreachable",
            ["profile.no_reachable"] = "No reachable VPN endpoints found (ICMP may be blocked).",
            ["profile.switched"] = "Switched profile to {0}",
            ["settings.profiles_title"] = "VPN Profile Manager",
            ["settings.profiles_desc"] = "Customize display names, region tags, and favorites. Only non-sensitive metadata is saved; .conf contents and keys are never copied.",
            ["settings.profile_col_fav"] = "Fav",
            ["settings.profile_col_name"] = "Display Name",
            ["settings.profile_col_region"] = "Region",
            ["settings.profile_col_latency"] = "Latency",
            ["tray.switch_profile"] = "Switch VPN Profile",
            ["tray.connect_fastest"] = "⚡ Connect Fastest",
            ["latency.testing_progress"] = "Testing latency across {0} profiles…",
            ["latency.done_summary"] = "✓ Speed test complete ({0} / {1} reachable · {2})",
            ["latency.done_none"] = "! Speed test complete (0 / {0} reachable — ICMP may be blocked)",
            ["latency.top_fastest"] = "Fastest: {0}"
        };

    public static IReadOnlyCollection<string> ZhHantKeys => ZhHantStrings.Keys.ToArray();

    public static IReadOnlyCollection<string> EnglishKeys => EnglishStrings.Keys.ToArray();

    public static string NormalizeLanguageCode(string? code)
    {
        if (string.IsNullOrWhiteSpace(code))
        {
            return TraditionalChinese;
        }

        var normalized = code.Trim().ToLowerInvariant();
        if (normalized.StartsWith("en", StringComparison.Ordinal))
        {
            return English;
        }

        if (normalized.StartsWith("zh", StringComparison.Ordinal))
        {
            return TraditionalChinese;
        }

        return TraditionalChinese;
    }

    public static string Get(string languageCode, string key)
    {
        var normalized = NormalizeLanguageCode(languageCode);
        var table = normalized == English ? EnglishStrings : ZhHantStrings;
        if (table.TryGetValue(key, out var value))
        {
            return value;
        }

        if (EnglishStrings.TryGetValue(key, out var fallback))
        {
            return fallback;
        }

        return key;
    }

    public static string Format(string languageCode, string key, params object[] args)
    {
        var template = Get(languageCode, key);
        return args.Length == 0 ? template : string.Format(template, args);
    }
}

public sealed class LocalizationService : INotifyPropertyChanged
{
    private string currentLanguage;

    public LocalizationService(string? initialLanguage = null)
    {
        currentLanguage = LocalizationCatalog.NormalizeLanguageCode(initialLanguage);
    }

    public string CurrentLanguage
    {
        get => currentLanguage;
        set
        {
            var normalized = LocalizationCatalog.NormalizeLanguageCode(value);
            if (string.Equals(currentLanguage, normalized, StringComparison.Ordinal))
            {
                return;
            }

            currentLanguage = normalized;
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(CurrentLanguage)));
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs("Item[]"));
            LanguageChanged?.Invoke(this, EventArgs.Empty);
        }
    }

    public string this[string key] => LocalizationCatalog.Get(currentLanguage, key);

    public string Format(string key, params object[] args) =>
        LocalizationCatalog.Format(currentLanguage, key, args);

    public event PropertyChangedEventHandler? PropertyChanged;

    public event EventHandler? LanguageChanged;
}
