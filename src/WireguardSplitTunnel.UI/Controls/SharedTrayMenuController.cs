using Avalonia;
using Avalonia.Controls;
using Avalonia.Threading;
using WireguardSplitTunnel.Core.Services;
using WireguardSplitTunnel.UI.ViewModels;

namespace WireguardSplitTunnel.UI.Controls;

public sealed class SharedTrayMenuController : IDisposable
{
    private readonly Application application;
    private readonly MainShellViewModel viewModel;
    private readonly TrayIcon trayIcon;
    private readonly NativeMenuItem statusItem;
    private readonly NativeMenuItem trafficItem;
    private readonly NativeMenuItem connectItem;
    private readonly NativeMenuItem healRoutesItem;
    private readonly NativeMenuItem applyPendingItem;
    private readonly NativeMenuItem profilesSubMenuItem;
    private readonly NativeMenu profilesSubMenu;
    private readonly NativeMenuItem connectFastestItem;
    private readonly NativeMenuItem openDashboardItem;
    private readonly NativeMenuItem quitItem;
    private readonly Dictionary<string, NativeMenuItem> serviceItems = new(StringComparer.OrdinalIgnoreCase);

    private ConnectionLifecycleState? lastIconState;
    private bool updatingMenu;

    public SharedTrayMenuController(Application application, MainShellViewModel viewModel)
    {
        this.application = application ?? throw new ArgumentNullException(nameof(application));
        this.viewModel = viewModel ?? throw new ArgumentNullException(nameof(viewModel));

        statusItem = new NativeMenuItem("WireGuard Switch") { IsEnabled = false };
        trafficItem = new NativeMenuItem("Down 0.0 MB/s · Up 0.0 MB/s") { IsEnabled = false };
        connectItem = new NativeMenuItem("Connect AI VPN");
        connectItem.Click += (_, _) => viewModel.PrimaryConnectCommand.Execute(null);

        healRoutesItem = new NativeMenuItem("Repair AI Routes") { IsVisible = false };
        healRoutesItem.Click += (_, _) => viewModel.HealRoutesCommand.Execute(null);

        applyPendingItem = new NativeMenuItem("Apply Pending Changes") { IsVisible = false };
        applyPendingItem.Click += (_, _) => viewModel.ApplyPendingChangesCommand.Execute(null);

        profilesSubMenu = new NativeMenu();
        profilesSubMenuItem = new NativeMenuItem("Switch VPN Profile")
        {
            Menu = profilesSubMenu
        };
        connectFastestItem = new NativeMenuItem("Connect Fastest");
        connectFastestItem.Click += (_, _) => viewModel.ConnectFastestProfileCommand.Execute(null);

        openDashboardItem = new NativeMenuItem("Open Dashboard");
        openDashboardItem.Click += (_, _) => viewModel.LifecycleController?.ShowMainWindow();

        quitItem = new NativeMenuItem("Quit & Restore");
        quitItem.Click += async (_, _) =>
        {
            if (viewModel.LifecycleController is not null)
            {
                await viewModel.LifecycleController.RequestQuitAndRestoreAsync();
            }
        };

        var menu = new NativeMenu();
        menu.Items.Add(statusItem);
        menu.Items.Add(trafficItem);
        menu.Items.Add(new NativeMenuItemSeparator());
        menu.Items.Add(connectItem);
        menu.Items.Add(healRoutesItem);
        menu.Items.Add(applyPendingItem);
        menu.Items.Add(new NativeMenuItemSeparator());
        menu.Items.Add(profilesSubMenuItem);
        menu.Items.Add(connectFastestItem);
        menu.Items.Add(new NativeMenuItemSeparator());

        foreach (var service in AiServiceCatalog.All)
        {
            var id = service.Id;
            var item = new NativeMenuItem(service.DisplayNameZh)
            {
                ToggleType = NativeMenuItemToggleType.CheckBox
            };
            item.Click += (_, _) =>
            {
                if (updatingMenu)
                {
                    return;
                }

                viewModel.SetServiceEnabledFromTray(id, item.IsChecked);
            };
            serviceItems[id] = item;
            menu.Items.Add(item);
        }

        menu.Items.Add(new NativeMenuItemSeparator());
        menu.Items.Add(openDashboardItem);
        menu.Items.Add(quitItem);

        trayIcon = new TrayIcon
        {
            ToolTipText = "WireGuard Switch",
            Menu = menu,
            IsVisible = true
        };
        trayIcon.Clicked += (_, _) => viewModel.LifecycleController?.ShowMainWindow();

        TrayIcon.SetIcons(application, [trayIcon]);
        viewModel.TrayStateChanged += OnTrayStateChanged;
        RefreshMenu();
    }

    public void Dispose()
    {
        viewModel.TrayStateChanged -= OnTrayStateChanged;
        trayIcon.IsVisible = false;
        trayIcon.Dispose();
        TrayIcon.SetIcons(application, []);
    }

    private void OnTrayStateChanged(object? sender, EventArgs e)
    {
        Dispatcher.UIThread.Post(RefreshMenu);
    }

    private void RefreshMenu()
    {
        updatingMenu = true;
        try
        {
            var state = viewModel.LifecycleState;
            if (lastIconState != state)
            {
                lastIconState = state;
                trayIcon.Icon = TrayIconBitmapFactory.CreateForState(state);
            }

            var nodeSuffix = viewModel.HasActiveProfileBanner
                ? $" · [{viewModel.ActiveProfileRegionTag}] {viewModel.ActiveProfileDisplayName}"
                : string.Empty;
            statusItem.Header = $"{viewModel.HeroStatusTitle}{nodeSuffix} · {viewModel.TrayTailscaleSummary}";
            trafficItem.Header = $"{viewModel.VpnDownText}  {viewModel.VpnUpText}  |  {viewModel.PingText}";
            connectItem.Header = viewModel.PrimaryActionButtonText;

            healRoutesItem.IsVisible = viewModel.HasHealBanner;
            healRoutesItem.Header = viewModel.Text.Get("tray.heal_routes");

            applyPendingItem.IsVisible = viewModel.HasPendingChanges;
            applyPendingItem.Header = viewModel.TrayApplyBatchText;

            profilesSubMenuItem.Header = viewModel.Text.Get("tray.switch_profile");
            connectFastestItem.Header = viewModel.Text.Get("tray.connect_fastest");
            RebuildProfilesSubMenu();

            openDashboardItem.Header = viewModel.Text.OpenDashboard;
            quitItem.Header = viewModel.Text.QuitRestore;

            var enabledSet = viewModel.CurrentState.EnabledAiServiceIds.ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (var service in AiServiceCatalog.All)
            {
                if (serviceItems.TryGetValue(service.Id, out var menuItem))
                {
                    menuItem.Header = service.GetDisplayName(viewModel.Text.CurrentLanguage);
                    menuItem.IsChecked = enabledSet.Contains(service.Id);
                }
            }
        }
        finally
        {
            updatingMenu = false;
        }
    }

    private void RebuildProfilesSubMenu()
    {
        profilesSubMenu.Items.Clear();
        var activePath = viewModel.SelectedConfig?.Path;
        foreach (var profile in viewModel.ConfigOptions.Take(8))
        {
            var path = profile.Path;
            var label = string.IsNullOrWhiteSpace(profile.LatencyBadgeText) || profile.LatencyBadgeText == "--"
                ? $"[{profile.RegionTag}] {profile.DisplayName}"
                : $"[{profile.RegionTag}] {profile.DisplayName} ({profile.LatencyBadgeText})";
            var item = new NativeMenuItem(label)
            {
                ToggleType = NativeMenuItemToggleType.CheckBox,
                IsChecked = string.Equals(path, activePath, StringComparison.OrdinalIgnoreCase)
            };
            item.Click += (_, _) =>
            {
                if (updatingMenu)
                {
                    return;
                }

                viewModel.SwitchOrSelectProfileFromTray(path);
            };
            profilesSubMenu.Items.Add(item);
        }

        profilesSubMenuItem.IsVisible = profilesSubMenu.Items.Count > 0;
    }
}
