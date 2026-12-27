using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using WireguardSplitTunnel.MacApp.Views;
using WireguardSplitTunnel.UI.Controls;

namespace WireguardSplitTunnel.MacApp;

public partial class App : Application
{
    private SharedTrayMenuController? trayController;

    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        if (OperatingSystem.IsMacOS()
            && ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            desktop.ShutdownMode = ShutdownMode.OnExplicitShutdown;

            var mainWindow = new MainWindow();
            mainWindow.AttachDesktopLifetime(desktop);
            desktop.MainWindow = mainWindow;

            trayController = new SharedTrayMenuController(this, mainWindow.ViewModel);

            desktop.ShutdownRequested += (_, e) =>
            {
                if (OperatingSystem.IsMacOS() && !mainWindow.IsReadyToCloseWithoutCleanup)
                {
                    e.Cancel = true;
                    _ = mainWindow.RequestQuitAndRestoreAsync();
                }
            };

            desktop.Exit += (_, _) =>
            {
                trayController?.Dispose();
                trayController = null;
            };
        }

        base.OnFrameworkInitializationCompleted();
    }
}
