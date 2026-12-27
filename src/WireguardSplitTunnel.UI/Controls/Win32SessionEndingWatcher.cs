using Avalonia.Controls;

namespace WireguardSplitTunnel.UI.Controls;

public static class Win32SessionEndingWatcher
{
    private const uint WmQueryEndSession = 0x0011;
    private const uint WmEndSession = 0x0016;

    public static void Attach(TopLevel topLevel, Action onSessionEnding)
    {
        ArgumentNullException.ThrowIfNull(topLevel);
        ArgumentNullException.ThrowIfNull(onSessionEnding);

        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        Win32Properties.AddWndProcHookCallback(
            topLevel,
            (IntPtr _, uint msg, IntPtr _, IntPtr _, ref bool handled) =>
            {
                if (msg == WmQueryEndSession || msg == WmEndSession)
                {
                    onSessionEnding();
                }

                handled = false;
                return IntPtr.Zero;
            });
    }
}
