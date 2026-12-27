using System.Runtime.InteropServices;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Media.Imaging;
using Avalonia.Platform;
using WireguardSplitTunnel.Core.Services;

namespace WireguardSplitTunnel.UI.Controls;

public static class TrayIconBitmapFactory
{
    public static WindowIcon CreateForState(ConnectionLifecycleState state)
    {
        var (r, g, b) = state switch
        {
            ConnectionLifecycleState.Connected => ((byte)16, (byte)185, (byte)129),
            ConnectionLifecycleState.Connecting or ConnectionLifecycleState.Verifying or ConnectionLifecycleState.Disconnecting => ((byte)59, (byte)130, (byte)246),
            ConnectionLifecycleState.BlockedByExitNode or ConnectionLifecycleState.Degraded => ((byte)245, (byte)158, (byte)11),
            ConnectionLifecycleState.RouteApplyFailed => ((byte)239, (byte)68, (byte)68),
            _ => ((byte)148, (byte)163, (byte)184)
        };

        const int size = 32;
        var pixels = new byte[size * size * 4];
        const double center = (size - 1) / 2.0;

        for (var y = 0; y < size; y++)
        {
            for (var x = 0; x < size; x++)
            {
                var dx = x - center;
                var dy = y - center;
                var dist = Math.Sqrt((dx * dx) + (dy * dy));
                var idx = ((y * size) + x) * 4;

                // Outer shield ring (crisp high-contrast border)
                if (dist is >= 10.5 and <= 13.5)
                {
                    var edge = dist < 11.5 ? dist - 10.5 : 13.5 - dist;
                    var alpha = (byte)Math.Clamp(edge * 255.0, 0, 255);
                    pixels[idx + 0] = b;
                    pixels[idx + 1] = g;
                    pixels[idx + 2] = r;
                    pixels[idx + 3] = alpha;
                }
                else if (dist <= 8.2)
                {
                    var alpha = dist <= 7.0 ? (byte)255 : (byte)Math.Clamp((8.2 - dist) / 1.2 * 255.0, 0, 255);
                    pixels[idx + 0] = b;
                    pixels[idx + 1] = g;
                    pixels[idx + 2] = r;
                    pixels[idx + 3] = alpha;
                }
            }
        }

        var bitmap = new WriteableBitmap(
            new PixelSize(size, size),
            new Vector(96, 96),
            PixelFormat.Bgra8888,
            AlphaFormat.Premul);

        using (var fb = bitmap.Lock())
        {
            Marshal.Copy(pixels, 0, fb.Address, pixels.Length);
        }

        return new WindowIcon(bitmap);
    }
}
