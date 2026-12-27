using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using WireguardSplitTunnel.Core.Services;

namespace WireguardSplitTunnel.UI.Controls;

public sealed class TrafficSparklineControl : Control
{
    public static readonly StyledProperty<IReadOnlyList<NetworkGraphSample>?> SamplesProperty =
        AvaloniaProperty.Register<TrafficSparklineControl, IReadOnlyList<NetworkGraphSample>?>(nameof(Samples));

    private static readonly IPen GridPen = new Pen(new SolidColorBrush(Color.FromArgb(64, 148, 163, 184)), 1);
    private static readonly IPen VpnPen = new Pen(new SolidColorBrush(Color.FromRgb(16, 185, 129)), 2)
    {
        LineJoin = PenLineJoin.Round,
        LineCap = PenLineCap.Round
    };
    private static readonly IBrush VpnFillBrush = new SolidColorBrush(Color.FromArgb(42, 16, 185, 129));
    private static readonly IPen DirectPen = new Pen(new SolidColorBrush(Color.FromRgb(59, 130, 246)), 1.75)
    {
        LineJoin = PenLineJoin.Round,
        LineCap = PenLineCap.Round
    };

    static TrafficSparklineControl()
    {
        AffectsRender<TrafficSparklineControl>(SamplesProperty);
    }

    public IReadOnlyList<NetworkGraphSample>? Samples
    {
        get => GetValue(SamplesProperty);
        set => SetValue(SamplesProperty, value);
    }

    public override void Render(DrawingContext context)
    {
        base.Render(context);

        var width = Bounds.Width;
        var height = Bounds.Height;
        if (width <= 4 || height <= 4)
        {
            return;
        }

        const double padY = 6;
        var plotHeight = Math.Max(4, height - (padY * 2));

        // Subtle horizontal guide lines
        for (var i = 0; i <= 2; i++)
        {
            var y = padY + (plotHeight * i / 2d);
            context.DrawLine(GridPen, new Point(0, y), new Point(width, y));
        }

        var samples = Samples;
        if (samples is null || samples.Count < 2)
        {
            return;
        }

        var maxValue = Math.Max(
            1d,
            samples.Max(sample => Math.Max(sample.VpnMbps, sample.NormalMbps)));

        DrawSeries(context, samples, width, plotHeight, padY, maxValue, useVpn: false, DirectPen, fillBrush: null);
        DrawSeries(context, samples, width, plotHeight, padY, maxValue, useVpn: true, VpnPen, VpnFillBrush);
    }

    private static void DrawSeries(
        DrawingContext context,
        IReadOnlyList<NetworkGraphSample> samples,
        double width,
        double plotHeight,
        double padY,
        double maxValue,
        bool useVpn,
        IPen strokePen,
        IBrush? fillBrush)
    {
        var geometry = new StreamGeometry();
        var stepX = width / Math.Max(1, samples.Count - 1);

        using (var ctx = geometry.Open())
        {
            for (var i = 0; i < samples.Count; i++)
            {
                var value = useVpn ? samples[i].VpnMbps : samples[i].NormalMbps;
                var x = i * stepX;
                var ratio = Math.Clamp(value / maxValue, 0d, 1d);
                var y = padY + plotHeight - (ratio * plotHeight);
                var pt = new Point(x, y);
                if (i == 0)
                {
                    ctx.BeginFigure(pt, isFilled: fillBrush is not null);
                }
                else
                {
                    ctx.LineTo(pt);
                }
            }

            if (fillBrush is not null)
            {
                ctx.LineTo(new Point(width, padY + plotHeight));
                ctx.LineTo(new Point(0, padY + plotHeight));
                ctx.EndFigure(isClosed: true);
            }
            else
            {
                ctx.EndFigure(isClosed: false);
            }
        }

        if (fillBrush is not null)
        {
            context.DrawGeometry(fillBrush, pen: null, geometry);

            var lineGeometry = new StreamGeometry();
            using (var lineCtx = lineGeometry.Open())
            {
                for (var i = 0; i < samples.Count; i++)
                {
                    var value = samples[i].VpnMbps;
                    var x = i * stepX;
                    var ratio = Math.Clamp(value / maxValue, 0d, 1d);
                    var y = padY + plotHeight - (ratio * plotHeight);
                    var pt = new Point(x, y);
                    if (i == 0)
                    {
                        lineCtx.BeginFigure(pt, isFilled: false);
                    }
                    else
                    {
                        lineCtx.LineTo(pt);
                    }
                }

                lineCtx.EndFigure(isClosed: false);
            }

            context.DrawGeometry(brush: null, strokePen, lineGeometry);
        }
        else
        {
            context.DrawGeometry(brush: null, strokePen, geometry);
        }
    }
}
