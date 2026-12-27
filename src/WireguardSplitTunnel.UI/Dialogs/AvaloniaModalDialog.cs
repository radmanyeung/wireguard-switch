using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;

namespace WireguardSplitTunnel.UI.Dialogs;

public enum ModalDialogResult
{
    Cancel = 0,
    Ok = 1,
    Yes = 2,
    No = 3
}

public static class AvaloniaModalDialog
{
    public static Task ShowInfoAsync(Window? owner, string message, string title = "WireGuard Switch") =>
        ShowAsync(owner, title, message, [(ModalDialogResult.Ok, "OK", false, true)]);

    public static Task ShowWarningAsync(Window? owner, string message, string title = "WireGuard Switch") =>
        ShowAsync(owner, title, message, [(ModalDialogResult.Ok, "OK", false, true)]);

    public static async Task<bool> ConfirmYesNoDefaultNoAsync(
        Window? owner,
        string message,
        string title = "WireGuard Switch")
    {
        var result = await ShowAsync(
            owner,
            title,
            message,
            [
                (ModalDialogResult.Yes, "Yes", false, false),
                (ModalDialogResult.No, "No", true, true)
            ]);
        return result == ModalDialogResult.Yes;
    }

    public static Task<ModalDialogResult> ShowYesNoCancelAsync(
        Window? owner,
        string message,
        string title = "WireGuard Switch") =>
        ShowAsync(
            owner,
            title,
            message,
            [
                (ModalDialogResult.Yes, "Yes", false, false),
                (ModalDialogResult.No, "No", false, false),
                (ModalDialogResult.Cancel, "Cancel", true, true)
            ]);

    private static async Task<ModalDialogResult> ShowAsync(
        Window? owner,
        string title,
        string message,
        IReadOnlyList<(ModalDialogResult Result, string Label, bool IsDefault, bool IsCancel)> buttons)
    {
        var selected = ModalDialogResult.Cancel;
        if (buttons.Any(button => button.IsCancel))
        {
            selected = buttons.First(button => button.IsCancel).Result;
        }

        var dialog = new Window
        {
            Title = title,
            Width = 460,
            SizeToContent = SizeToContent.Height,
            CanResize = false,
            WindowStartupLocation = owner is null ? WindowStartupLocation.CenterScreen : WindowStartupLocation.CenterOwner
        };

        var buttonPanel = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right,
            Spacing = 8,
            Margin = new Thickness(0, 12, 0, 0)
        };

        foreach (var (result, label, isDefault, isCancel) in buttons)
        {
            var button = new Button
            {
                Content = label,
                MinWidth = 84,
                IsDefault = isDefault,
                IsCancel = isCancel,
                HorizontalContentAlignment = HorizontalAlignment.Center,
                Padding = new Thickness(14, 6)
            };
            button.Click += (_, _) =>
            {
                selected = result;
                dialog.Close(result);
            };
            buttonPanel.Children.Add(button);
        }

        dialog.Content = new Border
        {
            Padding = new Thickness(20),
            Child = new StackPanel
            {
                Spacing = 8,
                Children =
                {
                    new TextBlock
                    {
                        Text = message,
                        TextWrapping = TextWrapping.Wrap,
                        FontSize = 13
                    },
                    buttonPanel
                }
            }
        };

        if (owner is not null)
        {
            if (!owner.IsVisible)
            {
                owner.Show();
                owner.WindowState = WindowState.Normal;
                owner.Activate();
            }

            return await dialog.ShowDialog<ModalDialogResult>(owner);
        }

        var tcs = new TaskCompletionSource<ModalDialogResult>();
        dialog.Closed += (_, _) => tcs.TrySetResult(selected);
        dialog.Show();
        return await tcs.Task;
    }
}
