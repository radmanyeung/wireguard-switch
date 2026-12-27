using System.Collections.ObjectModel;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using WireguardSplitTunnel.Core.Services;

namespace WireguardSplitTunnel.UI.Dialogs;

public sealed class RunningSoftwarePickerDialog : Window
{
    private readonly List<PickerItem> allItems;
    private readonly ObservableCollection<PickerItem> visibleItems = [];
    private readonly TextBox searchBox;
    private readonly TextBlock statusText;

    public RunningSoftwarePickerDialog(IReadOnlyList<RunningSoftwareCandidate> candidates)
    {
        Title = "Pick Running App";
        Width = 680;
        Height = 460;
        MinWidth = 520;
        MinHeight = 360;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;

        allItems = candidates.Select(candidate => new PickerItem(candidate)).ToList();

        searchBox = new TextBox
        {
            Watermark = "Search by process name or executable path..."
        };
        searchBox.TextChanged += (_, _) => ApplyFilter();

        statusText = new TextBlock
        {
            FontSize = 12,
            VerticalAlignment = VerticalAlignment.Center
        };

        var listBox = new ListBox
        {
            ItemsSource = visibleItems
        };
        listBox.ItemTemplate = new Avalonia.Controls.Templates.FuncDataTemplate<PickerItem>((item, _) =>
        {
            if (item is null)
            {
                return new TextBlock();
            }

            var check = new CheckBox
            {
                IsChecked = item.Selected,
                VerticalAlignment = VerticalAlignment.Center
            };
            check.IsCheckedChanged += (_, _) => item.Selected = check.IsChecked == true;

            var grid = new Grid
            {
                ColumnDefinitions = new ColumnDefinitions("Auto,160,*"),
                Margin = new Thickness(4, 2)
            };
            Grid.SetColumn(check, 0);
            grid.Children.Add(check);

            var procText = new TextBlock
            {
                Text = item.Candidate.ProcessName,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(8, 0, 10, 0),
                TextTrimming = Avalonia.Media.TextTrimming.CharacterEllipsis
            };
            Grid.SetColumn(procText, 1);
            grid.Children.Add(procText);

            var pathText = new TextBlock
            {
                Text = ShortenPath(item.Candidate.ExecutablePath),
                VerticalAlignment = VerticalAlignment.Center,
                FontSize = 11,
                Opacity = 0.72,
                TextTrimming = Avalonia.Media.TextTrimming.CharacterEllipsis
            };
            Grid.SetColumn(pathText, 2);
            grid.Children.Add(pathText);

            return grid;
        });

        var addButton = new Button
        {
            Content = "Add Selected",
            IsDefault = true,
            Padding = new Thickness(14, 6)
        };
        addButton.Click += async (_, _) =>
        {
            SelectedCandidates = allItems
                .Where(item => item.Selected)
                .Select(item => item.Candidate)
                .ToArray();
            if (SelectedCandidates.Count == 0)
            {
                await AvaloniaModalDialog.ShowWarningAsync(this, "Select at least one running app.", "WireGuard Switch");
                return;
            }

            Close(true);
        };

        var cancelButton = new Button
        {
            Content = "Cancel",
            IsCancel = true,
            Padding = new Thickness(14, 6)
        };
        cancelButton.Click += (_, _) => Close(false);

        var root = new Grid
        {
            RowDefinitions = new RowDefinitions("Auto,*,Auto"),
            Margin = new Thickness(16)
        };

        Grid.SetRow(searchBox, 0);
        root.Children.Add(searchBox);

        var listBorder = new Border
        {
            Margin = new Thickness(0, 10, 0, 10),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(8),
            Child = listBox
        };
        Grid.SetRow(listBorder, 1);
        root.Children.Add(listBorder);

        var footer = new DockPanel();
        var buttons = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 8
        };
        buttons.Children.Add(cancelButton);
        buttons.Children.Add(addButton);
        DockPanel.SetDock(buttons, Dock.Right);
        footer.Children.Add(buttons);
        footer.Children.Add(statusText);
        Grid.SetRow(footer, 2);
        root.Children.Add(footer);

        Content = root;
        ApplyFilter();
    }

    public IReadOnlyList<RunningSoftwareCandidate> SelectedCandidates { get; private set; } = [];

    private void ApplyFilter()
    {
        var needle = searchBox.Text?.Trim() ?? string.Empty;
        visibleItems.Clear();
        foreach (var item in allItems.Where(item => item.Matches(needle)))
        {
            visibleItems.Add(item);
        }

        statusText.Text = visibleItems.Count == 0
            ? "No running apps with readable executable paths found."
            : $"{visibleItems.Count} app{(visibleItems.Count == 1 ? string.Empty : "s")} found";
    }

    private static string ShortenPath(string path)
    {
        var directory = Path.GetDirectoryName(path);
        var fileName = Path.GetFileName(path);
        if (string.IsNullOrWhiteSpace(directory))
        {
            return fileName;
        }

        return directory.Length <= 52
            ? path
            : $"{directory[..24]}...{directory[^24..]}\\{fileName}";
    }

    private sealed class PickerItem(RunningSoftwareCandidate candidate)
    {
        public RunningSoftwareCandidate Candidate { get; } = candidate;
        public bool Selected { get; set; }

        public bool Matches(string needle) =>
            string.IsNullOrWhiteSpace(needle)
            || Candidate.ProcessName.Contains(needle, StringComparison.OrdinalIgnoreCase)
            || Candidate.ExecutablePath.Contains(needle, StringComparison.OrdinalIgnoreCase);
    }
}
