using Avalonia;
using Avalonia.Controls;
using WireguardSplitTunnel.UI.ViewModels;

namespace WireguardSplitTunnel.UI.Views;

public partial class MainShellView : UserControl
{
    public MainShellView()
    {
        InitializeComponent();
        AttachedToVisualTree += OnAttachedToVisualTree;
        DataContextChanged += OnDataContextChanged;
    }

    private void OnAttachedToVisualTree(object? sender, VisualTreeAttachmentEventArgs e)
    {
        AttachTopLevelProvider();
    }

    private void OnDataContextChanged(object? sender, EventArgs e)
    {
        AttachTopLevelProvider();
    }

    private void AttachTopLevelProvider()
    {
        if (DataContext is MainShellViewModel vm)
        {
            vm.TopLevelProvider = () => TopLevel.GetTopLevel(this);
        }
    }
}
