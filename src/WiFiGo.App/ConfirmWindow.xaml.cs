using System.Windows;

namespace WiFiGo.App;

/// 关窗三选确认对话框（PRD D-4 / 19.2：停止并退出 / 隐藏到托盘 / 取消）。
public enum ConfirmCloseResult { Cancel, HideToTray, StopAndExit }

public partial class ConfirmWindow : Window
{
    public ConfirmCloseResult Result { get; private set; } = ConfirmCloseResult.Cancel;

    public ConfirmWindow(string title, string message,
        string primaryText = "停止热点并退出", string secondaryText = "隐藏到托盘")
    {
        InitializeComponent();
        TitleText.Text = title;
        MessageText.Text = message;
        PrimaryButton.Content = primaryText;
        SecondaryButton.Content = secondaryText;
        Loaded += (_, _) => PrimaryButton.Focus();
    }

    private void Primary(object sender, RoutedEventArgs e)
    {
        Result = ConfirmCloseResult.StopAndExit;
        DialogResult = true;
    }

    private void Secondary(object sender, RoutedEventArgs e)
    {
        Result = ConfirmCloseResult.HideToTray;
        DialogResult = true;
    }

    private void Cancel(object sender, RoutedEventArgs e)
    {
        Result = ConfirmCloseResult.Cancel;
        DialogResult = false;
    }
}
