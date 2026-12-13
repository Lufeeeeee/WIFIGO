using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Windows.Input;

namespace WiFiGo.App.ViewModels;

/// 手写 MVVM 基础设施（项目未引用 CommunityToolkit.Mvvm）。
/// ObservableObject：INotifyPropertyChanged + SetProperty；
/// RelayCommand：同步命令；AsyncRelayCommand：异步命令（IsBusy 防重入）。

public abstract class ObservableObject : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;

    protected void OnPropertyChanged([CallerMemberName] string? name = null)
        => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));

    protected bool SetProperty<T>(ref T field, T value, [CallerMemberName] string? name = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value)) return false;
        field = value;
        OnPropertyChanged(name);
        return true;
    }
}

/// 同步命令。CanExecute 变化时调用 RaiseCanExecuteChanged。
public sealed class RelayCommand : ICommand
{
    private readonly Action<object?> _execute;
    private readonly Func<object?, bool>? _canExecute;

    public RelayCommand(Action<object?> execute, Func<object?, bool>? canExecute = null)
    {
        _execute = execute ?? throw new ArgumentNullException(nameof(execute));
        _canExecute = canExecute;
    }

    public RelayCommand(Action execute, Func<bool>? canExecute = null)
    {
        ArgumentNullException.ThrowIfNull(execute);
        _execute = _ => execute();
        _canExecute = canExecute is null ? null : _ => canExecute();
    }

    public event EventHandler? CanExecuteChanged;

    public bool CanExecute(object? parameter) => _canExecute is null || _canExecute(parameter);

    public void Execute(object? parameter) => _execute(parameter);

    public void RaiseCanExecuteChanged() => CanExecuteChanged?.Invoke(this, EventArgs.Empty);
}

/// 异步命令：IsBusy 防重入——执行期间再次 Execute 直接忽略；
/// IsBusy / CanExecuteChanged 自动通知（命令按钮可用状态跟随）。
public sealed class AsyncRelayCommand : ICommand
{
    private readonly Func<CancellationToken, Task> _execute;
    private readonly Func<bool>? _canExecute;
    private readonly CancellationTokenSource _cts = new();
    private bool _isBusy;

    public AsyncRelayCommand(Func<Task> execute, Func<bool>? canExecute = null)
    {
        ArgumentNullException.ThrowIfNull(execute);
        _execute = _ => execute();
        _canExecute = canExecute;
    }

    public AsyncRelayCommand(Func<CancellationToken, Task> execute, Func<bool>? canExecute = null)
    {
        _execute = execute ?? throw new ArgumentNullException(nameof(execute));
        _canExecute = canExecute;
    }

    /// 执行中标志（UI 可绑定；防重入由本类内部保证）。
    public bool IsBusy
    {
        get => _isBusy;
        private set
        {
            if (_isBusy == value) return;
            _isBusy = value;
            RaiseCanExecuteChanged();
        }
    }

    public event EventHandler? CanExecuteChanged;

    public bool CanExecute(object? parameter) => !IsBusy && (_canExecute is null || _canExecute());

    public void Execute(object? parameter) => _ = RunAsync();

    public void RaiseCanExecuteChanged() => CanExecuteChanged?.Invoke(this, EventArgs.Empty);

    private async Task RunAsync()
    {
        if (IsBusy) return;   // 防重入
        IsBusy = true;
        try
        {
            await _execute(_cts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // 取消 = 正常路径
        }
        catch
        {
            // 命令层吞异常：Orchestrator 契约保证不抛；此处兜底防止 UI 线程崩溃。
        }
        finally
        {
            IsBusy = false;
        }
    }
}
