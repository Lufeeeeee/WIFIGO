using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows.Forms;
using WiFiGo.App.ViewModels;

namespace WiFiGo.App;

/// 托盘图标（PRD 20.8.3：运行中绿点、降级黄点、失败红点；菜单固定三项：
/// 打开主窗口 / 停止并退出 / 仅退出）。
/// 「仅退出」语义 = 隐藏到托盘常驻（D-4：关窗≠退出，托盘常驻保证热点状态可见）。
internal sealed class HotspotTray : IDisposable
{
    private static readonly Color Green = Color.FromArgb(18, 184, 134);
    private static readonly Color Yellow = Color.FromArgb(245, 159, 0);
    private static readonly Color Red = Color.FromArgb(229, 72, 77);
    private static readonly Color Gray = Color.FromArgb(152, 162, 179);

    private readonly ContextMenuStrip _menu = new();
    private readonly NotifyIcon _icon;
    private readonly ToolStripMenuItem _openItem;
    private readonly Dictionary<TrayDot, Icon> _icons = new();
    private readonly List<IntPtr> _iconHandles = [];
    private TrayDot _current = TrayDot.Gray;

    /// <param name="show">打开主窗口</param>
    /// <param name="hide">仅退出（隐藏到托盘）</param>
    /// <param name="stopAndExit">停止热点并退出（App.ShutdownAndExitAsync）</param>
    public HotspotTray(Action show, Action hide, Action stopAndExit)
    {
        _openItem = new ToolStripMenuItem("打开主窗口", null, (_, _) => show());
        _menu.Items.Add(_openItem);
        _menu.Items.Add(new ToolStripMenuItem("停止并退出…", null, (_, _) => stopAndExit()));
        _menu.Items.Add(new ToolStripMenuItem("仅退出（隐藏到托盘）", null, (_, _) => hide()));

        _icon = new NotifyIcon
        {
            Icon = GetIcon(TrayDot.Gray),
            Text = "WiFiGO",
            ContextMenuStrip = _menu,
            Visible = true,
        };
        _icon.DoubleClick += (_, _) => show();
    }

    /// 状态点颜色（绿=Running / 黄=Degraded、冷启动、限速 / 红=Failed、安全阀 / 灰=未启动）。
    public void UpdateState(TrayDot dot, string tooltip)
    {
        if (_icon is null) return;
        if (dot != _current)
        {
            _current = dot;
            _icon.Icon = GetIcon(dot);
        }
        _icon.Text = tooltip;
    }

    /// 主窗口可见性联动：窗口显示时托盘菜单「打开主窗口」置灰（无意义）。
    public void SetWindowVisible(bool visible)
    {
        if (_openItem is not null) _openItem.Enabled = !visible;
    }

    private Icon GetIcon(TrayDot dot)
    {
        if (_icons.TryGetValue(dot, out var cached)) return cached;

        var color = dot switch
        {
            TrayDot.Green => Green,
            TrayDot.Yellow => Yellow,
            TrayDot.Red => Red,
            _ => Gray,
        };

        // 与 assets\icon.svg 同几何：青蓝渐变圆角方底 + 白色 Wi-Fi 三弧 + 圆点，
        // 右下角叠加状态色圆徽（绿=Running / 黄=降级 / 红=失败 / 灰=未启动）。
        using var bmp = new Bitmap(32, 32);
        using (var g = Graphics.FromImage(bmp))
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Color.Transparent);

            // 圆角方底（rx=7/32）
            using var squircle = new GraphicsPath();
            const float rx = 7f;
            squircle.AddArc(0, 0, rx * 2, rx * 2, 180, 90);
            squircle.AddArc(32 - rx * 2, 0, rx * 2, rx * 2, 270, 90);
            squircle.AddArc(32 - rx * 2, 32 - rx * 2, rx * 2, rx * 2, 0, 90);
            squircle.AddArc(0, 32 - rx * 2, rx * 2, rx * 2, 90, 90);
            squircle.CloseFigure();
            using (var bg = new LinearGradientBrush(new Rectangle(0, 0, 32, 32),
                     Color.FromArgb(255, 25, 168, 190), Color.FromArgb(255, 11, 114, 133),
                     LinearGradientMode.ForwardDiagonal))
            {
                g.FillPath(bg, squircle);
            }

            // Wi-Fi 三弧：设计中心 (16,23)，半径 14.25/9.875/5.5，描边 2.5，顶±48°
            using (var pen = new Pen(Color.White, 2.5f))
            {
                pen.StartCap = LineCap.Round;
                pen.EndCap = LineCap.Round;
                foreach (var r in new[] { 14.25f, 9.875f, 5.5f })
                {
                    g.DrawArc(pen, 16f - r, 23f - r, r * 2, r * 2, 222, 96);
                }
            }
            using (var glyphDot = new SolidBrush(Color.White))
            {
                g.FillEllipse(glyphDot, 16f - 1.625f, 23f - 1.625f, 3.25f, 3.25f);
            }

            // 状态徽标（右下角，白圈垫底）
            using (var ring = new SolidBrush(Color.White))
            {
                g.FillEllipse(ring, 20f, 20f, 12f, 12f);
            }
            using (var badge = new SolidBrush(color))
            {
                g.FillEllipse(badge, 21.4f, 21.4f, 9.2f, 9.2f);
            }
        }

        var handle = bmp.GetHicon();
        _iconHandles.Add(handle);
        var icon = Icon.FromHandle(handle);
        _icons[dot] = icon;
        return icon;
    }

    public void Dispose()
    {
        try
        {
            _icon.Visible = false;
            _icon.Dispose();
        }
        catch { }
        _menu.Dispose();
        foreach (var icon in _icons.Values) icon.Dispose();
        foreach (var handle in _iconHandles) DestroyIcon(handle);
        _iconHandles.Clear();
        _icons.Clear();
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyIcon(IntPtr handle);
}
