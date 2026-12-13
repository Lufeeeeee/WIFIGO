# 生成 WiFiGO 多尺寸图标（assets\icon.ico）。
# 与 assets\icon.svg 同一几何设计：青蓝渐变圆角方底 + 白色 Wi-Fi 三弧 + 圆点。
# 用法：powershell -NoProfile -ExecutionPolicy Bypass -File build\make-icon.ps1
# 输出：src\WiFiGo.App\assets\icon.ico（16/20/24/32/48/64/128/256，PNG 压缩条目）
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$repo = Split-Path -Parent $PSScriptRoot
$outIco = Join-Path $repo 'src\WiFiGo.App\assets\icon.ico'
$sizes = @(16, 20, 24, 32, 48, 64, 128, 256)

# 设计坐标（512 空间）：中心 (256,368)，弧半径 88/158/228，描边 40，圆点 r=26，弧跨垂线 ±48°
function New-IconBitmap([int]$s) {
    $k = $s / 512.0
    $bmp = New-Object System.Drawing.Bitmap($s, $s)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.Clear([System.Drawing.Color]::Transparent)

    # 圆角方底（rx=112）
    $rx = 112.0 * $k
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = $rx * 2
    $path.AddArc(0, 0, $d, $d, 180, 90)
    $path.AddArc($s - $d, 0, $d, $d, 270, 90)
    $path.AddArc($s - $d, $s - $d, $d, $d, 0, 90)
    $path.AddArc(0, $s - $d, $d, $d, 90, 90)
    $path.CloseFigure()
    $brush = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
        (New-Object System.Drawing.Rectangle(0, 0, $s, $s)),
        [System.Drawing.Color]::FromArgb(255, 25, 168, 190),   # #19A8BE
        [System.Drawing.Color]::FromArgb(255, 11, 114, 133),   # #0B7285
        [System.Drawing.Drawing2D.LinearGradientMode]::ForwardDiagonal)
    $g.FillPath($brush, $path)

    # 顶部高光（白 16% → 0，覆盖上 55%）
    $sheen = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
        (New-Object System.Drawing.Rectangle(0, 0, $s, [int]($s * 0.55))),
        [System.Drawing.Color]::FromArgb(41, 255, 255, 255),
        [System.Drawing.Color]::FromArgb(0, 255, 255, 255),
        [System.Drawing.Drawing2D.LinearGradientMode]::Vertical)
    $g.FillPath($sheen, $path)

    # Wi-Fi 三弧（GDI 角度：顶 = 270°，弧跨 222°→318°）
    $cx = 256.0 * $k; $cy = 368.0 * $k
    $white = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::White)
    foreach ($r in @(228.0, 158.0, 88.0)) {
        $rr = $r * $k
        $pen = New-Object System.Drawing.Pen([System.Drawing.Color]::White, [single](40.0 * $k))
        $pen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
        $pen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
        $g.DrawArc($pen, [single]($cx - $rr), [single]($cy - $rr), [single]($rr * 2), [single]($rr * 2), 222, 96)
        $pen.Dispose()
    }
    # 圆点
    $dr = 26.0 * $k
    $g.FillEllipse($white, [single]($cx - $dr), [single]($cy - $dr), [single]($dr * 2), [single]($dr * 2))

    $g.Dispose(); $brush.Dispose(); $white.Dispose(); $path.Dispose()
    return $bmp
}

# PNG 编码
function Get-PngBytes([System.Drawing.Bitmap]$bmp) {
    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $bytes = $ms.ToArray()
    $ms.Dispose()
    return $bytes
}

# 写 ICO 容器（ICONDIR + ICONDIRENTRY[] + PNG 数据）
$pngs = @()
foreach ($s in $sizes) {
    $bmp = New-IconBitmap $s
    $pngs += ,@(Get-PngBytes $bmp)
    $bmp.Dispose()
}

$fs = [System.IO.File]::Create($outIco)
$w = New-Object System.IO.BinaryWriter($fs)
$w.Write([uint16]0)                    # reserved
$w.Write([uint16]1)                    # type: icon
$w.Write([uint16]$sizes.Count)         # count
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $s = $sizes[$i]
    $w.Write([byte]($(if ($s -ge 256) { 0 } else { $s })))   # width（256 → 0）
    $w.Write([byte]($(if ($s -ge 256) { 0 } else { $s })))   # height
    $w.Write([byte]0)                   # color count
    $w.Write([byte]0)                   # reserved
    $w.Write([uint16]1)                 # planes
    $w.Write([uint16]32)                # bit count
    $w.Write([uint32]$pngs[$i].Length)  # size
    $w.Write([uint32]$offset)           # offset
    $offset += $pngs[$i].Length
}
foreach ($p in $pngs) { $w.Write([byte[]]$p) }
$w.Dispose(); $fs.Dispose()

$fi = Get-Item $outIco
Write-Host ("已生成 {0}（{1:N0} B，尺寸 {2}）" -f $outIco, $fi.Length, ($sizes -join '/'))