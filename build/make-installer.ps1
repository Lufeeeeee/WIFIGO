# make-installer.ps1 — 把 artifacts\win-x64 打包成 MSI 安装包（WiX v4/wxs + WixToolset.Sdk）
# 流水线：生成 wifi-go.wxs → dotnet build（Platform=x64）→ 拷贝到 artifacts\install → wix msi validate
# 依赖：dotnet tool wix（eula accept wix7）、WixToolset.UI.wixext 扩展、NuGet 源 api.nuget.org
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$src = Join-Path $repo 'artifacts\win-x64'
$out = Join-Path $repo 'artifacts\install'
$installerDir = Join-Path $repo 'installer'
New-Item -ItemType Directory -Force -Path $out, $installerDir | Out-Null

$env:DOTNET_ROOT = 'C:\Users\admin\.dotnet'
$dotnet = Join-Path $env:DOTNET_ROOT 'dotnet.exe'

$version = '0.4.0'
$product = 'WiFiGO'
$upgradeCode = 'C7A4E5B1-93F2-4D8A-B6C0-5E1F2A9D7301'

# ---------- license.rtf（\uNNNN 转义中文） ----------
function ConvertTo-RtfText([string]$s) {
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in $s.ToCharArray()) {
        $code = [int]$ch
        if ($code -eq 92) { [void]$sb.Append('\\') }
        elseif ($code -eq 123) { [void]$sb.Append('\{') }
        elseif ($code -eq 125) { [void]$sb.Append('\}') }
        elseif ($code -lt 128) { [void]$sb.Append($ch) }
        else { [void]$sb.Append('\u' + $code + '?') }
    }
    return $sb.ToString()
}
$licenseLines = @(
    'WiFiGO 0.4.0 安装协议',
    '',
    '本软件按「现状」提供，仅供已获授权的网络环境下的个人学习与测试使用。',
    '使用者应遵守所在网络的服务条款与当地法律法规；因滥用本软件造成的后果由使用者自行承担。',
    '软件包含的内核组件（WinDivert）仅在获得管理员授权并启动数据面时加载。',
    '卸载：通过「设置 → 应用」或控制面板卸载本程序；运行期数据保留在 %LOCALAPPDATA%\WiFiGO，如需彻底清除请手动删除该目录。',
    '',
    '点击「下一步」即表示您已阅读并同意上述条款。'
)
$rtf = "{\rtf1\ansi\deff0 " + (($licenseLines | ForEach-Object { ConvertTo-RtfText $_ }) -join '\par ') + " }"
[System.IO.File]::WriteAllText((Join-Path $installerDir 'license.rtf'), $rtf, (New-Object System.Text.UTF8Encoding($false)))

# ---------- 扫描产物 ----------
$files = Get-ChildItem $src -Recurse -File | Where-Object { $_.Extension -ne '.pdb' } | Sort-Object FullName
$base = $src.TrimEnd('\')

function Sanitize([string]$s) { return ($s -replace '[^A-Za-z0-9_]', '_') }
function GuidFrom([string]$s) {
    $md5 = [System.Security.Cryptography.MD5]::Create()
    $hash = $md5.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($s))
    $b = ($hash[0..15] | ForEach-Object { $_.ToString('x2') }) -join ''
    return ('{' + $b.Substring(0,8) + '-' + $b.Substring(8,4) + '-' + $b.Substring(12,4) + '-' + $b.Substring(16,4) + '-' + $b.Substring(20,12) + '}')
}

# 子目录集合（相对路径的目录段）
$dirIds = @{}
$dirOrder = New-Object System.Collections.Generic.List[string]
foreach ($f in $files) {
    $rel = $f.FullName.Substring($base.Length + 1)
    $segs = $rel -split '\\'
    for ($i = 0; $i -lt $segs.Length - 1; $i++) {
        $key = ($segs[0..$i] -join '\')
        if (-not $dirIds.ContainsKey($key)) {
            $dirIds[$key] = 'Dir_' + (($segs[0..$i] | ForEach-Object { Sanitize $_ }) -join '_')
            [void]$dirOrder.Add($key)
        }
    }
}

# ---------- 组装 v4/wxs ----------
$x = New-Object System.Text.StringBuilder
[void]$x.AppendLine('<Wix xmlns="http://wixtoolset.org/schemas/v4/wxs" xmlns:ui="http://wixtoolset.org/schemas/v4/wxs/ui">')
[void]$x.AppendLine('  <Package Version="' + $version + '" Scope="perMachine" Name="' + $product + '" Language="2052" Codepage="936" Manufacturer="WiFiGO" UpgradeCode="' + $upgradeCode + '">')
[void]$x.AppendLine('    <SummaryInformation />')
[void]$x.AppendLine('    <MajorUpgrade Schedule="afterInstallInitialize" DowngradeErrorMessage="已安装更新版本的 WiFiGO，安装程序即将退出。" />')
[void]$x.AppendLine('    <MediaTemplate EmbedCab="yes" />')
[void]$x.AppendLine('    <Icon Id="AppIcon" SourceFile="' + (Join-Path $repo 'src\WiFiGo.App\assets\icon.ico') + '" />')
[void]$x.AppendLine('    <Property Id="ARPPRODUCTICON" Value="AppIcon" />')
[void]$x.AppendLine('    <Property Id="WIXUI_INSTALLDIR" Value="INSTALLFOLDER" />')
[void]$x.AppendLine('    <WixVariable Id="WixUILicenseRtf" Value="' + (Join-Path $installerDir 'license.rtf') + '" />')
[void]$x.AppendLine('    <ui:WixUI Id="WixUI_InstallDir" />')
[void]$x.AppendLine('    <Feature Id="Main" Title="WiFiGO" Level="1">')
[void]$x.AppendLine('      <ComponentGroupRef Id="AppFiles" />')
[void]$x.AppendLine('      <ComponentRef Id="Cmp_StartMenu_Shortcut" />')
[void]$x.AppendLine('    </Feature>')
[void]$x.AppendLine('    <ComponentGroup Id="AppFiles">')
$n = 0
foreach ($f in $files) {
    $rel = $f.FullName.Substring($base.Length + 1)
    $segs = $rel -split '\\'
    $dirId = 'INSTALLFOLDER'
    if ($segs.Length -gt 1) { $dirId = 'Dir_' + (($segs[0..($segs.Length-2)]) | ForEach-Object { Sanitize $_ }) -join '_' }
    $fileId = 'File_' + (Sanitize ($rel -replace '\\','_'))
    $cid = 'Cmp_' + (Sanitize ($rel -replace '\\','_'))
    [void]$x.AppendLine('    <Component Bitness="always64" Id="' + $cid + '" Directory="' + $dirId + '" Guid="' + (GuidFrom $rel) + '">')
    [void]$x.AppendLine('      <File Id="' + $fileId + '" Name="' + $segs[-1] + '" Source="' + $f.FullName + '" KeyPath="yes" />')
    [void]$x.AppendLine('    </Component>')
    $n++
}
[void]$x.AppendLine('    </ComponentGroup>')
[void]$x.AppendLine('    <Component Bitness="always64" Id="Cmp_StartMenu_Shortcut" Directory="AppMenuDir" Guid="' + (GuidFrom 'shortcut:startmenu') + '">')
[void]$x.AppendLine('      <Shortcut Id="StartMenuApp" Name="WiFiGO" Description="共享校园网热点（防 Portal 检测）" Target="[INSTALLFOLDER]WiFiGo.App.exe" WorkingDirectory="INSTALLFOLDER" Icon="AppIcon" />')
[void]$x.AppendLine('      <RemoveFolder Id="RemoveAppMenuFolder" Directory="AppMenuDir" On="uninstall" />')
[void]$x.AppendLine('      <RegistryValue Root="HKCU" Key="Software\WiFiGO\Installer" Name="StartMenu" Type="integer" Value="1" KeyPath="yes" />')
[void]$x.AppendLine('    </Component>')
[void]$x.AppendLine('    <StandardDirectory Id="ProgramFiles64Folder">')
[void]$x.AppendLine('      <Directory Id="INSTALLFOLDER" Name="WiFiGO">')
foreach ($key in $dirOrder) {
    $segs = $key -split '\\'
    [void]$x.AppendLine('        <Directory Id="Dir_' + (($segs | ForEach-Object { Sanitize $_ }) -join '_') + '" Name="' + $segs[-1] + '" />')
}
[void]$x.AppendLine('      </Directory>')
[void]$x.AppendLine('    </StandardDirectory>')
[void]$x.AppendLine('    <StandardDirectory Id="ProgramMenuFolder">')
[void]$x.AppendLine('      <Directory Id="AppMenuDir" Name="WiFiGO" />')
[void]$x.AppendLine('    </StandardDirectory>')
[void]$x.AppendLine('  </Package>')
[void]$x.AppendLine('</Wix>')

$wxsPath = Join-Path $installerDir 'wifi-go.wxs'
[System.IO.File]::WriteAllText($wxsPath, $x.ToString(), (New-Object System.Text.UTF8Encoding($true)))
Write-Host ("wxs 已生成: {0}（组件 {1} 个）" -f $wxsPath, $n)

# ---------- wixproj ----------
$proj = @"
<Project Sdk="WixToolset.Sdk/7.0.1">
  <ItemGroup>
    <PackageReference Include="WixToolset.UI.wixext" Version="7.0.1" />
  </ItemGroup>
</Project>
"@
[System.IO.File]::WriteAllText((Join-Path $installerDir 'wifi-go.wixproj'), $proj, (New-Object System.Text.UTF8Encoding($true)))

# ---------- 构建 ----------
Push-Location $installerDir
try {
    & $dotnet build wifi-go.wixproj -c Release --nologo -p:Platform=x64 2>&1 | Select-Object -Last 4
    if ($LASTEXITCODE -ne 0) { Write-Host 'MSI 构建失败'; exit 1 }
} finally { Pop-Location }

# ---------- 拷贝 + 校验 ----------
$built = Join-Path $installerDir 'bin\x64\Release\wifi-go.msi'
$msi = Join-Path $out ("WiFiGO-Setup-{0}.msi" -f $version)
Copy-Item $built $msi -Force
Write-Host ("MSI 完成: {0} ({1:N1} MB)" -f $msi, ((Get-Item $msi).Length / 1MB))
& wix msi validate $msi 2>&1 | Select-Object -Last 3
if ($LASTEXITCODE -ne 0) { Write-Host 'MSI 校验失败'; exit 1 }
Write-Host 'MSI 校验通过（ICE 全部通过）'