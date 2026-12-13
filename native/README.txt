WinDivert 2.2.2（x64）—— WiFiGO 数据面原生依赖
来源：https://github.com/basil00/WinDivert/releases/tag/v2.2.2（官方发布包 WinDivert-2.2.2-A.zip）
许可：见 LICENSE（GPL-3.0 或商业双许可）
文件：WinDivert.dll（用户态）、WinDivert64.sys（内核驱动）
build\publish.ps1 会将二者复制进产物根目录；缺失时程序数据面降级（E3001）。
