# 一键生成发给最终用户的 Windows 客户端独立运行包（内置你的服务器域名，用户免装 .NET、打开即用）
param(
    [string]$ServerUrl = "https://localhost:8443"
)

$ErrorActionPreference = "Stop"
$ProjectDir = Join-Path $PSScriptRoot "VpnClient"
$OutDir = Join-Path $PSScriptRoot "..\publish\WgVpnClient-Windows"

Write-Host "[1/3] 写入内置默认服务器地址: $ServerUrl" -ForegroundColor Cyan
$secFile = Join-Path $ProjectDir "Services\ClientSecurityManager.cs"
$xamlFile = Join-Path $ProjectDir "MainWindow.xaml"

(Get-Content $secFile -Raw) -replace 'public string ServerUrl \{ get; set; \} = "https://[^"]+";', "public string ServerUrl { get; set; } = `"$ServerUrl`";" | Set-Content $secFile -Encoding UTF8
(Get-Content $xamlFile -Raw) -replace 'Text="https://[^"]+"', "Text=`"$ServerUrl`"" | Set-Content $xamlFile -Encoding UTF8

Write-Host "[2/3] 编译免安装独立单文件客户端 WgVpnClient.exe..." -ForegroundColor Cyan
Push-Location $ProjectDir
dotnet publish -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o $OutDir
Pop-Location

# 如果本地已安装 WireGuard，自动把 wireguard.exe 内置进 runtime 目录，让用户零额外下载
$runtimeDir = Join-Path $OutDir "runtime"
New-Item -ItemType Directory -Force -Path $runtimeDir | Out-Null
if (Test-Path "C:\Program Files\WireGuard\wireguard.exe") {
    Copy-Item "C:\Program Files\WireGuard\*.exe" $runtimeDir -Force
    Copy-Item "C:\Program Files\WireGuard\*.dll" $runtimeDir -Force -ErrorAction SilentlyContinue
    Write-Host "[3/3] 已自动内置本机 WireGuard 内核隧道组件至 runtime\" -ForegroundColor Green
} else {
    Write-Host "[3/3] 打包完成！（发布正式版前将官方 WireGuard 目录下的 wireguard.exe 放入 $runtimeDir 即可让用户免装驱动）" -ForegroundColor Yellow
}

Write-Host "`n✅ 用户客户端已生成至: $OutDir\WgVpnClient.exe" -ForegroundColor Green
