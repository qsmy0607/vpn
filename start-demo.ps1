# 本地一键启动演示脚本（自动复用已启动的 8443 服务端 + 自动更新并打开最新 Windows 客户端）
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

# 1. 如果已有旧客户端窗口在运行，先自动关闭以便加载最新编译版本
Get-Process WgVpnClient -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 400

# 2. 检查 8443 端口是否已在运行，避免重复弹出服务端窗口
$portListening = Get-NetTCPConnection -LocalPort 8443 -State Listen -ErrorAction SilentlyContinue
if (-not $portListening) {
    Write-Host "[1/2] 正在后台启动 HTTPS 控制中心与模拟节点集群 (https://localhost:8443)..." -ForegroundColor Cyan
    Start-Process powershell -ArgumentList "-NoExit", "-Command", "Set-Location '$PSScriptRoot'; npm.cmd run demo --workspace=@vpn/server"
    Start-Sleep -Seconds 3
} else {
    Write-Host "[1/2] 检测到 HTTPS 控制中心已在运行 (https://localhost:8443)，直接复用。" -ForegroundColor Cyan
}

# 3. 编译并启动最新 Windows 客户端
Write-Host "[2/2] 正在同步最新客户端界面并启动..." -ForegroundColor Green
Push-Location (Join-Path $PSScriptRoot "client-windows\VpnClient")
dotnet build -c Release --nologo -v q
Pop-Location

$clientExe = Join-Path $PSScriptRoot "client-windows\VpnClient\bin\Release\net8.0-windows\WgVpnClient.exe"
Start-Process $clientExe

Write-Host ""
Write-Host "已打开最新版客户端！" -ForegroundColor Green
Write-Host "管理后台地址: https://localhost:8443 (管理员: admin / Admin@123456)"
Write-Host "客户端默认账号: alice / User@123456"