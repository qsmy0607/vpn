$ErrorActionPreference = 'Stop'
$version = if ($env:GITHUB_RUN_NUMBER) { "1.1.$([int]$env:GITHUB_RUN_NUMBER)" } else { "1.1.0" }
$root = Split-Path $PSScriptRoot
$build = Join-Path $root 'publish'
$payload = Join-Path $build ('win-' + [guid]::NewGuid())
$target = Join-Path $root 'packages/admin-web/public/downloads/Lantu-Windows-x64.msi'
$wix = Join-Path $build 'tools/wix.exe'
if (!(Test-Path $wix)) {
    dotnet tool install wix --version 5.0.2 --tool-path (Join-Path $build 'tools')
    if ($LASTEXITCODE) { throw 'WiX install failed' }
}
dotnet publish (Join-Path $PSScriptRoot 'VpnClient') -c Release -r win-x64 --self-contained true "-p:Version=$version" -o $payload
if ($LASTEXITCODE) { throw 'Windows publish failed' }
$runtime = New-Item -ItemType Directory -Path (Join-Path $payload 'runtime')
$source = Join-Path $env:ProgramFiles 'WireGuard'
if (!(Test-Path (Join-Path $source 'wg.exe'))) {
    $msi = Join-Path $build 'wireguard-amd64-1.1.1.msi'
    Invoke-WebRequest 'https://download.wireguard.com/windows-client/wireguard-amd64-1.1.1.msi' -OutFile $msi
    $sig = Get-AuthenticodeSignature $msi
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch '^CN=WireGuard LLC,') { throw 'Invalid MSI signature' }
    $extract = Join-Path $build 'wg-source'
    $proc = Start-Process msiexec.exe -ArgumentList ('/a "{0}" /qn TARGETDIR="{1}"' -f $msi,$extract) -WindowStyle Hidden -Wait -PassThru
    if ($proc.ExitCode) { throw 'Component extraction failed' }
    $source = (Get-ChildItem $extract -Recurse -Filter wg.exe | Select-Object -First 1).DirectoryName
}
foreach ($name in 'wireguard.exe','wg.exe') {
    $file = Join-Path $source $name
    $sig = Get-AuthenticodeSignature $file
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch '^CN=WireGuard LLC,') { throw "Invalid signature: $name" }
    Copy-Item $file $runtime.FullName
}
& $wix build (Join-Path $PSScriptRoot 'Lantu.wxs') -arch x64 -d "ClientVersion=$version" -d "Payload=$payload" -o (Join-Path $build 'Lantu-Windows-x64.msi')
if ($LASTEXITCODE) { throw 'MSI build failed' }
Copy-Item (Join-Path $build 'Lantu-Windows-x64.msi') $target -Force

@{version=$version; size=(Get-Item $target).Length; sha256=(Get-FileHash $target).Hash} | ConvertTo-Json | Set-Content (Join-Path (Split-Path $target) "windows.json") -Encoding ascii
