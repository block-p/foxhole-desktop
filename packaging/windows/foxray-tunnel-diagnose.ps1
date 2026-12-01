# Foxray Windows tunnel diagnostic.
# Run this on the affected Windows machine. It requests administrator rights,
# starts the real Foxray tunnel helper, and writes a log to the Desktop.
# It does not sign in, change VPN settings, or send any data anywhere.

$ErrorActionPreference = 'Continue'

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "Requesting administrator rights..."
    Start-Process powershell -Verb RunAs -ArgumentList @(
        '-NoProfile',
        '-ExecutionPolicy', 'Bypass',
        '-File', ('"' + $PSCommandPath + '"')
    )
    exit
}

$desktop = [Environment]::GetFolderPath('Desktop')
$log = Join-Path $desktop 'foxray-tunnel-diagnose.txt'
Start-Transcript -Path $log -Force | Out-Null

function Section($name) {
    Write-Host ""
    Write-Host "===== $name ====="
}

Section "System"
Write-Host "Date: $(Get-Date -Format o)"
Write-Host "Computer: $env:COMPUTERNAME"
Write-Host "User: $env:USERNAME"
Write-Host "Admin: $($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))"
Write-Host "PowerShell: $($PSVersionTable.PSVersion)"
try {
    Get-ComputerInfo | Select-Object WindowsProductName, WindowsVersion, OsBuildNumber, OsArchitecture | Format-List
} catch {
    Write-Host "Get-ComputerInfo failed: $($_.Exception.Message)"
}

Section "Adapters"
Get-NetAdapter | Format-Table Name, InterfaceIndex, Status, InterfaceDescription, LinkSpeed -AutoSize

Section "IPv6 addresses"
Get-NetIPAddress -AddressFamily IPv6 -ErrorAction SilentlyContinue |
    Format-Table InterfaceAlias, InterfaceIndex, IPAddress, PrefixOrigin -AutoSize

Section "IPv4 default routes"
Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
    Format-Table InterfaceAlias, InterfaceIndex, NextHop, RouteMetric, InterfaceMetric -AutoSize

Section "DNS servers"
Get-DnsClientServerAddress -ErrorAction SilentlyContinue |
    Format-Table InterfaceAlias, AddressFamily, ServerAddresses -AutoSize

Section "Installed Foxray"
$exe = $null
$candidates = @(
    (Join-Path $env:LOCALAPPDATA 'Programs\Foxray\Foxray.exe'),
    (Join-Path $env:LOCALAPPDATA 'Programs\Foxray\foxray.exe'),
    (Join-Path $env:ProgramFiles 'Foxray\Foxray.exe'),
    (Join-Path ${env:ProgramFiles(x86)} 'Foxray\Foxray.exe')
)
foreach ($candidate in $candidates) {
    if ($candidate -and (Test-Path $candidate)) {
        $exe = $candidate
        break
    }
}
if (-not $exe) {
    $running = Get-Process Foxray -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($running -and $running.Path) { $exe = $running.Path }
}
Write-Host "Foxray exe: $exe"
if ($exe) {
    $info = (Get-Item $exe).VersionInfo
    Write-Host "File version: $($info.FileVersion)"
    Write-Host "Product version: $($info.ProductVersion)"
    Write-Host "Last write: $((Get-Item $exe).LastWriteTime)"
}
$runningPaths = @(Get-Process Foxray -ErrorAction SilentlyContinue | ForEach-Object { $_.Path })
Write-Host "Running Foxray processes: $($runningPaths -join ', ')"

if (-not $exe) {
    Write-Host "Foxray executable was not found. Install it and run this script again."
    Stop-Transcript | Out-Null
    Read-Host "Press Enter to close"
    exit 1
}

Section "Tunnel helper test"
$listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
$listener.Start()
$port = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
$token = -join (1..32 | ForEach-Object { '{0:x}' -f (Get-Random -Maximum 16) })
Write-Host "Control port: $port"
Write-Host "Token: $token"

$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $exe
$psi.Arguments = "--tun-helper-ipc $port $token"
$psi.UseShellExecute = $false
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$psi.CreateNoWindow = $true

$watch = [System.Diagnostics.Stopwatch]::StartNew()
$process = [System.Diagnostics.Process]::Start($psi)
$stdoutTask = $process.StandardOutput.ReadToEndAsync()
$stderrTask = $process.StandardError.ReadToEndAsync()

$accept = $listener.AcceptTcpClientAsync()
if (-not $accept.Wait(90000)) {
    Write-Host "Helper did not connect within 90 seconds."
    try { $process.Kill() } catch {}
    $listener.Stop()
    Stop-Transcript | Out-Null
    Read-Host "Press Enter to close"
    exit 1
}

$client = $accept.Result
$stream = $client.GetStream()
$stream.ReadTimeout = 120000
$reader = New-Object System.IO.StreamReader($stream)
$writer = New-Object System.IO.StreamWriter($stream)
$writer.AutoFlush = $true

$supplied = $reader.ReadLine()
Write-Host "Token match: $($supplied -eq $token)"

$payload = '{"local":"127.0.0.1:1080","upstream":"1.1.1.1:443","bypass":["1.1.1.1/32"]}'
Write-Host "Sending tunnel request..."
$writer.WriteLine($payload)

$response = $null
try {
    $response = $reader.ReadLine()
} catch {
    Write-Host "Reading the helper response failed: $($_.Exception.Message)"
}
$watch.Stop()
Write-Host "Helper response after $([math]::Round($watch.Elapsed.TotalSeconds, 1)) seconds: $response"

Section "Routes while the tunnel is up"
try {
    Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
        Format-Table InterfaceAlias, InterfaceIndex, NextHop, RouteMetric, InterfaceMetric -AutoSize
    Get-NetRoute -AddressFamily IPv6 -DestinationPrefix '::/0' -ErrorAction SilentlyContinue |
        Format-Table InterfaceAlias, InterfaceIndex, NextHop, RouteMetric, InterfaceMetric -AutoSize
    if ($response -like 'READY *') {
        $name = $response.Substring(6)
        Get-DnsClientServerAddress -InterfaceAlias $name -ErrorAction SilentlyContinue |
            Format-Table InterfaceAlias, AddressFamily, ServerAddresses -AutoSize
    }
} catch {
    Write-Host "Route inspection failed: $($_.Exception.Message)"
}

Write-Host "Closing the control connection so the helper cleans up..."
try { $client.Close() } catch {}
$listener.Stop()

if (-not $process.WaitForExit(60000)) {
    Write-Host "Helper did not exit within 60 seconds; killing it."
    try { $process.Kill() } catch {}
}
$process.WaitForExit()
Write-Host "Helper exit code: $($process.ExitCode)"
Write-Host "Helper stdout: $($stdoutTask.Result)"
Write-Host "Helper stderr: $($stderrTask.Result)"

Start-Sleep -Seconds 2
Section "Routes after helper exit"
Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
    Format-Table InterfaceAlias, InterfaceIndex, NextHop, RouteMetric, InterfaceMetric -AutoSize
Get-NetAdapter | Format-Table Name, InterfaceIndex, Status, InterfaceDescription -AutoSize

Section "Firewall profiles"
Get-NetFirewallProfile -ErrorAction SilentlyContinue |
    Format-Table Name, Enabled, DefaultInboundAction, DefaultOutboundAction -AutoSize

Section "Result"
if ($response -like 'READY *') {
    Write-Host "The Windows tunnel helper started successfully. If the app still fails, the failure is after this point (public IP check, UAC, or the app installer)."
} elseif ($response -like 'ERROR *') {
    Write-Host "The helper reported this error:"
    Write-Host $response.Substring(6)
} else {
    Write-Host "The helper did not become ready. Response: $response"
}
Write-Host ""
Write-Host "Log file: $log"

Stop-Transcript | Out-Null
Read-Host "Press Enter to close"
