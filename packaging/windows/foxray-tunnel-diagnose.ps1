# Foxray Windows tunnel diagnostic.
# Run in an administrator PowerShell:
#   [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
#   (New-Object Net.WebClient).DownloadString('https://raw.githubusercontent.com/block-p/foxray-desktop/main/packaging/windows/foxray-tunnel-diagnose.ps1') | iex
# It writes C:\foxray-diag.txt and opens it in Notepad at the end.

$ErrorActionPreference = 'Continue'
$log = 'C:\foxray-diag.txt'
Remove-Item -LiteralPath $log -Force -ErrorAction SilentlyContinue

function Say($message) {
    $line = "{0}  {1}" -f (Get-Date -Format 'HH:mm:ss'), $message
    Write-Host $line
    Add-Content -LiteralPath $log -Value $line -Encoding UTF8
}

function SayTable($title, $items) {
    Say $title
    if ($null -eq $items) {
        Say "  (none)"
        return
    }
    $text = ($items | Format-Table -AutoSize | Out-String -Width 4096).TrimEnd()
    if ([string]::IsNullOrWhiteSpace($text)) {
        Say "  (none)"
    } else {
        foreach ($line in ($text -split "`r?`n")) {
            Say "  $line"
        }
    }
}

Say "Foxray Windows tunnel diagnostic"
Say "Computer: $env:COMPUTERNAME"
Say "User: $env:USERNAME"
Say "Windows: $([Environment]::OSVersion.VersionString)"
Say "PowerShell: $($PSVersionTable.PSVersion)"
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Say "Administrator: $isAdmin"
if (-not $isAdmin) {
    Say "This test must run in an administrator PowerShell."
    Say "Open Terminal (Admin) or Windows PowerShell (Admin), then run the command again."
    Start-Process notepad.exe -ArgumentList $log
    Read-Host "Press Enter to close"
    exit 1
}

SayTable "Adapters" (Get-NetAdapter | Select-Object Name, InterfaceIndex, Status, InterfaceDescription, LinkSpeed)
SayTable "IPv6 addresses" (Get-NetIPAddress -AddressFamily IPv6 -ErrorAction SilentlyContinue | Select-Object InterfaceAlias, InterfaceIndex, IPAddress, PrefixOrigin)
SayTable "IPv4 default routes" (Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object InterfaceAlias, InterfaceIndex, NextHop, RouteMetric, InterfaceMetric)
SayTable "DNS servers" (Get-DnsClientServerAddress -ErrorAction SilentlyContinue | Select-Object InterfaceAlias, AddressFamily, ServerAddresses)

$exe = $null
$candidates = @(
    (Join-Path $env:LOCALAPPDATA 'Programs\Foxray\Foxray.exe'),
    (Join-Path $env:LOCALAPPDATA 'Programs\Foxray\foxray.exe'),
    (Join-Path $env:ProgramFiles 'Foxray\Foxray.exe'),
    (Join-Path ${env:ProgramFiles(x86)} 'Foxray\Foxray.exe')
)
foreach ($candidate in $candidates) {
    if ($candidate -and (Test-Path -LiteralPath $candidate)) {
        $exe = $candidate
        break
    }
}
if (-not $exe) {
    $running = Get-Process Foxray -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($running -and $running.Path) { $exe = $running.Path }
}
Say "Foxray exe: $exe"
if ($exe) {
    $file = Get-Item -LiteralPath $exe
    Say "File version: $($file.VersionInfo.FileVersion)"
    Say "Product version: $($file.VersionInfo.ProductVersion)"
    Say "Last write: $($file.LastWriteTime)"
}
$runningPaths = @(Get-Process Foxray -ErrorAction SilentlyContinue | ForEach-Object { $_.Path })
Say "Running Foxray processes: $($runningPaths -join ', ')"

if (-not $exe) {
    Say "Foxray executable was not found. Install it first, then run this test again."
    Start-Process notepad.exe -ArgumentList $log
    Read-Host "Press Enter to close"
    exit 1
}

Say "Starting the real tunnel helper..."
$listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
$listener.Start()
$port = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
$token = -join (1..32 | ForEach-Object { '{0:x}' -f (Get-Random -Maximum 16) })
Say "Control port: $port"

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
    Say "Helper did not connect within 90 seconds."
    try { $process.Kill() } catch {}
    $listener.Stop()
    Start-Process notepad.exe -ArgumentList $log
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
Say "Token match: $($supplied -eq $token)"
$writer.WriteLine('{"local":"127.0.0.1:1080","upstream":"1.1.1.1:443","bypass":["1.1.1.1/32"]}')

$response = $null
try {
    $response = $reader.ReadLine()
} catch {
    Say "Reading the helper response failed: $($_.Exception.Message)"
}
$watch.Stop()
Say "Helper response after $([math]::Round($watch.Elapsed.TotalSeconds, 1)) seconds: $response"

SayTable "IPv4 default routes while the tunnel is up" (Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object InterfaceAlias, InterfaceIndex, NextHop, RouteMetric, InterfaceMetric)
SayTable "IPv6 default routes while the tunnel is up" (Get-NetRoute -AddressFamily IPv6 -DestinationPrefix '::/0' -ErrorAction SilentlyContinue | Select-Object InterfaceAlias, InterfaceIndex, NextHop, RouteMetric, InterfaceMetric)
if ($response -like 'READY *') {
    $name = $response.Substring(6)
    SayTable "Tunnel adapter DNS" (Get-DnsClientServerAddress -InterfaceAlias $name -ErrorAction SilentlyContinue | Select-Object InterfaceAlias, AddressFamily, ServerAddresses)
}

Say "Closing the control connection so the helper cleans up..."
try { $client.Close() } catch {}
$listener.Stop()

if (-not $process.WaitForExit(60000)) {
    Say "Helper did not exit within 60 seconds; killing it."
    try { $process.Kill() } catch {}
}
$process.WaitForExit()
Say "Helper exit code: $($process.ExitCode)"
Say "Helper stdout: $($stdoutTask.Result)"
Say "Helper stderr: $($stderrTask.Result)"

Start-Sleep -Seconds 2
SayTable "IPv4 default routes after helper exit" (Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object InterfaceAlias, InterfaceIndex, NextHop, RouteMetric, InterfaceMetric)
SayTable "Adapters after helper exit" (Get-NetAdapter | Select-Object Name, InterfaceIndex, Status, InterfaceDescription)
SayTable "Firewall profiles" (Get-NetFirewallProfile -ErrorAction SilentlyContinue | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction)

if ($response -like 'READY *') {
    Say "RESULT: the tunnel helper started successfully."
    Say "If the app still fails, the failure is after this point (UAC, public IP check, or installer)."
} elseif ($response -like 'ERROR *') {
    Say "RESULT: the helper reported an error:"
    Say $response.Substring(6)
} else {
    Say "RESULT: the helper did not become ready. Response: $response"
}

Say "Log file: $log"
Start-Process notepad.exe -ArgumentList $log
Read-Host "Press Enter to close"
