# BONY-3613 spike: Electron on Windows under the same isolation as dr-desktop (a Windows Firewall
# outbound block rule for the program), plus a baseline without it. Every Electron process runs from
# the same electron.exe, so one rule should cover the whole tree; the run checks that from each
# process's image path. Prints RESULT lines. Needs an elevated shell (CI runner).
# Usage: run-windows-electron.ps1 <out-dir>
param([string]$Out)
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$Out = (Resolve-Path $Out).Path
$Here = $PSScriptRoot
$Version = '45.6.1'

$zip = "electron-v$Version-win32-x64.zip"
$url = "https://github.com/electron/electron/releases/download/v$Version"
$sumsFile = Join-Path $Out 'SHASUMS256.txt'
Invoke-WebRequest -UseBasicParsing "$url/SHASUMS256.txt" -OutFile $sumsFile
$sums = Get-Content $sumsFile
$want = $sums | ForEach-Object {
  $f = $_.Trim() -split '\s+'
  if ($f.Count -ge 2 -and (($f[1] -replace '^\*', '') -eq $zip)) { $f[0] }
} | Select-Object -First 1
Invoke-WebRequest -UseBasicParsing "$url/$zip" -OutFile (Join-Path $Out $zip)
$got = (Get-FileHash (Join-Path $Out $zip) -Algorithm SHA256).Hash.ToLower()
if (-not $want -or $got -ne $want) { "RESULT electron: download or checksum failed (want '$want', got '$got')"; exit 1 }
Expand-Archive (Join-Path $Out $zip) -DestinationPath (Join-Path $Out 'electron') -Force
$appDir = Join-Path $Out 'electron\resources\app'
New-Item -ItemType Directory -Force -Path $appDir | Out-Null
Copy-Item (Join-Path $Here 'electron-probe\*') $appDir
$Exe = Join-Path $Out 'electron\electron.exe'
"RESULT electron: $zip, checksum ok"

function Run-Electron([string]$Name) {
  $file = Join-Path $Out "$Name.txt"
  Remove-Item $file -ErrorAction SilentlyContinue
  $env:EPROBE_OUT = $file
  $p = Start-Process -FilePath $Exe -PassThru -RedirectStandardError (Join-Path $Out "$Name.err.log") -RedirectStandardOutput (Join-Path $Out "$Name.log")
  $procs = $null
  for ($t = 0; $t -lt 120 -and -not $p.HasExited; $t++) {
    Start-Sleep 1
    if (-not $procs -and (Test-Path $file)) {
      $line = Select-String -Path $file -Pattern 'EPROBE PIDS (.*)' | Select-Object -First 1
      if ($line) {
        $ids = $line.Matches[0].Groups[1].Value -split ' ' | ForEach-Object { [int]($_ -split ':')[0] }
        $procs = foreach ($id in $ids) {
          $w = Get-CimInstance Win32_Process -Filter "ProcessId = $id"
          $tcp = @(Get-NetTCPConnection -OwningProcess $id -State Listen -ErrorAction SilentlyContinue).Count
          $udp = @(Get-NetUDPEndpoint -OwningProcess $id -ErrorAction SilentlyContinue).Count
          [pscustomobject]@{ Id = $id; Path = $w.ExecutablePath; Tcp = $tcp; Udp = $udp }
        }
        $procs | ForEach-Object { "pid $($_.Id) $($_.Path) tcp_listen=$($_.Tcp) udp=$($_.Udp)" } | Set-Content (Join-Path $Out "$Name-procs.txt")
      }
    }
  }
  if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force; $code = 'timeout' } else { $code = $p.ExitCode }
  Remove-Item env:EPROBE_OUT
  $text = if (Test-Path $file) { Get-Content $file -Raw } else { '' }
  $result = [regex]::Match($text, 'EPROBE RESULT (.*)').Groups[1].Value
  $tcpLine = [regex]::Match($text, 'EPROBE (main tcp .*)').Groups[1].Value
  "RESULT ${Name}: $result · $tcpLine · exit=$code"
  if ($procs) {
    $other = @($procs | Where-Object { $_.Path -ne $Exe })
    "RESULT $Name processes: $(@($procs).Count), not electron.exe (not covered by the rule): $($other.Count) $($other.Path -join '; '), listening tcp: $(($procs | Measure-Object Tcp -Sum).Sum), udp: $(($procs | Measure-Object Udp -Sum).Sum)"
  } else {
    "RESULT $Name processes: no PIDS line, see $Name.txt"
  }
  [regex]::Matches($text, 'EPROBE (renderer gone|child process gone|load failed)[^\r\n]*') | ForEach-Object { "RESULT $Name event: $($_.Value)" } | Select-Object -Unique
}

Run-Electron 'electron-1-baseline-no-firewall'

Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True
New-NetFirewallRule -DisplayName 'dr-spike electron' -Direction Outbound -Action Block -Program $Exe | Out-Null
"RESULT firewall rule: outbound block for $Exe"

Run-Electron 'electron-2-firewalled'
