# BONY-3613 spike: Electron on Windows under the same isolation as dr-desktop (a Windows Firewall
# outbound block rule for the program), plus a baseline without it. Every Electron process runs from
# the same electron.exe, so one rule should cover the whole tree; the run checks that from each
# process's image path. Prints RESULT lines. Needs an elevated shell (CI runner).
# With -Sidecar, the Go sidecar (stand-in for the recovery code) sits next to electron.exe; it is a
# separate program, so it needs its own rule, and run 2 shows what happens without one.
# Then the same with Electron's fuses turned off (electron-fuses\flip.mjs, needs `npm ci` there first)
# and the debugger and run-as-node checks (see electron-debug-checks.sh for what each one tries).
# Usage: run-windows-electron.ps1 <out-dir> [-Sidecar <eprobe-sidecar.exe>]
param([string]$Out, [string]$Sidecar)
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
$SidecarExe = Join-Path $Out 'electron\eprobe-sidecar.exe'
if ($Sidecar) { Copy-Item $Sidecar $SidecarExe }
"RESULT electron: $zip, checksum ok, unpacked $([math]::Round(((Get-ChildItem (Join-Path $Out 'electron') -Recurse -File | Measure-Object Length -Sum).Sum) / 1MB)) MiB with the sidecar"
$FusedDir = Join-Path $Out 'electron-fused'
Copy-Item (Join-Path $Out 'electron') $FusedDir -Recurse
$FusedExe = Join-Path $FusedDir 'electron.exe'
node (Join-Path $Here 'electron-fuses\flip.mjs') $FusedExe
if ($LASTEXITCODE -ne 0) { 'RESULT fuses: flip failed' }

function Run-Electron([string]$Name, [string]$Bin = $Exe) {
  $file = Join-Path $Out "$Name.txt"
  Remove-Item $file -ErrorAction SilentlyContinue
  $env:EPROBE_OUT = $file
  $p = Start-Process -FilePath $Bin -PassThru -RedirectStandardError (Join-Path $Out "$Name.err.log") -RedirectStandardOutput (Join-Path $Out "$Name.log")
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
    $other = @($procs | Where-Object { $_.Path -ne $Bin })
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

if ($Sidecar) {
  New-NetFirewallRule -DisplayName 'dr-spike sidecar' -Direction Outbound -Action Block -Program $SidecarExe | Out-Null
  "RESULT firewall rule: outbound block for $SidecarExe"
  Run-Electron 'electron-3-firewalled-with-sidecar-rule'
}

New-NetFirewallRule -DisplayName 'dr-spike electron fused' -Direction Outbound -Action Block -Program $FusedExe | Out-Null
New-NetFirewallRule -DisplayName 'dr-spike sidecar fused' -Direction Outbound -Action Block -Program (Join-Path $FusedDir 'eprobe-sidecar.exe') | Out-Null
Run-Electron 'electron-4-firewalled-fused' $FusedExe

# The app as it would ship (electron-fuses\seal.mjs): app.asar with its hash in an exe resource and
# the integrity fuses on. Then two copies changed after install: the archive edited in place, and
# the archive replaced by a plain app folder; the changed code prints HACKED instead of EPROBE.
$SealedDir = Join-Path $Out 'electron-sealed'
Copy-Item (Join-Path $Out 'electron') $SealedDir -Recurse
$SealedExe = Join-Path $SealedDir 'electron.exe'
node (Join-Path $Here 'electron-fuses\seal.mjs') $SealedExe (Join-Path $Out 'electron\resources\app')
if ($LASTEXITCODE -ne 0) { 'RESULT seal: failed' }
New-NetFirewallRule -DisplayName 'dr-spike electron sealed' -Direction Outbound -Action Block -Program $SealedExe | Out-Null
New-NetFirewallRule -DisplayName 'dr-spike sidecar sealed' -Direction Outbound -Action Block -Program (Join-Path $SealedDir 'eprobe-sidecar.exe') | Out-Null
Run-Electron 'electron-5-firewalled-sealed' $SealedExe
$EditedDir = Join-Path $Out 'electron-edited'
Copy-Item $SealedDir $EditedDir -Recurse
node (Join-Path $Here 'electron-fuses\seal.mjs') tamper (Join-Path $EditedDir 'resources\app.asar')
$SwappedDir = Join-Path $Out 'electron-swapped'
Copy-Item $SealedDir $SwappedDir -Recurse
Remove-Item (Join-Path $SwappedDir 'resources\app.asar')
Copy-Item (Join-Path $Here 'electron-probe') (Join-Path $SwappedDir 'resources\app') -Recurse
$mainJs = Join-Path $SwappedDir 'resources\app\main.js'
(Get-Content $mainJs -Raw).Replace('`EPROBE ', '`HACKED ') | Set-Content $mainJs -NoNewline
foreach ($t in @(@('electron-6-sealed-asar-edited', $EditedDir), @('electron-7-sealed-asar-swapped-for-folder', $SwappedDir))) {
  Run-Electron $t[0] (Join-Path $t[1] 'electron.exe')
  $all = (@("$($t[0]).txt", "$($t[0]).log", "$($t[0]).err.log") | ForEach-Object { Join-Path $Out $_ } | Where-Object { Test-Path $_ } | ForEach-Object { Get-Content $_ -Raw }) -join "`n"
  $err = [regex]::Match($all, '[^\r\n]*(?i:integrity|asar|FATAL)[^\r\n]*').Value
  if (-not $err) { $err = 'no error' }
  "RESULT $($t[0]): changed code ran=$(if ($all -match 'HACKED') { 'YES' } else { 'no' }) · $($err.Substring(0, [math]::Min(200, $err.Length)))"
}

# Debug-Checks <label> <allow 0|1> <electron dir>: allow=1 turns main.js's guard off, for the control
# run on the unfused build. The firewall only blocks outbound traffic, so a debugger port on
# 127.0.0.1 would still be reachable; the checks look for a listener on it.
function Debug-Checks([string]$Label, [string]$Allow, [string]$Dir) {
  $exe = Join-Path $Dir 'electron.exe'
  $hole = (Join-Path $Dir 'resources\app\hole.js') -replace '\\', '/'
  $checks = [ordered]@{
    'run-as-node'           = @{ Env = @{ ELECTRON_RUN_AS_NODE = '1' }; Args = @($hole); Port = 0 }
    'node-options'          = @{ Env = @{ NODE_OPTIONS = "--require $hole" }; Args = @(); Port = 0 }
    'inspect'               = @{ Env = @{}; Args = @('--inspect=127.0.0.1:9229'); Port = 9229 }
    'remote-debugging-port' = @{ Env = @{}; Args = @('--remote-debugging-port=9222'); Port = 9222 }
  }
  foreach ($c in $checks.Keys) {
    $k = $checks[$c]
    $base = Join-Path $Out "debug-$Label-$c"
    Remove-Item "$base.txt" -ErrorAction SilentlyContinue
    $vars = @{ EPROBE_OUT = "$base.txt"; EPROBE_ALLOW_DEBUG = $Allow } + $k.Env
    foreach ($v in $vars.Keys) { Set-Item "env:$v" $vars[$v] }
    $sp = @{ FilePath = $exe; PassThru = $true; RedirectStandardOutput = "$base.log"; RedirectStandardError = "$base.err.log" }
    if ($k.Args.Count) { $sp.ArgumentList = $k.Args }
    $p = Start-Process @sp
    foreach ($v in $vars.Keys) { Remove-Item "env:$v" }
    $listening = if ($k.Port) { 'no' } else { 'n/a' }
    for ($t = 0; $t -lt 25 -and -not $p.HasExited; $t++) {
      Start-Sleep 1
      if ($k.Port -and $listening -eq 'no' -and (Get-NetTCPConnection -State Listen -LocalPort $k.Port -ErrorAction SilentlyContinue)) { $listening = 'yes' }
    }
    Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -like "$Dir\*" } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Start-Sleep 1
    $text = (@("$base.txt", "$base.log", "$base.err.log") | Where-Object { Test-Path $_ } | ForEach-Object { Get-Content $_ -Raw }) -join "`n"
    $hit = if ($text -match 'EPROBE HOLE') { 'YES' } else { 'no' }
    $refused = if ($text -match 'EPROBE refused') { 'yes' } else { 'no' }
    $msg = [regex]::Match($text, '(Debugger|DevTools) listening on \S*').Value -replace ' ', '_'
    if (-not $msg) { $msg = 'none' }
    "RESULT debug $Label ${c}: hole=$hit listening=$listening refused=$refused message=$msg"
  }
}

Debug-Checks 'control-unfused' '1' (Join-Path $Out 'electron')
Debug-Checks 'fused' '0' $FusedDir
