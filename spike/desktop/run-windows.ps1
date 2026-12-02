# BONY-3613 spike evidence on Windows: baseline, then Windows Firewall outbound block rules for the
# app and WebView2's msedgewebview2.exe. Prints RESULT lines. Needs an elevated shell (CI runner).
# Usage: run-windows.ps1 <exe> <plan-dir> <out-dir>
param([string]$Exe, [string]$PlanDir, [string]$Out)
$ErrorActionPreference = 'Continue'
$Exe = (Resolve-Path $Exe).Path
$Plan = Join-Path (Resolve-Path $PlanDir).Path 'plan.json'
New-Item -ItemType Directory -Force -Path $Out | Out-Null

function Run-App([string]$Name, [hashtable]$Env, [int]$Timeout = 150) {
  foreach ($k in 'DR_SPIKE_BASELINE','DR_SPIKE_NO_CSP','DR_SPIKE_SELFTEST') { Remove-Item "env:$k" -ErrorAction SilentlyContinue }
  foreach ($k in $Env.Keys) { Set-Item "env:$k" $Env[$k] }
  $log = Join-Path $Out "$Name.log"
  $p = Start-Process -FilePath $Exe -PassThru -RedirectStandardError $log -RedirectStandardOutput "$log.out"
  if (-not $p.WaitForExit($Timeout * 1000)) { Stop-Process -Id $p.Id -Force; $code = 'timeout' } else { $code = $p.ExitCode }
  Start-Sleep 1
  $text = Get-Content $log -Raw
  $status = [regex]::Match($text, 'network isolation verified|refusing to start: .*|SPIKE BASELINE').Value
  $report = [regex]::Matches(([regex]::Match($text, 'selftest report: .*').Value), '"(success|externalFetch|disallowedPath|status|sharesCounted|threshold|error)":("[^"]*"|[a-z]+)') | ForEach-Object { $_.Value }
  "RESULT ${Name}: $status"
  "RESULT $Name report: $($report -join ' ')"
  "RESULT $Name exit=$code"
}

Run-App '1-baseline-no-firewall' @{ DR_SPIKE_BASELINE = '1'; DR_SPIKE_NO_CSP = '1'; DR_SPIKE_SELFTEST = $Plan }
Run-App '2-control-no-firewall-must-refuse' @{}

Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True
New-NetFirewallRule -DisplayName 'dr-spike app' -Direction Outbound -Action Block -Program $Exe | Out-Null
$webviews = Get-ChildItem "${env:ProgramFiles(x86)}\Microsoft\EdgeWebView\Application\*\msedgewebview2.exe" -ErrorAction SilentlyContinue
foreach ($w in $webviews) { New-NetFirewallRule -DisplayName "dr-spike webview $($w.Directory.Name)" -Direction Outbound -Action Block -Program $w.FullName | Out-Null }
"RESULT firewall rules: app + $($webviews.Count) msedgewebview2.exe ($($webviews.FullName -join '; '))"

Run-App '3-firewalled' @{ DR_SPIKE_NO_CSP = '1'; DR_SPIKE_SELFTEST = $Plan }

# Listeners of the app and its WebView2 processes while idle.
foreach ($k in 'DR_SPIKE_BASELINE','DR_SPIKE_NO_CSP','DR_SPIKE_SELFTEST') { Remove-Item "env:$k" -ErrorAction SilentlyContinue }
$p = Start-Process -FilePath $Exe -PassThru -RedirectStandardError (Join-Path $Out '4-idle.log')
Start-Sleep 20
$all = Get-CimInstance Win32_Process
$tree = @($p.Id); $added = $true
while ($added) { $added = $false; foreach ($c in $all) { if ($tree -contains $c.ParentProcessId -and -not ($tree -contains $c.ProcessId)) { $tree += $c.ProcessId; $added = $true } } }
foreach ($id in $tree) {
  $name = ($all | Where-Object ProcessId -eq $id).Name
  $tcp = @(Get-NetTCPConnection -OwningProcess $id -State Listen -ErrorAction SilentlyContinue).Count
  $udp = @(Get-NetUDPEndpoint -OwningProcess $id -ErrorAction SilentlyContinue).Count
  "RESULT proc $id $name tcp_listen=$tcp udp=$udp"
}
Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
