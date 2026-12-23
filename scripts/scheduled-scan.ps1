# Scheduled run for Windows Task Scheduler: scan, update POAMs, refresh exports. See docs/sop/SOP-03.
param(
    [Parameter(Mandatory)][string]$Target,   # folder of IaC to scan
    [Parameter(Mandatory)][string]$Scope     # stable name for what is scanned, e.g. prod-infra
)
Set-Location (Split-Path $PSScriptRoot -Parent)
$py = '.venv\Scripts\python.exe'
New-Item -ItemType Directory -Force logs, exports | Out-Null
"--- $(Get-Date -Format s) scan $Target ($Scope)" | Out-File -Append -Encoding utf8 logs\scan.log
& $py -m poam scan $Target --scope $Scope 2>&1 | Out-File -Append -Encoding utf8 logs\scan.log
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }   # failed scan: leave POAMs and exports untouched
& $py -m poam export --csv exports\poam.csv --oscal exports\poam.oscal.json 2>&1 | Out-File -Append -Encoding utf8 logs\scan.log
exit $LASTEXITCODE
