# Checks the model by simulation and replaces the traces in tests/traces/quint.
param(
    [int]$MaxSteps = 60,
    [int]$MaxSamples = 5000,
    [int]$Traces = 200,
    [string]$Quint = "quint"
)

$ErrorActionPreference = "Stop"

if (-not (Get-Command $Quint -ErrorAction SilentlyContinue)) {
    Write-Error "quint is not installed or not on PATH. Install via: npm i -g @informalsystems/quint"
    exit 1
}

$Spec = Join-Path $PSScriptRoot "cip_cluster.qnt"
& $Quint typecheck $Spec
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
foreach ($Step in "step", "guidedStep") {
    & $Quint run $Spec "--step=$Step" "--invariant=allSafetyInvariants" "--max-samples=$MaxSamples" "--max-steps=$MaxSteps" "--verbosity=1"
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

$Tmp = Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetRandomFileName())
New-Item -ItemType Directory -Path $Tmp | Out-Null
Push-Location $Tmp
try {
    & $Quint run $Spec "--step=guidedStep" "--max-steps=$MaxSteps" "--verbosity=1" "--max-samples=$Traces" "--n-traces=$Traces" "--out-itf={seq}.itf.json"
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    node (Join-Path $PSScriptRoot "pick_traces.mjs") $Tmp (Join-Path $PSScriptRoot "../tests/traces/quint")
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Pop-Location
    Remove-Item -Recurse -Force $Tmp
}
