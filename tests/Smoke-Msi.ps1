# Only for a fresh, disposable GitHub-hosted Windows runner.
$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:RUNNER_OS -ne 'Windows') {
    throw 'Requires a disposable GitHub-hosted Windows runner.'
}
$service = 'RdpProDefend'
$data = Join-Path $env:ProgramData $service
$exe = Join-Path $env:ProgramFiles 'RdpProDefend\RdpProDefend.exe'
if ((Test-Path $data) -or (Test-Path $exe) -or (Get-Service -Name $service -ErrorAction SilentlyContinue)) {
    throw 'Expected a clean runner.'
}
$packages = @(Get-ChildItem installer/bin -Filter '*.msi' -Recurse -File)
if ($packages.Count -ne 1) { throw 'Expected one MSI.' }
$msi = $packages[0].FullName
& .\tests\RdpProDefend.Tests\bin\Release\net472\RdpProDefend.Tests.exe $msi
if ($LASTEXITCODE -ne 0) { throw "MSI identity test failed" }
function Invoke-DefenderInstaller([string]$action) {
    $proc = Start-Process msiexec.exe -ArgumentList "$action `"$msi`" /qn /norestart" -Wait -PassThru
    if ($proc.ExitCode -ne 0) { throw "msiexec $action failed with code $($proc.ExitCode)" }
}
function Assert-DefenderObservation {
    $svc = Get-Service -Name $service
    if ($svc.Status -ne 'Running') { throw 'Service is not running.' }
    $settings = Get-Content -LiteralPath (Join-Path $data 'settings.json') -Raw | ConvertFrom-Json
    if ($settings.ProtectionEnabled -isnot [bool] -or $settings.ProtectionEnabled) {
        throw 'Expected automatic blocking to be disabled.'
    }
    Write-Output 'Service running in observation mode.'
}
Invoke-DefenderInstaller '/i'
try {
    if (!(Test-Path $exe) -or !(Test-Path "$exe.config")) { throw 'Missing executable or configuration.' }
    Assert-DefenderObservation
    Restart-Service -Name $service
    Assert-DefenderObservation
} finally {
    Invoke-DefenderInstaller '/x'
}
if ((Get-Service -Name $service -ErrorAction SilentlyContinue) -or (Test-Path $exe)) {
    throw 'Uninstall left the service or executable behind.'
}
Write-Output 'MSI installation, restart and removal passed.'
