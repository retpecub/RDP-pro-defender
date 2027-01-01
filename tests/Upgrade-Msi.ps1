# Upgrades the previous candidate only on a disposable, clean hosted runner.
$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:RUNNER_OS -ne 'Windows') { throw 'Hosted Windows only' }
$root = Join-Path $env:ProgramData 'RdpProDefend'
if (Test-Path $root) { throw 'Expected a separate clean VM' }
function Invoke-MsiStep($action,$file) {
    $p = Start-Process msiexec.exe -ArgumentList "$action `"$file`" /qn /norestart" -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "MSI $action exit $($p.ExitCode)" }
}
$old = (Get-ChildItem previous/installer/bin -Filter '*.msi' -File -Recurse).FullName
$new = (Get-ChildItem package -Filter '*.msi' -File).FullName
if (!$old -or !$new) { throw 'Missing MSI input' }
Invoke-MsiStep '/i' $old
$installed = $old
try {
    Stop-Service RdpProDefend
    $settings = Join-Path $root 'settings.json'
    $lists = Join-Path $root 'lists.json'
    $cfg = Get-Content $settings -Raw -Encoding UTF8 | ConvertFrom-Json
    $cfg.LogRetentionDays = 17
    $cfg | ConvertTo-Json -Depth 10 | Set-Content $settings -Encoding utf8
    '{"White":[{"Value":"192.0.2.45","Comment":"upgrade fixture"}],"Trusted":[],"Black":[]}' | Set-Content $lists -Encoding utf8
    Start-Service RdpProDefend
    Invoke-MsiStep '/i' $new
    $installed = $new
    if ((Get-Service RdpProDefend).Status -ne 'Running') { throw 'Service not running' }
    $version = [System.Diagnostics.FileVersionInfo]::GetVersionInfo("$env:ProgramFiles\RdpProDefend\RdpProDefend.exe").FileVersion
    if (!$version.StartsWith("$env:VERSION.")) { throw "Unexpected version $version" }
    $cfg = Get-Content $settings -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($cfg.LogRetentionDays -ne 17 -or $cfg.ProtectionEnabled -ne $false) { throw 'Settings changed' }
    if ((Get-Content $lists -Raw -Encoding UTF8 | ConvertFrom-Json).White[0].Value -ne '192.0.2.45') { throw 'Lost allowlist' }
    $backup = Get-ChildItem (Join-Path $root 'backups') -Filter 'auto-*.zip' | Select-Object -First 1
    if (!$backup) { throw 'No backup' }
    Expand-Archive -LiteralPath $backup.FullName -DestinationPath "$env:RUNNER_TEMP\verified-config"
    $snapshot = Get-Content "$env:RUNNER_TEMP\verified-config\lists.json" -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($snapshot.White[0].Value -ne '192.0.2.45') { throw 'Backup missing allowlist' }
    Stop-Service RdpProDefend
    $cfg.LogRetentionDays = 33
    $cfg | ConvertTo-Json -Depth 10 | Set-Content $settings -Encoding utf8
    & ./package/Restore-Defender.ps1 -Name $backup.Name -Confirm:$false
    Start-Service RdpProDefend
    if ((Get-Content $settings -Raw -Encoding UTF8 | ConvertFrom-Json).LogRetentionDays -ne 17) { throw 'Restore failed' }
    Write-Output 'Offline settings restore passed.'
    Write-Output "Upgrade 1.2.3 -> $version passed: service, settings, allowlist and backup."
} finally { Invoke-MsiStep '/x' $installed }
