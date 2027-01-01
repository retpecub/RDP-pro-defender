#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess=$true,ConfirmImpact='High')]
param([Parameter(Mandatory=$true)][ValidatePattern('^(auto|manual)-[0-9]{8}-[0-9]{6}-[0-9]{7}\.zip$')][string]$Name)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$root = Join-Path $env:ProgramData 'RdpProDefend'
$dir = Join-Path $root 'backups'
$path = Join-Path $dir $Name
foreach ($p in @($root,$dir,$path)) {
    if ((Get-Item -LiteralPath $p).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected link' }
}
if ((Get-Service RdpProDefend).Status -ne 'Stopped') { throw 'Stop RdpProDefend from the server console first.' }
$zip = [IO.Compression.ZipFile]::OpenRead($path)
$files = @('settings.json','lists.json','state.json')
$raw = @{}
try {
    if ($zip.Entries.Count -ne 3) { throw 'Invalid archive' }
    foreach ($f in $files) {
        $entry = $zip.GetEntry($f)
        if (!$entry -or $entry.Length -gt 67108864) { throw "Invalid $f" }
        $r = [IO.StreamReader]::new($entry.Open())
        try { $raw[$f] = $r.ReadToEnd() } finally { $r.Dispose() }
        $object = $raw[$f] | ConvertFrom-Json
        if (!$object) { throw "Empty $f" }
        if ($f -eq 'settings.json' -and $object.ProtectionEnabled -isnot [bool]) { throw 'Missing protection setting' }
        if ($f -eq 'lists.json' -and ($null -eq $object.White -or $null -eq $object.Black -or $null -eq $object.Trusted)) { throw 'Invalid lists' }
        if ($f -eq 'state.json' -and $null -eq $object.Bans) { throw 'Invalid state' }
    }
} finally { $zip.Dispose() }
if (!$PSCmdlet.ShouldProcess($root,"Restore settings, access rights, all lists and blocks from $Name")) { return }
$old = Join-Path $dir ('before-restore-' + [Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($old) | Out-Null
$changed = @()
try {
    foreach ($f in $files) {
        $target = Join-Path $root $f
        $tmp = Join-Path $old ($f + '.tmp')
        [IO.File]::WriteAllText($tmp,$raw[$f],[Text.UTF8Encoding]::new($false))
        if ([IO.File]::Exists($target)) { [IO.File]::Replace($tmp,$target,(Join-Path $old $f)) }
        else { [IO.File]::Move($tmp,$target) }
        $changed += $f
    }
} catch {
    foreach ($f in $changed) {
        $prior = Join-Path $old $f
        if (Test-Path $prior) { Copy-Item $prior (Join-Path $root $f) -Force }
        else { Remove-Item -LiteralPath (Join-Path $root $f) }
    }
    throw
}
Write-Output "Restored. Prior files: $old. Verify admin access and allowlist before starting RdpProDefend."
