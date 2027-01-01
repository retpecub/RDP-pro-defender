#Requires -RunAsAdministrator
param([switch]$Disable)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
$root = Join-Path $env:ProgramData 'RdpProDefend'
$file = Join-Path $root 'telegram.dat'
if (!(Test-Path -LiteralPath $root) -or ((Get-Item $root).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Start the installed service first.' }
$acl = Get-Acl -LiteralPath $root
if (!$acl.AreAccessRulesProtected) { throw 'Data directory ACL is not protected.' }
foreach ($rule in $acl.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier])) {
    if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin 'S-1-5-18','S-1-5-32-544') { throw 'Unexpected data directory ACL.' }
}
if ($Disable) {
    if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file }
    return
}
$chat = Read-Host 'Numeric Telegram chat ID'
if ($chat -notmatch '^-?[0-9]{1,20}$') { throw 'Invalid chat ID' }
$secret = Read-Host 'Bot token' -AsSecureString
$ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secret)
try {
    $token = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)
    if ($token -cnotmatch '^[0-9]{1,20}:[A-Za-z0-9_-]{20,128}$') { throw 'Invalid token format' }
    $bytes = [Text.Encoding]::UTF8.GetBytes("$token|$chat")
    $encrypted = [Security.Cryptography.ProtectedData]::Protect($bytes,$null,[Security.Cryptography.DataProtectionScope]::LocalMachine)
    $tmp = Join-Path $root ([IO.Path]::GetRandomFileName())
    [IO.File]::WriteAllBytes($tmp,$encrypted)
    if (Test-Path -LiteralPath $file) { [IO.File]::Replace($tmp,$file,$null) } else { [IO.File]::Move($tmp,$file) }
} finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr)
    if ($bytes) { [Array]::Clear($bytes,0,$bytes.Length) }
    $token = $null
    $secret.Dispose()
}
Write-Output 'Configured. Use Test Telegram in the dashboard.'
