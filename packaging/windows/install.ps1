# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

$ErrorActionPreference = 'Stop'
$profileDir = Join-Path $env:APPDATA 'trinium'
if (-not (Test-Path -LiteralPath $profileDir)) {
    $directory = New-Item -ItemType Directory -Path $profileDir -ErrorAction Stop
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $ownerSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl.SetOwner($ownerSid)
    foreach ($sid in @($ownerSid.Value, 'S-1-5-18', 'S-1-5-32-544')) {
        $principal = [System.Security.Principal.SecurityIdentifier]::new($sid)
        $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
            $principal, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $directory.FullName -AclObject $acl
} else {
    $profileItem = Get-Item -LiteralPath $profileDir
    if (-not $profileItem.PSIsContainer -or ($profileItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Trinium profile path must be a private directory.'
    }
    Write-Output "Existing profile found. Verify its ACL before enrollment."
}
$base = Join-Path $env:LOCALAPPDATA 'Programs\Trinium'
$dest = Join-Path $base '1.0.0'
[void][IO.Directory]::CreateDirectory($base)
$stage = Join-Path $base ([guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path $stage -ErrorAction Stop | Out-Null
try {
    foreach ($name in @('git-credential-trinium.exe','triniumctl.exe')) {
        [IO.File]::Copy((Join-Path $PSScriptRoot $name), (Join-Path $stage $name), $false)
    }
    [IO.Directory]::Move($stage, $dest)
} finally {
    if ([IO.Directory]::Exists($stage)) { [IO.Directory]::Delete($stage, $true) }
}
Write-Output "Installed binaries in $dest. Add that directory to the trusted Git process PATH."
