# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

# Native Windows smoke test for a pre-enrolled disposable account and lab server.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][uri]$RepositoryUrl,
    [Parameter(Mandatory)][ValidatePattern('^refs/(heads|tags)/[A-Za-z0-9._/-]+$')][string]$Ref,
    [Parameter(Mandatory)][ValidatePattern('^([0-9a-f]{40}|[0-9a-f]{64})$')][string]$ObjectId,
    [Parameter(Mandatory)][string]$GitCAFile
)
$ErrorActionPreference = 'Stop'
if ($RepositoryUrl.Scheme -ne 'https' -or $RepositoryUrl.UserInfo -or $RepositoryUrl.Query -or $RepositoryUrl.Fragment) {
    throw 'Supply a bare HTTPS lab repository URL.'
}
$profilePath = Join-Path $env:APPDATA 'trinium\config.json'
$profileData = Get-Content -Raw -LiteralPath $profilePath | ConvertFrom-Json
$path = $RepositoryUrl.AbsolutePath.TrimStart('/')
$matchesRoute = @($profileData.routes | Where-Object {
    $_.host -ceq $RepositoryUrl.Authority -and $_.path -ceq $path
})
if ($matchesRoute.Count -ne 1) { throw 'The smoke test requires one explicit lab route.' }

$temp = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
$previousPrompt = $env:GIT_TERMINAL_PROMPT
try {
    $env:GIT_TERMINAL_PROMPT = '0'
    $configLines = & triniumctl git-config
    if ($LASTEXITCODE -ne 0) { throw 'Could not generate managed context.' }
    [IO.File]::WriteAllLines($temp, [string[]]$configLines, [Text.UTF8Encoding]::new($false))
    $refs = & git -c "include.path=$temp" -c "http.sslCAInfo=$GitCAFile" ls-remote --exit-code $RepositoryUrl.AbsoluteUri $Ref
    if ($LASTEXITCODE -ne 0 -or $refs -cne "$ObjectId`t$Ref") { throw 'Authenticated ref check failed.' }
    $reject = "protocol=https`nhost=$($RepositoryUrl.Authority)`npath=$path`nusername=`n`n" | git-credential-trinium get
    if ($LASTEXITCODE -ne 0 -or ($reject -join '').Trim() -cne 'quit=true') { throw 'Expected account refusal.' }
    Write-Output 'PASS native Windows Git ref retrieval and malformed account refusal.'
} finally {
    $env:GIT_TERMINAL_PROMPT = $previousPrompt
    if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
}
