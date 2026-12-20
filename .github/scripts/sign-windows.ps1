[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0, ValueFromRemainingArguments = $true)]
    [string[]] $Paths
)

$ErrorActionPreference = 'Stop'

$pfxBase64 = $env:SIGN_PFX_BASE64
$pfxPassword = $env:SIGN_PFX_PASSWORD
$requireSigning = $env:REQUIRE_SIGNING -eq 'true'

if ([string]::IsNullOrWhiteSpace($pfxBase64)) {
    if ($requireSigning) {
        throw 'Code signing is required (REQUIRE_WINDOWS_SIGNING=true) but the WINDOWS_CERT_PFX_BASE64 secret is not configured.'
    }

    Write-Warning 'Windows code signing certificate is not configured; skipping signing. See README.md "Code Signing".'
    exit 0
}

if ([string]::IsNullOrWhiteSpace($pfxPassword)) {
    throw 'The WINDOWS_CERT_PFX_PASSWORD secret is empty.'
}

function Find-SignTool {
    $candidates = @()

    $cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($cmd) {
        $candidates += $cmd.Source
    }

    foreach ($root in @(${env:ProgramFiles(x86)}, $env:ProgramFiles)) {
        if ([string]::IsNullOrWhiteSpace($root)) {
            continue
        }

        $kits = Join-Path $root 'Windows Kits\10\bin'
        if (Test-Path -LiteralPath $kits) {
            $candidates += Get-ChildItem -LiteralPath $kits -Filter signtool.exe -Recurse -ErrorAction SilentlyContinue |
                Where-Object { $_.FullName -match '\\x64\\signtool\.exe$' } |
                Sort-Object FullName -Descending |
                ForEach-Object FullName
        }
    }

    return $candidates | Select-Object -First 1
}

$signTool = Find-SignTool
if (-not $signTool) {
    throw 'signtool.exe was not found. Make sure the Windows SDK is installed on the runner.'
}

$pfxPath = Join-Path $env:RUNNER_TEMP ("locker-signing-{0}.pfx" -f [Guid]::NewGuid().ToString('N'))
try {
    $pfxBytes = [Convert]::FromBase64String(($pfxBase64 -replace '\s', ''))
    [IO.File]::WriteAllBytes($pfxPath, $pfxBytes)

    foreach ($path in $Paths) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "File to sign was not found: $path"
        }

        Write-Host "Signing $path"
        & $signTool sign /fd SHA256 /td SHA256 /tr http://timestamp.digicert.com /f $pfxPath /p $pfxPassword $path
        if ($LASTEXITCODE -ne 0) {
            throw "signtool sign failed for $path (exit code $LASTEXITCODE)."
        }

        $signature = Get-AuthenticodeSignature -LiteralPath $path
        if ($signature.Status -ne 'Valid') {
            throw "Signature verification failed for $path`: $($signature.Status) $($signature.StatusMessage)"
        }

        Write-Host "Verified signature on $path ($($signature.SignerCertificate.Subject))"
    }
}
finally {
    if (Test-Path -LiteralPath $pfxPath) {
        Remove-Item -LiteralPath $pfxPath -Force
    }
}
