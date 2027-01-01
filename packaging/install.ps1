<#
.SYNOPSIS
    Install ket from verified GitHub Release archives on Windows (PowerShell 5.1+).

.PARAMETER Version
    Release tag to install (e.g. v0.2.0 or latest; defaults to $env:KET_VERSION or latest).

.PARAMETER InstallDir
    Destination directory for ket.exe (defaults to $env:KET_INSTALL_DIR or %LOCALAPPDATA%\ket\bin).

.PARAMETER Repo
    GitHub repository in owner/name format (default: salaryman-inc/ket).

.PARAMETER BaseUrl
    Optional base download URL (https:// or local directory/file:// mirror).

.PARAMETER Pubkey
    Optional path to a pinned out-of-band RFC 8554 LMS/HSS release public key JSON file
    (defaults to $env:KET_RELEASE_PUBKEY).

.PARAMETER Verifier
    Optional path to a pre-installed trusted ket.exe binary used to verify the LMS/HSS attestation
    before extracting the downloaded archive (defaults to $env:KET_VERIFIER_BIN).

.PARAMETER RequireAttestation
    Fail closed unless cryptographic RFC 8554 LMS/HSS attestation verification succeeds.

.PARAMETER AllowUnverifiedChecksumOnly
    Explicitly opt in to SHA512SUMS-only verification when no pinned release root is configured.

.PARAMETER NoPathUpdate
    Do not modify the user PATH environment variable.

.PARAMETER Help
    Display usage information and exit.
#>
[CmdletBinding()]
param(
    [string]$Version = $env:KET_VERSION,
    [string]$InstallDir = $env:KET_INSTALL_DIR,
    [string]$Repo = "salaryman-inc/ket",
    [string]$BaseUrl = $env:KET_INSTALL_BASE_URL,
    [string]$Pubkey = $env:KET_RELEASE_PUBKEY,
    [string]$Verifier = $env:KET_VERIFIER_BIN,
    [switch]$RequireAttestation,
    [switch]$AllowUnverifiedChecksumOnly,
    [switch]$NoPathUpdate,
    [switch]$Help
)

$ErrorActionPreference = "Stop"

$PinnedReleasePubkeyJson = $env:KET_PINNED_RELEASE_PUBKEY_JSON
if (-not $RequireAttestation -and $env:KET_REQUIRE_ATTESTATION -eq "1") {
    $RequireAttestation = $true
}
if (-not $AllowUnverifiedChecksumOnly -and $env:KET_ALLOW_UNVERIFIED_CHECKSUM_ONLY -eq "1") {
    $AllowUnverifiedChecksumOnly = $true
}

function Show-Usage {
    @"
Install ket from verified GitHub Release archives (Windows).

Usage:
  install.ps1 [-Version <tag>] [-InstallDir <path>] [-Repo <owner/repo>] [-BaseUrl <url>]
              [-Pubkey <path>] [-Verifier <path>] [-RequireAttestation]
              [-AllowUnverifiedChecksumOnly] [-NoPathUpdate] [-Help]

Options:
  -Version <tag>                 Release tag to install (e.g. v0.2.0 or latest; default: latest)
  -InstallDir <path>             Destination directory for ket.exe (default: %LOCALAPPDATA%\ket\bin)
  -Repo <owner/repo>             GitHub repository (default: salaryman-inc/ket)
  -BaseUrl <url>                 Override base download URL (https://, file://, or local directory)
  -Pubkey <path>                 Pinned out-of-band RFC 8554 LMS/HSS release public key JSON file
  -Verifier <path>               Pre-installed trusted ket.exe for offline LMS/HSS verification
  -RequireAttestation            Fail closed unless cryptographic LMS/HSS attestation succeeds
  -AllowUnverifiedChecksumOnly   Explicitly opt in to SHA512SUMS-only verification without a pinned root
  -NoPathUpdate                  Skip adding InstallDir to the user PATH
  -Help                          Show this help message
"@ | Write-Output
}

if ($Help) {
    Show-Usage
    exit 0
}

if ($RequireAttestation -and $AllowUnverifiedChecksumOnly) {
    throw "Cannot combine -RequireAttestation with -AllowUnverifiedChecksumOnly."
}

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {
}

if ([string]::IsNullOrWhiteSpace($Version)) {
    $Version = "latest"
}

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        throw "LOCALAPPDATA is not set; specify -InstallDir explicitly."
    }
    $InstallDir = Join-Path $env:LOCALAPPDATA "ket\bin"
}

$arch = $env:PROCESSOR_ARCHITECTURE
if ($arch -ne "AMD64" -and $arch -ne "x86_64") {
    throw "Unsupported Windows architecture '$arch'. Prebuilt Windows binaries currently target x86_64-pc-windows-msvc."
}
$target = "x86_64-pc-windows-msvc"

function Get-Asset {
    param(
        [Parameter(Mandatory = $true)][string]$SourceUrl,
        [Parameter(Mandatory = $true)][string]$DestinationPath
    )

    if ($SourceUrl.StartsWith("https://", [System.StringComparison]::OrdinalIgnoreCase)) {
        Invoke-WebRequest -Uri $SourceUrl -OutFile $DestinationPath -UseBasicParsing
        return
    }

    if ($SourceUrl.StartsWith("file://", [System.StringComparison]::OrdinalIgnoreCase)) {
        $uri = [System.Uri]$SourceUrl
        $localPath = $uri.LocalPath
        if (-not (Test-Path -LiteralPath $localPath -PathType Leaf)) {
            throw "Local file not found: $localPath"
        }
        Copy-Item -LiteralPath $localPath -Destination $DestinationPath -Force
        return
    }

    if (Test-Path -LiteralPath $SourceUrl -PathType Leaf) {
        Copy-Item -LiteralPath $SourceUrl -Destination $DestinationPath -Force
        return
    }

    throw "Refusing insecure or missing download source (must be https://, file://, or an existing local file): $SourceUrl"
}

function Get-FileSha512Hex {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath
    )
    $sha512 = [System.Security.Cryptography.SHA512]::Create()
    try {
        $stream = [System.IO.File]::OpenRead($FilePath)
        try {
            $hashBytes = $sha512.ComputeHash($stream)
        } finally {
            $stream.Dispose()
        }
    } finally {
        $sha512.Dispose()
    }
    return ([System.BitConverter]::ToString($hashBytes)).Replace("-", "").ToLowerInvariant()
}

if ($Version -eq "latest") {
    if (-not [string]::IsNullOrWhiteSpace($BaseUrl)) {
        throw "-Version must be specified explicitly when using -BaseUrl."
    }
    $releaseInfo = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -UseBasicParsing
    if (-not $releaseInfo.tag_name) {
        throw "Could not determine latest release tag from GitHub Releases API."
    }
    $Version = [string]$releaseInfo.tag_name
}

if (-not $Version.StartsWith("v")) {
    $Version = "v$Version"
}

if ($Version -notmatch '^v[0-9A-Za-z._-]+$') {
    throw "Invalid release version format: $Version"
}

$archiveName = "ket-$Version-$target.zip"
$attestationName = "ket-$Version-attestation.json"

if ([string]::IsNullOrWhiteSpace($BaseUrl)) {
    $archiveSource = "https://github.com/$Repo/releases/download/$Version/$archiveName"
    $sumsSource = "https://github.com/$Repo/releases/download/$Version/SHA512SUMS"
    $attSource = "https://github.com/$Repo/releases/download/$Version/$attestationName"
} elseif (Test-Path -LiteralPath $BaseUrl -PathType Container) {
    $archiveSource = Join-Path $BaseUrl $archiveName
    $sumsSource = Join-Path $BaseUrl "SHA512SUMS"
    $attSource = Join-Path $BaseUrl $attestationName
} else {
    $trimmed = $BaseUrl.TrimEnd("/")
    $archiveSource = "$trimmed/$archiveName"
    $sumsSource = "$trimmed/SHA512SUMS"
    $attSource = "$trimmed/$attestationName"
}

$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("ket-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null

try {
    $archivePath = Join-Path $tmpDir $archiveName
    $sumsPath = Join-Path $tmpDir "SHA512SUMS"

    Write-Host "Downloading $archiveName..."
    Get-Asset -SourceUrl $archiveSource -DestinationPath $archivePath
    Get-Asset -SourceUrl $sumsSource -DestinationPath $sumsPath

    $expectedSha = $null
    foreach ($line in Get-Content -LiteralPath $sumsPath) {
        $trimmedLine = $line.Trim()
        if ([string]::IsNullOrEmpty($trimmedLine)) {
            continue
        }
        if ($trimmedLine -match '^([0-9a-fA-F]{128})\s+\*?(.+)$') {
            $hashCandidate = $Matches[1].ToLowerInvariant()
            $fileCandidate = $Matches[2].Trim()
            if ($fileCandidate -eq $archiveName) {
                $expectedSha = $hashCandidate
                break
            }
        }
    }

    if (-not $expectedSha) {
        throw "Checksum entry for $archiveName not found or malformed in SHA512SUMS."
    }

    $actualSha = Get-FileSha512Hex -FilePath $archivePath
    if ($actualSha -ne $expectedSha) {
        throw "SHA-512 verification FAILED for $archiveName (expected $expectedSha, got $actualSha)."
    }
    Write-Host "Verified SHA-512 checksum for $archiveName"

    $pubkeyFile = $null
    if (-not [string]::IsNullOrWhiteSpace($Pubkey)) {
        if (-not (Test-Path -LiteralPath $Pubkey -PathType Leaf)) {
            throw "Pinned release public key not found: $Pubkey"
        }
        $pubkeyFile = $Pubkey
    } elseif (-not [string]::IsNullOrWhiteSpace($PinnedReleasePubkeyJson) -and -not $AllowUnverifiedChecksumOnly) {
        $pubkeyFile = Join-Path $tmpDir "pinned-release.pub"
        Set-Content -LiteralPath $pubkeyFile -Value $PinnedReleasePubkeyJson -Encoding UTF8 -NoNewline
    }

    if ($RequireAttestation -or -not [string]::IsNullOrWhiteSpace($pubkeyFile)) {
        if ([string]::IsNullOrWhiteSpace($pubkeyFile)) {
            throw "Cryptographic attestation verification required, but no pinned release public key was configured (-Pubkey / KET_RELEASE_PUBKEY)."
        }

        $attPath = Join-Path $tmpDir $attestationName
        Write-Host "Downloading $attestationName..."
        Get-Asset -SourceUrl $attSource -DestinationPath $attPath

        $attJson = Get-Content -LiteralPath $attPath -Raw | ConvertFrom-Json
        if (-not $attJson.manifest -or $attJson.manifest.releaseTag -ne $Version) {
            $gotTag = if ($attJson.manifest) { $attJson.manifest.releaseTag } else { "<missing>" }
            throw "Attestation releaseTag mismatch (expected $Version, got $gotTag)."
        }

        $attSumsSha = [string]$attJson.manifest.sha512SumsSha512
        if ([string]::IsNullOrWhiteSpace($attSumsSha) -or ($attSumsSha -notmatch '^[0-9a-fA-F]{128}$')) {
            throw "Attestation is missing a valid 128-hex manifest.sha512SumsSha512 binding."
        }

        $actualSumsSha = Get-FileSha512Hex -FilePath $sumsPath
        if ($attSumsSha.ToLowerInvariant() -ne $actualSumsSha) {
            throw "SHA512SUMS binding mismatch against $attestationName (expected $attSumsSha, got $actualSumsSha)."
        }
        Write-Host "Verified $attestationName binding to SHA512SUMS"

        $resolvedVerifier = $null
        if (-not [string]::IsNullOrWhiteSpace($Verifier)) {
            if (-not (Test-Path -LiteralPath $Verifier -PathType Leaf)) {
                throw "Specified -Verifier binary not found: $Verifier"
            }
            $resolvedVerifier = $Verifier
        } else {
            $existingInstalled = Join-Path $InstallDir "ket.exe"
            if (Test-Path -LiteralPath $existingInstalled -PathType Leaf) {
                $resolvedVerifier = $existingInstalled
            } else {
                $cmd = Get-Command ket -ErrorAction SilentlyContinue
                if ($cmd -and $cmd.Source -and (Test-Path -LiteralPath $cmd.Source -PathType Leaf)) {
                    $resolvedVerifier = $cmd.Source
                }
            }
        }

        if ([string]::IsNullOrWhiteSpace($resolvedVerifier)) {
            throw "Cannot verify RFC 8554 LMS/HSS attestation without an independent pre-installed ket verifier (refusing circular self-verification with the downloaded binary); pass -Verifier <path-to-ket.exe> or verify offline before installing."
        }

        & $resolvedVerifier release verify $attPath --pubkey $pubkeyFile --sha512sums $sumsPath --expected-tag $Version
        if ($LASTEXITCODE -ne 0) {
            throw "Cryptographic RFC 8554 LMS/HSS release attestation verification FAILED for $Version."
        }
        Write-Host "Verified RFC 8554 LMS/HSS release attestation for $Version against pinned root"
    } elseif (-not $AllowUnverifiedChecksumOnly) {
        Write-Warning "No pinned release public key configured (-Pubkey / KET_RELEASE_PUBKEY); verifying same-origin SHA512SUMS only. Pass -Pubkey <file> for RFC 8554 LMS/HSS attestation verification or -AllowUnverifiedChecksumOnly to acknowledge."
    }

    $extractDir = Join-Path $tmpDir "extract"
    New-Item -ItemType Directory -Force -Path $extractDir | Out-Null
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::ExtractToDirectory($archivePath, $extractDir)

    $extractedBin = Join-Path $extractDir "ket.exe"
    if (-not (Test-Path -LiteralPath $extractedBin -PathType Leaf)) {
        throw "Archive $archiveName did not contain ket.exe."
    }

    $extractedDaemon = Join-Path $extractDir "ket-daemon.exe"
    if (-not (Test-Path -LiteralPath $extractedDaemon -PathType Leaf)) {
        throw "Archive $archiveName did not contain ket-daemon.exe."
    }

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $destBin = Join-Path $InstallDir "ket.exe"
    Copy-Item -LiteralPath $extractedBin -Destination $destBin -Force

    $destDaemon = Join-Path $InstallDir "ket-daemon.exe"
    Copy-Item -LiteralPath $extractedDaemon -Destination $destDaemon -Force

    foreach ($name in @("hcl", "container", "kubernetes")) {
        $worker = Join-Path $extractDir "ket-lang-$name.exe"
        if (Test-Path -LiteralPath $worker -PathType Leaf) {
            Copy-Item -LiteralPath $worker -Destination $InstallDir -Force
        }
    }

    Write-Host "Installed ket and ket-daemon ($Version) to $InstallDir (standalone mode; no scheduled task or background service was registered)"

    if (-not $NoPathUpdate) {
        $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
        $entries = @()
        if (-not [string]::IsNullOrWhiteSpace($userPath)) {
            $entries = $userPath.Split(";") | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
        }
        $alreadyPresent = $false
        foreach ($entry in $entries) {
            if ($entry.TrimEnd("\").Equals($InstallDir.TrimEnd("\"), [System.StringComparison]::OrdinalIgnoreCase)) {
                $alreadyPresent = $true
                break
            }
        }
        if (-not $alreadyPresent) {
            $newPath = if ([string]::IsNullOrWhiteSpace($userPath)) { $InstallDir } else { "$userPath;$InstallDir" }
            [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
            Write-Host "Added $InstallDir to your user PATH. Open a new terminal to use 'ket'."
        }
    }
} finally {
    if (Test-Path -LiteralPath $tmpDir) {
        Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
