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
    [switch]$NoPathUpdate,
    [switch]$Help
)

$ErrorActionPreference = "Stop"

function Show-Usage {
    @"
Install ket from verified GitHub Release archives (Windows).

Usage:
  install.ps1 [-Version <tag>] [-InstallDir <path>] [-Repo <owner/repo>] [-BaseUrl <url>] [-NoPathUpdate] [-Help]

Options:
  -Version <tag>      Release tag to install (e.g. v0.2.0 or latest; default: latest)
  -InstallDir <path>  Destination directory for ket.exe (default: %LOCALAPPDATA%\ket\bin)
  -Repo <owner/repo>  GitHub repository (default: salaryman-inc/ket)
  -BaseUrl <url>      Override base download URL (https://, file://, or local directory)
  -NoPathUpdate       Skip adding InstallDir to the user PATH
  -Help               Show this help message
"@ | Write-Output
}

if ($Help) {
    Show-Usage
    exit 0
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

if ([string]::IsNullOrWhiteSpace($BaseUrl)) {
    $archiveSource = "https://github.com/$Repo/releases/download/$Version/$archiveName"
    $sumsSource = "https://github.com/$Repo/releases/download/$Version/SHA512SUMS"
} elseif (Test-Path -LiteralPath $BaseUrl -PathType Container) {
    $archiveSource = Join-Path $BaseUrl $archiveName
    $sumsSource = Join-Path $BaseUrl "SHA512SUMS"
} else {
    $trimmed = $BaseUrl.TrimEnd("/")
    $archiveSource = "$trimmed/$archiveName"
    $sumsSource = "$trimmed/SHA512SUMS"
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

    $sha512 = [System.Security.Cryptography.SHA512]::Create()
    try {
        $stream = [System.IO.File]::OpenRead($archivePath)
        try {
            $hashBytes = $sha512.ComputeHash($stream)
        } finally {
            $stream.Dispose()
        }
    } finally {
        $sha512.Dispose()
    }
    $actualSha = ([System.BitConverter]::ToString($hashBytes)).Replace("-", "").ToLowerInvariant()
    if ($actualSha -ne $expectedSha) {
        throw "SHA-512 verification FAILED for $archiveName (expected $expectedSha, got $actualSha)."
    }
    Write-Host "Verified SHA-512 checksum for $archiveName"

    $extractDir = Join-Path $tmpDir "extract"
    New-Item -ItemType Directory -Force -Path $extractDir | Out-Null
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::ExtractToDirectory($archivePath, $extractDir)

    $extractedBin = Join-Path $extractDir "ket.exe"
    if (-not (Test-Path -LiteralPath $extractedBin -PathType Leaf)) {
        throw "Archive $archiveName did not contain ket.exe."
    }

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $destBin = Join-Path $InstallDir "ket.exe"
    Copy-Item -LiteralPath $extractedBin -Destination $destBin -Force

    Write-Host "Installed ket ($Version) to $destBin"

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
