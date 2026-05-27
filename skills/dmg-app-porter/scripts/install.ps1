#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Install script for macOS-to-Windows ported Electron application.
    Extracts DMG, patches ASAR, downloads Electron for Windows, and sets up shortcuts.

.DESCRIPTION
    This script automates the full conversion pipeline from macOS DMG to Windows
    desktop application. It handles DMG extraction via 7-Zip, ASAR patching,
    Electron binary download, shortcut creation, URL protocol registration,
    and uninstaller setup.

.PARAMETER DmgPath
    Path to the macOS DMG file to convert.

.PARAMETER AppName
    Application name (used for shortcuts, registry entries, etc.).

.PARAMETER InstallDir
    Installation directory (default: $env:ProgramFiles\<AppName>).

.PARAMETER ElectronVersion
    Electron version to download for Windows (default: v28.0.0).

.EXAMPLE
    .\install.ps1 -DmgPath C:\Downloads\MyApp.dmg -AppName MyApp

.EXAMPLE
    .\install.ps1 -DmgPath .\app.dmg -AppName MyApp -ElectronVersion v27.1.0
#>

param(
    [Parameter(Mandatory=$true)]
    [string]$DmgPath,

    [Parameter(Mandatory=$true)]
    [string]$AppName,

    [string]$InstallDir = "",

    [string]$ElectronVersion = "v28.0.0",

    [string]$BaseUrl = "",

    [switch]$SkipPatch = $false,

    [switch]$Verbose = $false
)

# ─── Constants ─────────────────────────────────────────────────
$ErrorActionPreference = "Stop"
if ($Verbose) { $VerbosePreference = "Continue" }

if (-not $InstallDir) {
    $InstallDir = Join-Path $env:ProgramFiles $AppName
}

$MutexName = "Global\${AppName}-SingleInstance"
$RegistryKey = "HKLM:\Software\$AppName"
$UninstallKey = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\$AppName"
$UrlScheme = $AppName.ToLower()
$TempDir = Join-Path $env:TEMP "$AppName-Install-$(Get-Random)"

# ─── Utility Functions ────────────────────────────────────────

function Write-Step {
    param([string]$Message)
    Write-Host "`n==> $Message" -ForegroundColor Cyan
}

function Write-Success {
    param([string]$Message)
    Write-Host "    OK: $Message" -ForegroundColor Green
}

function Write-Fail {
    param([string]$Message)
    Write-Host "    FAIL: $Message" -ForegroundColor Red
}

function Test-Command {
    param([string]$Command)
    try {
        Get-Command $Command -ErrorAction Stop | Out-Null
        return $true
    } catch {
        return $false
    }
}

function Get-SevenZip {
    # Try to find 7-Zip
    $paths = @(
        "C:\Program Files\7-Zip\7z.exe",
        "C:\Program Files (x86)\7-Zip\7z.exe",
        (Get-Command 7z -ErrorAction SilentlyContinue)?.Source
    )
    foreach ($p in $paths) {
        if ($p -and (Test-Path $p)) {
            return $p
        }
    }
    return $null
}

# ─── Pre-flight Checks ────────────────────────────────────────

Write-Host @"
╔══════════════════════════════════════════════════╗
║   $AppName — macOS to Windows Installer          ║
╚══════════════════════════════════════════════════╝
"@ -ForegroundColor Yellow

Write-Step "Checking prerequisites..."

# Check admin
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Fail "This script requires Administrator privileges. Re-run as Admin."
    exit 1
}
Write-Success "Running as Administrator"

# Check 7-Zip
$sevenZip = Get-SevenZip
if (-not $sevenZip) {
    Write-Fail "7-Zip not found. Install with: choco install 7zip"
    Write-Host "    Or download from: https://7-zip.org/" -ForegroundColor Yellow
    exit 1
}
Write-Success "7-Zip found: $sevenZip"

# Check Node.js
if (-not (Test-Command "node")) {
    Write-Fail "Node.js not found. Install from: https://nodejs.org/"
    exit 1
}
$nodeVer = node --version
Write-Success "Node.js found: $nodeVer"

# Check DMG file
if (-not (Test-Path $DmgPath)) {
    Write-Fail "DMG file not found: $DmgPath"
    exit 1
}
Write-Success "DMG file found: $DmgPath"

# Check npm/npx
if (-not (Test-Command "npx")) {
    Write-Fail "npx not found (should come with Node.js)"
    exit 1
}
Write-Success "npx available"

# ─── Phase 1: Extract DMG ─────────────────────────────────────

Write-Step "Phase 1: Extracting DMG..."

New-Item -ItemType Directory -Path $TempDir -Force | Out-Null
$dmgExtracted = Join-Path $TempDir "dmg_extracted"

# Extract DMG with 7-Zip
& $sevenZip x $DmgPath -o"$dmgExtracted" -y 2>&1 | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Fail "7-Zip extraction failed"
    exit 1
}
Write-Success "DMG extracted to $dmgExtracted"

# Find .app bundle
$appBundle = Get-ChildItem -Path $dmgExtracted -Filter "*.app" -Directory -Recurse | Select-Object -First 1
if (-not $appBundle) {
    # Try finding HFS+ partition and extracting from it
    $hfsFile = Get-ChildItem -Path $dmgExtracted -Filter "*.hfs" -File | Select-Object -First 1
    if ($hfsFile) {
        Write-Host "    Found HFS+ partition, extracting..." -ForegroundColor Yellow
        $hfsExtracted = Join-Path $TempDir "hfs_extracted"
        & $sevenZip x $hfsFile.FullName -o"$hfsExtracted" -y 2>&1 | Out-Null
        $appBundle = Get-ChildItem -Path $hfsExtracted -Filter "*.app" -Directory -Recurse | Select-Object -First 1
    }
}

if (-not $appBundle) {
    Write-Fail "Could not find .app bundle in DMG"
    Get-ChildItem -Path $dmgExtracted -Recurse -Depth 2 | ForEach-Object { Write-Host "    $_" }
    exit 1
}

$contentsDir = Join-Path $appBundle.FullName "Contents"
Write-Success "Found app bundle: $($appBundle.Name)"

# ─── Phase 2: Analyze App ─────────────────────────────────────

Write-Step "Phase 2: Analyzing application..."

# Check for Electron
$asarFile = $null
$possibleAsarPaths = @(
    (Join-Path $contentsDir "Resources\app.asar"),
    (Join-Path $contentsDir "resources\app.asar")
)
foreach ($p in $possibleAsarPaths) {
    if (Test-Path $p) {
        $asarFile = $p
        break
    }
}

$isElectron = $null -ne $asarFile
if ($isElectron) {
    Write-Success "Electron app detected (app.asar found)"
} else {
    Write-Fail "Not an Electron app (no app.asar found). This script only supports Electron apps."
    exit 1
}

# Parse Info.plist for metadata
$plistPath = Join-Path $contentsDir "Info.plist"
$appVersion = "1.0.0"
$bundleId = "com.example.$AppName"

if (Test-Path $plistPath) {
    # Try to parse plist with Python (available on most systems)
    try {
        $plistData = python3 -c @"
import plistlib, json
with open(r'$plistPath', 'rb') as f:
    p = plistlib.load(f)
print(json.dumps({k: str(v) for k, v in p.items() if k in ['CFBundleIdentifier', 'CFBundleShortVersionString', 'CFBundleName']}))
"@ 2>$null
        if ($plistData) {
            $metadata = $plistData | ConvertFrom-Json
            if ($metadata.CFBundleIdentifier) { $bundleId = $metadata.CFBundleIdentifier }
            if ($metadata.CFBundleShortVersionString) { $appVersion = $metadata.CFBundleShortVersionString }
            if ($metadata.CFBundleName) { $AppName = $metadata.CFBundleName }
        }
    } catch {
        Write-Host "    Could not parse Info.plist, using defaults" -ForegroundColor Yellow
    }
}

Write-Success "App: $AppName | Version: $appVersion | Bundle ID: $bundleId"

# ─── Phase 3: Patch ASAR ──────────────────────────────────────

Write-Step "Phase 3: Patching ASAR for Windows..."

$patchedDir = Join-Path $TempDir "app_patched"

if (-not $SkipPatch) {
    # Find the patch script
    $scriptDir = $PSScriptRoot
    $patchScript = Join-Path $scriptDir "patch-windows.js"

    if (Test-Path $patchScript) {
        & node $patchScript --input $contentsDir --output $patchedDir --target win32
        if ($LASTEXITCODE -ne 0) {
            Write-Fail "ASAR patching failed"
            exit 1
        }
        Write-Success "ASAR patched successfully"
    } else {
        Write-Host "    Patch script not found, performing manual ASAR patching..." -ForegroundColor Yellow

        # Manual patching fallback
        $asarExtracted = Join-Path $TempDir "asar_extracted"
        & npx asar extract $asarFile $asarExtracted 2>&1 | Out-Null

        # Apply basic patches using PowerShell
        $jsFiles = Get-ChildItem -Path $asarExtracted -Filter "*.js" -Recurse
        $patchCount = 0

        foreach ($file in $jsFiles) {
            $content = Get-Content $file.FullName -Raw -Encoding UTF8
            $original = $content

            # Category 1: Window management
            $content = $content -replace "titleBarStyle\s*[:=]\s*['`"]hiddenInset['`"]", "titleBarStyle: process.platform === 'darwin' ? 'hiddenInset' : undefined"

            # Category 2: Path translation
            $content = $content -replace "path\.join\(os\.homedir\(\),\s*['`"]Library['`"],\s*['`"]Application Support['`"]", "app.getPath('userData').replace(/[^\\/]+$/, '')"

            # Category 7: Quit guard — wrap beforeunload in platform check
            $content = $content -replace "(window\.addEventListener\(\s*['`"]beforeunload['`"])", "if (process.platform === 'darwin') { `$1"

            if ($content -ne $original) {
                Set-Content -Path $file.FullName -Value $content -Encoding UTF8 -NoNewline
                $patchCount++
            }
        }

        Write-Success "Applied basic patches to $patchCount files"

        # Repack ASAR
        $patchedAsar = Join-Path $patchedDir "resources\app.asar"
        New-Item -ItemType Directory -Path (Split-Path $patchedAsar) -Force | Out-Null
        & npx asar pack $asarExtracted $patchedAsar 2>&1 | Out-Null
        Write-Success "Repacked ASAR"
    }
} else {
    # Skip patching — copy original ASAR
    $destResources = Join-Path $patchedDir "resources"
    New-Item -ItemType Directory -Path $destResources -Force | Out-Null
    Copy-Item $asarFile (Join-Path $destResources "app.asar")
    Write-Success "Skipped patching, using original ASAR"
}

# Copy app.asar.unpacked if it exists
$unpackedDir = Join-Path (Split-Path $asarFile) "app.asar.unpacked"
if (Test-Path $unpackedDir) {
    Write-Host "    WARNING: app.asar.unpacked found — native modules need recompilation!" -ForegroundColor Yellow
    Copy-Item -Path $unpackedDir -Destination (Join-Path $patchedDir "resources\app.asar.unpacked") -Recurse -Force
}

# ─── Phase 4: Download Electron for Windows ───────────────────

Write-Step "Phase 4: Downloading Electron for Windows..."

$electronDir = Join-Path $InstallDir "electron"
$electronUrl = "https://github.com/electron/electron/releases/download/$ElectronVersion/electron-$ElectronVersion-win32-x64.zip"
$electronZip = Join-Path $TempDir "electron-win.zip"

if (-not (Test-Path $electronDir)) {
    Write-Host "    Downloading $electronUrl..." -ForegroundColor Yellow
    try {
        Invoke-WebRequest -Uri $electronUrl -OutFile $electronZip -UseBasicParsing
        Write-Success "Downloaded Electron $ElectronVersion"
    } catch {
        Write-Fail "Failed to download Electron: $_"
        exit 1
    }

    # Extract Electron
    New-Item -ItemType Directory -Path $electronDir -Force | Out-Null
    & $sevenZip x $electronZip -o"$electronDir" -y 2>&1 | Out-Null
    Write-Success "Extracted Electron to $electronDir"
} else {
    Write-Success "Electron already exists at $electronDir"
}

# ─── Phase 5: Install Application ─────────────────────────────

Write-Step "Phase 5: Installing application..."

# Create install directory
New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null

# Copy patched ASAR
$resourcesDir = Join-Path $InstallDir "resources"
New-Item -ItemType Directory -Path $resourcesDir -Force | Out-Null
Copy-Item (Join-Path $patchedDir "resources\app.asar") (Join-Path $resourcesDir "app.asar") -Force

# Copy other resources from original app
$originalResources = Join-Path $contentsDir "Resources"
if (Test-Path $originalResources) {
    Get-ChildItem -Path $originalResources -Exclude "app.asar","app.asar.unpacked" |
        Copy-Item -Destination $resourcesDir -Recurse -Force
}

# Copy icon — convert .icns to .ico if needed
$iconFile = $null
$icnsFile = Get-ChildItem -Path $resourcesDir -Filter "*.icns" -File | Select-Object -First 1
if ($icnsFile) {
    # Try ImageMagick conversion
    if (Test-Command "magick") {
        $icoPath = Join-Path $resourcesDir "icon.ico"
        & magick convert $icnsFile.FullName -resize 256x256 -define icon:auto-resize=256,128,64,48,32,16 $icoPath 2>$null
        if (Test-Path $icoPath) {
            $iconFile = $icoPath
            Write-Success "Converted icon: .icns → .ico"
        }
    }
    if (-not $iconFile) {
        # Fallback: extract largest PNG from .icns and rename
        $pngFile = Get-ChildItem -Path $resourcesDir -Filter "*.png" -File |
            Sort-Object Length -Descending | Select-Object -First 1
        if ($pngFile) {
            $iconFile = $pngFile.FullName
            Write-Host "    Using PNG icon (install ImageMagick for .ico conversion)" -ForegroundColor Yellow
        }
    }
}

# Copy launcher (if available)
$launcherExe = Join-Path $PSScriptRoot "..\dist\win\MyApp.exe"
if (Test-Path $launcherExe) {
    Copy-Item $launcherExe (Join-Path $InstallDir "$AppName.exe") -Force
    Write-Success "Installed Rust launcher"
} else {
    # Create a simple PowerShell launcher
    $launcherScript = @"
@echo off
set ELECTRON_RUN_AS_NODE=
set PORT=0
start "" "%~dp0electron\electron.exe" "%~dp0resources\app.asar" %*
"@
    $launcherPath = Join-Path $InstallDir "$AppName.bat"
    Set-Content -Path $launcherPath -Value $launcherScript -Encoding ASCII
    Write-Success "Created batch launcher"
}

Write-Success "Application installed to $InstallDir"

# ─── Phase 6: Shortcuts & Registry ───────────────────────────

Write-Step "Phase 6: Setting up shortcuts and registry..."

# Desktop shortcut
$shell = New-Object -ComObject WScript.Shell
$desktopShortcut = $shell.CreateShortcut((Join-Path $env:PUBLIC "Desktop\$AppName.lnk"))
$desktopShortcut.TargetPath = Join-Path $InstallDir "$AppName.exe"
$desktopShortcut.WorkingDirectory = $InstallDir
if ($iconFile) { $desktopShortcut.IconLocation = $iconFile }
$desktopShortcut.Save()
Write-Success "Desktop shortcut created"

# Start Menu shortcut
$startMenuDir = Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\$AppName"
New-Item -ItemType Directory -Path $startMenuDir -Force | Out-Null
$startShortcut = $shell.CreateShortcut((Join-Path $startMenuDir "$AppName.lnk"))
$startShortcut.TargetPath = Join-Path $InstallDir "$AppName.exe"
$startShortcut.WorkingDirectory = $InstallDir
if ($iconFile) { $startShortcut.IconLocation = $iconFile }
$startShortcut.Save()
Write-Success "Start Menu shortcut created"

# Registry: Install info
New-Item -Path $RegistryKey -Force | Out-Null
Set-ItemProperty -Path $RegistryKey -Name "InstallPath" -Value $InstallDir
Set-ItemProperty -Path $RegistryKey -Name "Version" -Value $appVersion
Write-Success "Registry entries created"

# Registry: URL Protocol
New-Item -Path "HKLM:\SOFTWARE\Classes\$UrlScheme" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\SOFTWARE\Classes\$UrlScheme" -Name "(Default)" -Value "URL:$AppName Protocol"
Set-ItemProperty -Path "HKLM:\SOFTWARE\Classes\$UrlScheme" -Name "URL Protocol" -Value ""
New-Item -Path "HKLM:\SOFTWARE\Classes\$UrlScheme\shell\open\command" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\SOFTWARE\Classes\$UrlScheme\shell\open\command" -Name "(Default)" -Value "`"$($InstallDir)\$AppName.exe`" `"%1`""
Write-Success "URL protocol registered: ${UrlScheme}://"

# Registry: Add/Remove Programs
New-Item -Path $UninstallKey -Force | Out-Null
Set-ItemProperty -Path $UninstallKey -Name "DisplayName" -Value $AppName
Set-ItemProperty -Path $UninstallKey -Name "UninstallString" -Value "`"$InstallDir\uninstall.exe`""
Set-ItemProperty -Path $UninstallKey -Name "QuietUninstallString" -Value "`"$InstallDir\uninstall.exe`" /S"
Set-ItemProperty -Path $UninstallKey -Name "InstallLocation" -Value $InstallDir
Set-ItemProperty -Path $UninstallKey -Name "DisplayIcon" -Value "`"$InstallDir\$AppName.exe`""
Set-ItemProperty -Path $UninstallKey -Name "Publisher" -Value "Ported from macOS"
Set-ItemProperty -Path $UninstallKey -Name "DisplayVersion" -Value $appVersion
Set-ItemProperty -Path $UninstallKey -Name "NoModify" -Value 1 -Type DWord
Set-ItemProperty -Path $UninstallKey -Name "NoRepair" -Value 1 -Type DWord
Write-Success "Add/Remove Programs entry created"

# ─── Phase 7: Create Uninstaller ──────────────────────────────

Write-Step "Phase 7: Creating uninstaller..."

$uninstallerScript = @"
@echo off
echo Uninstalling $AppName...
taskkill /F /IM "$AppName.exe" 2>nul
timeout /t 2 /nobreak >nul
rd /s /q "$InstallDir"
del "%PUBLIC%\Desktop\$AppName.lnk" 2>nul
rd /s /q "$startMenuDir" 2>nul
reg delete "HKLM\SOFTWARE\$AppName" /f 2>nul
reg delete "HKLM\SOFTWARE\Classes\$UrlScheme" /f 2>nul
reg delete "$UninstallKey" /f 2>nul
echo $AppName has been uninstalled.
pause
"@
Set-Content -Path (Join-Path $InstallDir "uninstall.bat") -Value $uninstallerScript -Encoding ASCII
Write-Success "Uninstaller created"

# ─── Cleanup ──────────────────────────────────────────────────

Write-Step "Cleaning up temporary files..."
Remove-Item -Path $TempDir -Recurse -Force -ErrorAction SilentlyContinue
Write-Success "Temp files removed"

# ─── Summary ──────────────────────────────────────────────────

Write-Host @"

╔══════════════════════════════════════════════════╗
║   Installation Complete!                          ║
╠══════════════════════════════════════════════════╣
║   App:        $AppName
║   Version:    $appVersion
║   Location:   $InstallDir
║   URL Scheme: ${UrlScheme}://
║   Shortcut:   Desktop + Start Menu
║   Uninstall:  $InstallDir\uninstall.bat
╚══════════════════════════════════════════════════╝

"@ -ForegroundColor Green

Write-Host "You can now launch $AppName from your Desktop or Start Menu." -ForegroundColor Yellow
Write-Host "Test URL protocol: Open Run (Win+R) and type: ${UrlScheme}://test" -ForegroundColor Yellow
