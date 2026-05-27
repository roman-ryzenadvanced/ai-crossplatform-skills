# NSIS Installer Guide — Windows Installer for Ported Apps

Complete guide to creating a Windows installer using NSIS (Nullsoft Scriptable
Install System) for macOS-to-Windows ported applications.

---

## Prerequisites

```bash
# Linux
sudo apt install nsis

# Windows
choco install nsis

# macOS
brew install nsis
```

---

## Basic NSIS Script Structure

```nsis
; MyApp Installer Script
; Compatible with NSIS 3.08+

!include "MUI2.nsh"           ; Modern UI 2
!include "FileFunc.nsh"       ; File functions
!include "LogicLib.nsh"       ; Logic library
!include "x64.nsh"            ; 64-bit detection

; ──────────────────────────────────────
; Application Metadata
; ──────────────────────────────────────
!define APP_NAME "MyApp"
!define APP_VERSION "1.0.0"
!define APP_PUBLISHER "My Company"
!define APP_URL "https://example.com"
!define APP_EXE "MyApp.exe"
!define APP_MUTEX "Global\MyApp-SingleInstance"
!define APP_REG_KEY "Software\${APP_NAME}"
!define APP_URL_SCHEME "myapp"

; ──────────────────────────────────────
; Installer Settings
; ──────────────────────────────────────
Name "${APP_NAME}"
OutFile "${APP_NAME}-Setup-${APP_VERSION}.exe"
InstallDir "$PROGRAMFILES64\${APP_NAME}"
InstallDirRegKey HKLM "${APP_REG_KEY}" "InstallPath"
RequestExecutionLevel admin    ; Required for Program Files install
SetCompressor /SOLID lzma     ; Best compression
Unicode true                   ; Support Unicode paths

; ──────────────────────────────────────
; Version Information (shown in file properties)
; ──────────────────────────────────────
VIProductVersion "${APP_VERSION}.0"
VIAddVersionKey "ProductName" "${APP_NAME}"
VIAddVersionKey "CompanyName" "${APP_PUBLISHER}"
VIAddVersionKey "LegalCopyright" "Copyright (c) 2024 ${APP_PUBLISHER}"
VIAddVersionKey "FileVersion" "${APP_VERSION}"
VIAddVersionKey "ProductVersion" "${APP_VERSION}"
VIAddVersionKey "FileDescription" "${APP_NAME} Installer"
```

---

## Page Configuration

```nsis
; ──────────────────────────────────────
; Pages (wizard steps)
; ──────────────────────────────────────
!define MUI_ICON "resources\icon.ico"
!define MUI_UNICON "resources\icon.ico"
!define MUI_WELCOMEFINISHPAGE_BITMAP "resources\installer-banner.bmp"
!define MUI_HEADERIMAGE
!define MUI_HEADERIMAGE_BITMAP "resources\installer-header.bmp"

; Welcome page
!insertmacro MUI_PAGE_WELCOME

; License page (optional)
!insertmacro MUI_PAGE_LICENSE "LICENSE.txt"

; Directory selection
!define MUI_DIRECTORYPAGE_VERIFYONLEAVE
!insertmacro MUI_PAGE_DIRECTORY

; Installation progress
!insertmacro MUI_PAGE_INSTFILES

; Finish page — option to launch app
!define MUI_FINISHPAGE_RUN "$INSTDIR\${APP_EXE}"
!define MUI_FINISHPAGE_RUN_TEXT "Launch ${APP_NAME}"
!define MUI_FINISHPAGE_LINK "Visit ${APP_NAME} website"
!define MUI_FINISHPAGE_LINK_LOCATION "${APP_URL}"
!insertmacro MUI_PAGE_FINISH

; Uninstaller pages
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

; Language
!insertmacro MUI_LANGUAGE "English"
```

---

## Sections — Main Installation

```nsis
; ──────────────────────────────────────
; Section: Main Application Files
; ──────────────────────────────────────
Section "!${APP_NAME} (required)" SEC_MAIN
  SectionIn RO  ; Required — can't be unchecked

  ; Stop running instance
  Call StopRunningInstance

  ; Set output path
  SetOutPath "$INSTDIR"

  ; Write application files
  File "${APP_EXE}"
  File /r "electron\*.*"
  File /r "resources\*.*"
  File /r "server\*.*"

  ; Write uninstaller
  WriteUninstaller "$INSTDIR\uninstall.exe"

  ; Registry: Install path
  WriteRegStr HKLM "${APP_REG_KEY}" "InstallPath" "$INSTDIR"
  WriteRegStr HKLM "${APP_REG_KEY}" "Version" "${APP_VERSION}"

  ; Registry: Add/Remove Programs entry
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP_NAME}" \
    "DisplayName" "${APP_NAME}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP_NAME}" \
    "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP_NAME}" \
    "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP_NAME}" \
    "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP_NAME}" \
    "DisplayIcon" '"$INSTDIR\${APP_EXE}"'
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP_NAME}" \
    "Publisher" "${APP_PUBLISHER}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP_NAME}" \
    "URLInfoAbout" "${APP_URL}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP_NAME}" \
    "DisplayVersion" "${APP_VERSION}"
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP_NAME}" \
    "NoModify" 1
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP_NAME}" \
    "NoRepair" 1

  ; Calculate installed size for Add/Remove Programs
  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP_NAME}" \
    "EstimatedSize" "$0"
SectionEnd
```

---

## Sections — Shortcuts

```nsis
; ──────────────────────────────────────
; Section: Desktop & Start Menu Shortcuts
; ──────────────────────────────────────
Section "Desktop Shortcut" SEC_DESKTOP
  CreateShortCut "$DESKTOP\${APP_NAME}.lnk" "$INSTDIR\${APP_EXE}" "" "$INSTDIR\${APP_EXE}" 0
SectionEnd

Section "Start Menu Shortcut" SEC_STARTMENU
  CreateDirectory "$SMPROGRAMS\${APP_NAME}"
  CreateShortCut "$SMPROGRAMS\${APP_NAME}\${APP_NAME}.lnk" "$INSTDIR\${APP_EXE}" "" "$INSTDIR\${APP_EXE}" 0
  CreateShortCut "$SMPROGRAMS\${APP_NAME}\Uninstall.lnk" "$INSTDIR\uninstall.exe" "" "$INSTDIR\uninstall.exe" 0
SectionEnd
```

---

## Sections — URL Protocol Registration

```nsis
; ──────────────────────────────────────
; Section: URL Protocol (myapp://)
; ──────────────────────────────────────
Section "URL Protocol Handler" SEC_URLPROTOCOL
  ; Register the protocol
  WriteRegStr HKCR "${APP_URL_SCHEME}" "" "URL:${APP_NAME} Protocol"
  WriteRegStr HKCR "${APP_URL_SCHEME}" "URL Protocol" ""
  WriteRegStr HKCR "${APP_URL_SCHEME}\DefaultIcon" "" '"$INSTDIR\${APP_EXE}",0'
  WriteRegStr HKCR "${APP_URL_SCHEME}\shell" "" "open"
  WriteRegStr HKCR "${APP_URL_SCHEME}\shell\open\command" "" '"$INSTDIR\${APP_EXE}" "%1"'

  ; Notify shell of the change
  System::Call 'shell32.dll::SHChangeNotify(i 0x8000000, i 0x1000, p 0, p 0)'
SectionEnd
```

---

## Sections — Auto-Start (Optional)

```nsis
; ──────────────────────────────────────
; Section: Auto-Start with Windows
; ──────────────────────────────────────
Section /o "Start with Windows" SEC_AUTOSTART
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Run" \
    "${APP_NAME}" '"$INSTDIR\${APP_EXE}" --minimized'
SectionEnd
```

---

## Section Descriptions

```nsis
; ──────────────────────────────────────
; Section descriptions (shown in component page)
; ──────────────────────────────────────
!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SEC_MAIN} "Core ${APP_NAME} application files (required)"
  !insertmacro MUI_DESCRIPTION_TEXT ${SEC_DESKTOP} "Create a desktop shortcut"
  !insertmacro MUI_DESCRIPTION_TEXT ${SEC_STARTMENU} "Create Start Menu shortcuts"
  !insertmacro MUI_DESCRIPTION_TEXT ${SEC_URLPROTOCOL} "Register ${APP_URL_SCHEME}:// URL protocol"
  !insertmacro MUI_DESCRIPTION_TEXT ${SEC_AUTOSTART} "Automatically start ${APP_NAME} when Windows starts"
!insertmacro MUI_FUNCTION_DESCRIPTION_END
```

---

## Helper Functions

```nsis
; ──────────────────────────────────────
; Function: Stop running instance
; ──────────────────────────────────────
Function StopRunningInstance
  ; Try to find and close existing instance
  FindWindow $0 "" "${APP_NAME}"
  ${If} $0 <> 0
    SendMessage $0 ${WM_CLOSE} 0 0
    ; Wait up to 5 seconds for process to exit
    ${ForEach} $1 1 50 1
      FindWindow $0 "" "${APP_NAME}"
      ${If} $0 = 0
        ${Break}
      ${EndIf}
      Sleep 100
    ${Next}
    ; Force kill if still running
    FindWindow $0 "" "${APP_NAME}"
    ${If} $0 <> 0
      nsExec::ExecToLog 'taskkill /F /IM "${APP_EXE}"'
    ${EndIf}
  ${EndIf}
FunctionEnd

; ──────────────────────────────────────
; Function: Check architecture
; ──────────────────────────────────────
Function .onInit
  ${If} ${RunningX64}
    StrCpy $INSTDIR "$PROGRAMFILES64\${APP_NAME}"
  ${Else}
    StrCpy $INSTDIR "$PROGRAMFILES32\${APP_NAME}"
    MessageBox MB_OK|MB_ICONSTOP "${APP_NAME} requires a 64-bit operating system."
    Abort
  ${EndIf}
FunctionEnd
```

---

## Uninstaller

```nsis
; ──────────────────────────────────────
; Uninstaller
; ──────────────────────────────────────
Section "Uninstall"
  ; Stop running instance
  Call un.StopRunningInstance

  ; Remove shortcuts
  Delete "$DESKTOP\${APP_NAME}.lnk"
  Delete "$SMPROGRAMS\${APP_NAME}\${APP_NAME}.lnk"
  Delete "$SMPROGRAMS\${APP_NAME}\Uninstall.lnk"
  RMDir "$SMPROGRAMS\${APP_NAME}"

  ; Remove URL protocol
  DeleteRegKey HKCR "${APP_URL_SCHEME}"

  ; Remove auto-start
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "${APP_NAME}"

  ; Remove application registry keys
  DeleteRegKey HKLM "${APP_REG_KEY}"
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP_NAME}"

  ; Remove application files
  RMDir /r "$INSTDIR\electron"
  RMDir /r "$INSTDIR\resources"
  RMDir /r "$INSTDIR\server"
  Delete "$INSTDIR\${APP_EXE}"
  Delete "$INSTDIR\uninstall.exe"

  ; Remove install directory (only if empty)
  RMDir "$INSTDIR"

  ; Notify shell
  System::Call 'shell32.dll::SHChangeNotify(i 0x8000000, i 0x1000, p 0, p 0)'
SectionEnd

Function un.StopRunningInstance
  nsExec::ExecToLog 'taskkill /F /IM "${APP_EXE}"'
  Sleep 500
FunctionEnd
```

---

## File Associations (Optional)

```nsis
; ──────────────────────────────────────
; Section: File Association (.myapp files)
; ──────────────────────────────────────
Section "File Association" SEC_FILEASSOC
  ; Register file type
  WriteRegStr HKCR ".myapp" "" "${APP_NAME}.File"
  WriteRegStr HKCR "${APP_NAME}.File" "" "${APP_NAME} Data File"
  WriteRegStr HKCR "${APP_NAME}.File\DefaultIcon" "" '"$INSTDIR\${APP_EXE}",1'
  WriteRegStr HKCR "${APP_NAME}.File\shell\open\command" "" '"$INSTDIR\${APP_EXE}" "%1"'

  System::Call 'shell32.dll::SHChangeNotify(i 0x8000000, i 0x1000, p 0, p 0)'
SectionEnd

; In uninstaller, add:
; DeleteRegKey HKCR ".myapp"
; DeleteRegKey HKCR "${APP_NAME}.File"
```

---

## Custom Branding

```nsis
; ──────────────────────────────────────
; Custom branding elements
; ──────────────────────────────────────

; Branding text at bottom of installer
BrandingText "${APP_PUBLISHER}"

; Custom page header
!define MUI_HEADER_TRANSPARENT_TEXT

; Version info in installer exe
VIAddVersionKey "Comments" "Installer for ${APP_NAME}"
VIAddVersionKey "LegalTrademarks" "${APP_NAME} is a trademark of ${APP_PUBLISHER}"

; Show installation details
ShowInstDetails show
ShowUnInstDetails show

; Install colors
InstallColors /windows
```

---

## Building the Installer

```bash
# Build from command line
makensis installer.nsi

# With verbose output (debugging)
makensis /V4 installer.nsi

# With define overrides
makensis /DAPP_VERSION=2.0.0 /DAPP_NAME=MyApp installer.nsi
```

### Build Script (automated)

```bash
#!/bin/bash
set -euo pipefail

VERSION="${1:-1.0.0}"
APP_NAME="MyApp"
DIST_DIR="dist/win"

# Verify distribution exists
test -d "$DIST_DIR" || { echo "Run build-win.sh first"; exit 1; }

# Create installer resources
mkdir -p installer/resources
# Copy icon
cp icons/myapp.ico installer/resources/icon.ico
# Create banner (164x314 pixels) and header (150x57 pixels) if available
# cp branding/installer-banner.bmp installer/resources/
# cp branding/installer-header.bmp installer/resources/

# Copy license
cp LICENSE installer/LICENSE.txt

# Build
cd installer
makensis \
  /DAPP_NAME="$APP_NAME" \
  /DAPP_VERSION="$VERSION" \
  /DAPP_PUBLISHER="My Company" \
  /DAPP_URL="https://example.com" \
  installer.nsi

# Move output
mv "${APP_NAME}-Setup-${VERSION}.exe" "../dist/"
echo "Installer created: dist/${APP_NAME}-Setup-${VERSION}.exe"
```

---

## Silent Install (for enterprise deployment)

```bash
# Install silently
MyApp-Setup-1.0.0.exe /S

# Install to custom directory
MyApp-Setup-1.0.0.exe /S /D=C:\Custom\Path

# Silent uninstall
"C:\Program Files\MyApp\uninstall.exe" /S
```

---

## Signing the Installer

```bash
# Sign with signtool (Windows SDK)
signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 \
  /a "MyApp-Setup-1.0.0.exe"

# Verify signature
signtool verify /pa "MyApp-Setup-1.0.0.exe"
```

---

## Common Issues

| Issue | Cause | Fix |
|-------|-------|-----|
| `InstallDir` has spaces | NSIS path quoting | Always use `"$INSTDIR\file"` with quotes |
| `File` can't find source | Relative path from .nsi location | Use absolute paths or build from dist dir |
| `RMDir` doesn't remove dir | Directory not empty | Use `RMDir /r` for recursive, or delete files first |
| URL protocol not working | Shell cache | Call `SHChangeNotify` after registry writes |
| UAC prompt on every launch | `RequestExecutionLevel admin` | Only use for installer; app itself should be `asInvoker` |
| Shortcuts broken after update | Target path changed | Use `InstallDirRegKey` to find existing install |
