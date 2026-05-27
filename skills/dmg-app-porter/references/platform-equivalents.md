# Platform Equivalents — macOS → Linux → Windows

Complete mapping table for converting macOS concepts to Linux and Windows equivalents.
Use this when rewriting platform-specific code during app porting.

---

## File System Paths

| Concept | macOS | Linux | Windows |
|---------|-------|-------|---------|
| User home | `/Users/<user>` | `/home/<user>` | `C:\Users\<user>` |
| App data | `~/Library/Application Support/<app>` | `~/.config/<app>` | `%APPDATA%\<app>` (`C:\Users\<user>\AppData\Roaming\<app>`) |
| App cache | `~/Library/Caches/<app>` | `~/.cache/<app>` | `%LOCALAPPDATA%\<app>\Cache` |
| App logs | `~/Library/Logs/<app>` | `~/.config/<app>/logs` | `%APPDATA%\<app>\logs` |
| Temp | `/var/folders/XX/.../T/` | `/tmp` | `%TEMP%` (`C:\Users\<user>\AppData\Local\Temp`) |
| App install | `/Applications/<app>.app` | `/opt/<app>/` or `/usr/lib/<app>/` | `C:\Program Files\<app>\` |
| User binaries | `/usr/local/bin/` | `~/bin/` or `/usr/local/bin/` | `%USERPROFILE%\bin\` or `C:\Users\<user>\AppData\Local\Microsoft\WindowsApps\` |
| Desktop | `~/Desktop` | `~/Desktop` | `C:\Users\<user>\Desktop` |
| Documents | `~/Documents` | `~/Documents` | `C:\Users\<user>\Documents` |
| Downloads | `~/Downloads` | `~/Downloads` | `C:\Users\<user>\Downloads` |
| Pictures | `~/Pictures` | `~/Pictures` | `C:\Users\<user>\Pictures` |
| Music | `~/Music` | `~/Music` | `C:\Users\<user>\Music` |
| Videos | `~/Movies` | `~/Videos` | `C:\Users\<user>\Videos` |
| App bundle | `<app>.app/Contents/` | N/A (no bundle concept) | N/A (directory in Program Files) |
| Resources | `<app>.app/Contents/Resources/` | `<installdir>/resources/` | `<installdir>\resources\` |
| Executable | `<app>.app/Contents/MacOS/<name>` | `<installdir>/<name>` | `<installdir>\<name>.exe` |
| Shared libs | `.dylib` in Frameworks/ | `.so` in `usr/lib/` | `.dll` in app dir or System32 |
| Config | `~/Library/Preferences/<app>.plist` | `~/.config/<app>/config.json` or GSettings | Registry `HKCU\Software\<app>\` |

### App Bundle Structure Mapping

```
macOS .app bundle          →  Linux install dir        →  Windows install dir
 MyApp.app/                →  /opt/myapp/              →  C:\Program Files\MyApp\
 ├── Contents/             →  ├──                      →  ├──
 │   ├── Info.plist        →  │   ├── package.json     →  │   ├── package.json
 │   ├── MacOS/            →  │   ├── bin/             →  │   ├──
 │   │   └── MyApp         →  │   │   └── myapp        →  │   │   └── MyApp.exe
 │   ├── Frameworks/       →  │   ├── lib/             →  │   ├──
 │   │   └── Electron...   →  │   │   └── *.so         →  │   │   └── *.dll
 │   └── Resources/        →  │   └── resources/       →  │   └── resources\
 │       ├── app.asar      →  │       └── app.asar     →  │       └── app.asar
 │       └── icon.icns     →  │       └── icon.png     →  │       └── icon.ico
 └── ...                   →  └── share/               →  └── ...
                               ├── applications/        →  (Registry entries)
                               │   └── myapp.desktop    →  (Start Menu shortcuts)
                               └── icons/               →  (icon in .exe or .ico)
                                   └── myapp.png         →  myapp.ico
```

---

## Inter-Process Communication (IPC)

| Mechanism | macOS | Linux | Windows |
|-----------|-------|-------|---------|
| Unix domain socket | `socket(AF_UNIX)` — `.sock` | `socket(AF_UNIX)` — `.sock` | ❌ Not supported |
| Named Pipe | N/A | N/A | `\\.\pipe\<name>` via `CreateNamedPipe` |
| D-Bus | N/A (XPC instead) | Session bus `org.freedesktop.DBus` | N/A |
| XPC | `xpc_connection_create` | N/A | N/A |
| COM | N/A | N/A | `CoCreateInstance`, `IUnknown` |
| localhost TCP | `127.0.0.1:<port>` | `127.0.0.1:<port>` | `127.0.0.1:<port>` |

### Conversion Pattern: Unix Socket → Named Pipe

```js
// macOS/Linux: Unix socket
const server = net.createServer();
server.listen('/tmp/myapp.sock');

// Windows: Named Pipe
const PIPE_PATH = '\\\\.\\pipe\\myapp';
const server = net.createServer();
server.listen(PIPE_PATH);

// Cross-platform:
const ipcPath = process.platform === 'win32'
  ? '\\\\.\\pipe\\myapp'
  : '/tmp/myapp.sock';
server.listen(ipcPath);
```

---

## Single Instance / Locking

| Mechanism | macOS | Linux | Windows |
|-----------|-------|-------|---------|
| File lock | `fcntl(F_SETLK)` | `flock(LOCK_EX|LOCK_NB)` or `fcntl` | `CreateFile` with `FILE_SHARE_NONE` + `LockFileEx` |
| Named Mutex | `pthread_mutex` (process-local) | `pthread_mutex` (process-local) | `CreateMutexW(NULL, FALSE, "Global\\MyApp")` — system-wide |
| Unix socket | Bind to `.sock` — `EADDRINUSE` = already running | Same | N/A |
| Lock file | `/tmp/<app>.pid` + `flock()` | `/tmp/<app>.lock` + `flock()` | Named Mutex preferred |

### Conversion Pattern

```js
// macOS/Linux: flock-based
const fs = require('fs');
const lockFd = fs.openSync('/tmp/myapp.lock', 'w');
try {
  fs.flockSync(lockFd, 'exnb'); // exclusive, non-blocking
} catch (e) { process.exit(0); } // already running

// Windows: Named Mutex
const mutex = new Uint8Array(0);
// In Rust launcher:
// CreateMutexW(None, FALSE, "Global\\MyApp-SingleInstance");
// if GetLastError() == ERROR_ALREADY_EXISTS { return; }

// Electron (cross-platform):
const gotLock = app.requestSingleInstanceLock();
if (!gotLock) app.quit();
```

---

## Process Supervision & Lifecycle

| Concept | macOS | Linux | Windows |
|---------|-------|-------|---------|
| Init system | `launchd` | `systemd` / `init` | Windows Service Control Manager |
| User service | LaunchAgent `~/Library/LaunchAgents/` | systemd user unit `~/.config/systemd/user/` | Task Scheduler |
| System service | LaunchDaemon `/Library/LaunchDaemons/` | systemd system unit `/etc/systemd/system/` | Windows Service |
| Process death signal | `PR_SET_PDEATHSIG` (inherited) | `PR_SET_PDEATHSIG` (inherited) | Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` |
| Watchdog | `launchd` KeepAlive | `systemd` Restart=on-failure | Service recovery options |
| Cgroups | N/A | `systemd` slices/scope | Job Objects (limited) |

### Conversion: Process Death Signal → Job Object

```rust
// macOS/Linux: child dies when parent dies
prctl(PR_SET_PDEATHSIG, SIGTERM);

// Windows: Job Object kills children when parent dies
use windows::Win32::System::JobObjects::*;
let job = unsafe { CreateJobObjectW(None, None)? };
let info = JOBOBJECT_BASIC_LIMIT_INFORMATION {
    LimitFlags: JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    ..Default::default()
};
unsafe { SetInformationJobObject(job, JobObjectBasicLimitInformation, &info as *const _ as *const _, std::mem::size_of::<JOBOBJECT_BASIC_LIMIT_INFORMATION>() as u32)?; }
// Assign child process to job
unsafe { AssignProcessToJobObject(&job, hprocess)?; }
// When parent exits, handle closes, job kills all assigned processes
```

---

## Auto-Start / Login Items

| Mechanism | macOS | Linux | Windows |
|-----------|-------|-------|---------|
| User auto-start | LaunchAgent plist in `~/Library/LaunchAgents/` | systemd user unit `~/.config/systemd/user/<app>.service` | Registry `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` |
| System auto-start | LaunchDaemon plist | systemd system unit | Registry `HKLM\Software\Microsoft\Windows\CurrentVersion\Run` |
| Login item | System Preferences → Users → Login Items | `X-GNOME-Autostart-enabled=true` in `.desktop` | Startup folder `shell:startup` |

### LaunchAgent plist → systemd user unit → Registry Run

```xml
<!-- macOS: ~/Library/LaunchAgents/com.example.myapp.plist -->
<dict>
  <key>Label</key><string>com.example.myapp</string>
  <key>ProgramArguments</key><array><string>/Applications/MyApp.app/Contents/MacOS/MyApp</string></array>
  <key>RunAtLoad</key><true/>
</dict>
```

```ini
# Linux: ~/.config/systemd/user/myapp.service
[Unit]
Description=MyApp
After=graphical-session.target

[Service]
Type=simple
ExecStart=/opt/myapp/myapp
Restart=on-failure

[Install]
WantedBy=default.target
```

```reg
; Windows: Registry
[HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run]
"MyApp"="C:\\Program Files\\MyApp\\MyApp.exe"
```

---

## URL Scheme Registration

| Mechanism | macOS | Linux | Windows |
|-----------|-------|-------|---------|
| Register scheme | `LSSupportsOpeningDocumentsInPlace` + `CFBundleURLSchemes` in Info.plist | `MimeType=x-scheme-handler/<scheme>` in `.desktop` file | Registry `HKCR\<scheme>` |
| Open URL | `open <url>` | `xdg-open <url>` | `start <url>` |
| Verify | `lsregister -dump` | `xdg-mime query default x-scheme-handler/<scheme>` | `cmd /c assoc <scheme>` |

### Conversion

```xml
<!-- macOS: Info.plist -->
<key>CFBundleURLTypes</key>
<array>
  <dict>
    <key>CFBundleURLSchemes</key>
    <array><string>myapp</string></array>
  </dict>
</array>
```

```ini
# Linux: myapp.desktop
[Desktop Entry]
MimeType=x-scheme-handler/myapp;
```
```bash
xdg-mime default myapp.desktop x-scheme-handler/myapp
update-desktop-database ~/.local/share/applications/
```

```reg
; Windows: Registry entries
[HKEY_CLASSES_ROOT\myapp]
@="URL:MyApp Protocol"
"URL Protocol"=""

[HKEY_CLASSES_ROOT\myapp\shell\open\command]
@="\"C:\\Program Files\\MyApp\\MyApp.exe\" \"%1\""
```

---

## Sandboxing & Security

| Concept | macOS | Linux | Windows |
|---------|-------|-------|---------|
| App sandbox | App Sandbox (entitlements) | Flatpak sandbox / Snap | AppContainer (UWP) |
| File access control | App Sandbox `com.apple.security.files.user-selected.*` | Flatpak `--filesystem=` portals | Integrity levels + UAC |
| Network restriction | App Sandbox `com.apple.security.network.*` | Flatpak `--share=network` | Windows Firewall rules |
| IPC restriction | App Sandbox `com.apple.security.temporary-exception` | Flatpak `--talk-name=` | AppContainer capabilities |
| Hardening | Hardened Runtime + Library Validation | SELinux/AppArmor | DEP + ASLR + CFG |
| Code signing | `codesign` (Developer ID) | GPG signature | Authenticode (`signtool`) |

---

## Credential / Secret Storage

| Mechanism | macOS | Linux | Windows |
|-----------|-------|-------|---------|
| Key store | Keychain Access (Security.framework) | libsecret / gnome-keyring / KDE Wallet | Windows Credential Manager |
| Electron API | `safeStorage` (uses Keychain) | `safeStorage` (uses libsecret) | `safeStorage` (uses DPAPI) |
| CLI access | `security find-generic-password` | `secret-tool lookup` | `cmdkey /list` |
| Node.js lib | `keytar` | `keytar` (requires libsecret-dev) | `keytar` |

### Prerequisites on Linux
```bash
sudo apt install libsecret-1-0 libsecret-1-dev
# keytar will fail silently without these
```

---

## Notifications

| Mechanism | macOS | Linux | Windows |
|-----------|-------|-------|---------|
| System API | NSUserNotificationCenter / UNUserNotificationCenter | libnotify / D-Bus Notification spec | Windows Toast (WinRT) |
| Electron API | `new Notification()` | `new Notification()` | `new Notification()` |
| Action buttons | 1 custom button | ❌ None | Up to 5 buttons |
| Reply field | ✅ | ❌ | ✅ |
| Sound | Default system sound | Varies | Default system sound |
| Badge | `app.badgeCount` | N/A (some docks support) | Taskbar overlay icon |
| CLI | `osascript -e 'display notification'` | `notify-send "title" "body"` | PowerShell `New-BurntToastNotification` |

---

## File Dialogs

| Mechanism | macOS | Linux | Windows |
|-----------|-------|-------|---------|
| System API | NSOpenPanel / NSSavePanel | GTK FileChooserDialog | IFileDialog / GetOpenFileName |
| Electron API | `dialog.showOpenDialog()` | `dialog.showOpenDialog()` | `dialog.showOpenDialog()` |
| File filters | UTI + extensions | Extensions only | Extensions only |
| Directory picker | `properties: ['openDirectory']` | Same | Same |
| Multiple files | `properties: ['multiSelections']` | Same | Same |
| Package browsing | Can browse `.app` as directory | N/A | N/A |

---

## Menu System

| Concept | macOS | Linux | Windows |
|---------|-------|-------|---------|
| System API | NSMenu | GTK MenuBar / D-Bus MenuModel | Win32 HMENU / IContextMenu |
| App menu | Global menu bar (always visible) | In-window or global (Unity) | In-window only |
| Context menu | NSMenu popUp | GTK Menu popup | TrackPopupMenu |
| Menu shortcuts | `Cmd+Shift+A` | `Ctrl+Shift+A` | `Ctrl+Shift+A` |
| Electron | `CmdOrCtrl` accelerator | `CmdOrCtrl` → `Ctrl` | `CmdOrCtrl` → `Ctrl` |

---

## Dock / Taskbar

| Concept | macOS | Linux | Windows |
|---------|-------|-------|---------|
| App representation | Dock tile | Launcher `.desktop` + panel pin | Taskbar button |
| Badge | `app.dock.setBadge('5')` | N/A (some docks via libunity) | Overlay icon via `window.setOverlayIcon()` |
| Bounce | `app.dock.bounce('critical')` | `window.flashFrame(true)` | `window.flashFrame(true)` (taskbar flash) |
| Jump list | N/A | N/A | `app.setUserTasks([...])` |
| Progress bar | N/A | N/A (Unity launcher only) | `window.setProgressBar(0.7)` |

---

## Environment Variables

| Concept | macOS | Linux | Windows |
|---------|-------|-------|---------|
| Login shell profile | `~/.bash_profile` / `~/.zprofile` | `~/.profile` / `~/.bashrc` | Registry `HKCU\Environment` |
| System env | `/etc/profile` | `/etc/environment` | Registry `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment` |
| GUI env | `launchctl setenv` | `/etc/environment` + session manager | System Properties → Environment Variables |
| PATH separator | `:` | `:` | `;` |
| Home var | `$HOME` | `$HOME` | `%USERPROFILE%` or `%HOMEDRIVE%%HOMEPATH%` |
| App data var | N/A | `$XDG_CONFIG_HOME` (default `~/.config`) | `%APPDATA%` |
| Temp var | `$TMPDIR` | `$TMPDIR` or `/tmp` | `%TEMP%` or `%TMP%` |

---

## Code Signing

| Concept | macOS | Linux | Windows |
|---------|-------|-------|---------|
| Tool | `codesign` | GPG / `gpg --sign` | `signtool` (Windows SDK) |
| Certificate type | Developer ID Certificate | GPG key pair | Authenticode certificate (EV or Standard) |
| Verification | `codesign --verify` | `gpg --verify` | `signtool verify /pa` |
| Store | Apple Developer Portal | keys.openpgp.org | DigiCert / Sectigo / GlobalSign |
| Cost | $99/year (Apple Developer) | Free | $200-500/year (Standard) / $400+/year (EV) |
| Timestamp | Apple TSA | N/A (detached sigs) | DigiCert/Sectigo TSA |
| Runtime | Hardened Runtime | N/A | N/A |

---

## Notarization / Trust

| Concept | macOS | Linux | Windows |
|---------|-------|-------|---------|
| Notarization | Apple Notary Service (required for distribution) | Reproducible builds + GPG sigs | SmartScreen reputation |
| Rejection reason | Hardened Runtime violation, private API | N/A | N/A |
| Bypass | `xattr -cr` (user removes quarantine) | N/A | EV cert → immediate SmartScreen trust |
| Timeline | Minutes to hours | N/A | Builds over time (Standard cert) or immediate (EV) |
| Alternative | Ad-hoc sign (`codesign -s -`) | AppImage GPG sig | MSIX packaging → Microsoft Store |

---

## Process Signals

| Signal | macOS | Linux | Windows |
|--------|-------|-------|---------|
| SIGTERM | Graceful termination | Same | Not supported (use `WM_CLOSE` or `GenerateConsoleCtrlEvent`) |
| SIGKILL | Forced termination | Same | `TerminateProcess` |
| SIGINT | Ctrl+C in terminal | Same | `CTRL_C_EVENT` via `GenerateConsoleCtrlEvent` |
| SIGHUP | Terminal closed | Same | Not supported |
| SIGUSR1/2 | User-defined | Same | Not supported |

### Conversion: Signal-based shutdown → Windows

```js
// macOS/Linux: process.on('SIGTERM', gracefulShutdown)
// Windows: Listen for 'beforeunload' in renderer OR use fkill/npx fkill

// Cross-platform shutdown in Electron:
app.on('before-quit', () => { /* cleanup */ });

// Rust launcher: use Job Object for automatic child cleanup
// OR: send WM_CLOSE to main window
```

---

## Quick Reference: File Extensions

| macOS | Linux | Windows |
|-------|-------|---------|
| `.app` (bundle) | `.AppImage` or directory | `.exe` |
| `.dmg` (disk image) | `.deb` / `.rpm` / `.AppImage` | `.msi` / `.exe` (NSIS/Inno) |
| `.dylib` (shared lib) | `.so` | `.dll` |
| `.icns` (icon) | `.png` / `.svg` | `.ico` |
| `.plist` (config) | `.json` / `.ini` / `.conf` | Registry / `.json` |
| `.pkg` (installer) | `.deb` / `.rpm` | `.msi` |
