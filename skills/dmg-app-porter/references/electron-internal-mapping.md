# Electron Internal API Mapping — macOS / Linux / Windows

Complete reference for Electron APIs that behave differently across platforms.
Use this when patching ASAR archives for cross-platform conversion.

---

## BrowserWindow

### titleBarStyle

| macOS | Linux | Windows |
|-------|-------|---------|
| `'hiddenInset'` — hides title bar, shows traffic lights | Not supported → falls back to `'hidden'` | Not supported → must use `frame: true` |

**Patching Strategy:**
```js
// BEFORE (macOS-only)
new BrowserWindow({ titleBarStyle: 'hiddenInset', trafficLightPosition: { x: 10, y: 10 } })

// AFTER (cross-platform)
const opts = {};
if (process.platform === 'darwin') {
  opts.titleBarStyle = 'hiddenInset';
  opts.trafficLightPosition = { x: 10, y: 10 };
} else if (process.platform === 'win32') {
  opts.frame = true;  // or use custom titlebar with frame:false + -webkit-app-region: drag
} else {
  opts.titleBarStyle = 'hidden';
}
new BrowserWindow(opts)
```

**Key differences:**
- macOS: Traffic light buttons (close/minimize/zoom) provided by OS when `titleBarStyle: 'hiddenInset'`
- Linux: No traffic lights; `titleBarStyle: 'hidden'` hides the titlebar but you must provide your own window controls
- Windows: `titleBarStyle` is ignored entirely; use `frame: false` with CSS `-webkit-app-region: drag` for custom titlebars

### Window Buttons / Controls

| Platform | Close | Minimize | Maximize | Behavior |
|----------|-------|----------|----------|----------|
| macOS | Red traffic light | Yellow | Green | Zoom toggles fullscreen |
| Linux | X button | - | □ | Depends on WM (GNOME/KDE/XFCE) |
| Windows | X | - | □ | Maximize/restore toggle |

### Frameless Windows

```js
// Cross-platform frameless window
new BrowserWindow({
  frame: false,
  titleBarStyle: process.platform === 'darwin' ? 'hiddenInset' : undefined,
  // On Windows, you MUST implement your own window controls in HTML
  // On Linux, same as Windows
})
```

CSS for custom drag region:
```css
.titlebar { -webkit-app-region: drag; }
.titlebar button { -webkit-app-region: no-drag; }
```

---

## app.getPath()

| Key | macOS | Linux | Windows |
|-----|-------|-------|---------|
| `home` | `/Users/<username>` | `/home/<username>` | `C:\Users\<username>` |
| `appData` | `/Users/<username>/Library/Application Support` | `/home/<username>/.config` | `C:\Users\<username>\AppData\Roaming` |
| `userData` | `~/Library/Application Support/<app>` | `~/.config/<app>` | `%APPDATA%\<app>` |
| `temp` | `/var/folders/XX/...` | `/tmp` | `%TEMP%` (usually `C:\Users\...\AppData\Local\Temp`) |
| `exe` | `/Applications/<app>.app/Contents/MacOS/<app>` | `/opt/<app>/<app>` or AppDir path | `C:\Program Files\<app>\<app>.exe` |
| `desktop` | `~/Desktop` | `~/Desktop` | `C:\Users\<username>\Desktop` |
| `documents` | `~/Documents` | `~/Documents` | `C:\Users\<username>\Documents` |
| `downloads` | `~/Downloads` | `~/Downloads` | `C:\Users\<username>\Downloads` |
| `music` | `~/Music` | `~/Music` | `C:\Users\<username>\Music` |
| `pictures` | `~/Pictures` | `~/Pictures` | `C:\Users\<username>\Pictures` |
| `videos` | `~/Movies` | `~/Videos` | `C:\Users\<username>\Videos` |
| `logs` | `~/Library/Logs/<app>` | `~/.config/<app>/logs` | `%APPDATA%\<app>\logs` |
| `sessionData` | `~/Library/Application Support/<app>/Session Storage` | `~/.config/<app>/Session Storage` | `%APPDATA%\<app>\Session Storage` |

**Patching Strategy — Replace hardcoded macOS paths:**
```js
// BEFORE
const dataDir = path.join(os.homedir(), 'Library', 'Application Support', 'MyApp');

// AFTER
const dataDir = app.getPath('userData');  // Electron handles platform differences
// OR for non-Electron contexts:
const dataDir = process.platform === 'darwin'
  ? path.join(os.homedir(), 'Library', 'Application Support', 'MyApp')
  : process.platform === 'win32'
    ? path.join(process.env.APPDATA || os.homedir(), 'MyApp')
    : path.join(os.homedir(), '.config', 'MyApp');
```

---

## app.requestSingleInstanceLock()

### Implementation per platform

| Platform | Mechanism | API |
|----------|-----------|-----|
| macOS | `NSApplication` activation policy | `app.makeSingleInstance()` (deprecated) → `app.requestSingleInstanceLock()` |
| Linux | Unix socket lock file `/tmp/<app>.lock` + `flock()` | Same Electron API |
| Windows | Named Mutex `Global\<AppName>` | Same Electron API, internally uses `CreateMutexW` |

**Patching — When source uses raw Unix socket:**
```js
// BEFORE (macOS/Linux-specific)
const net = require('net');
const server = net.createServer();
server.listen('/tmp/myapp-single-instance.sock', () => { /* first instance */ });
server.on('error', () => { app.quit(); /* already running */ });

// AFTER (cross-platform)
const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on('second-instance', (event, argv, cwd) => {
    // Focus existing window
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.focus();
    }
  });
  // Continue app initialization
}
```

**Important:** On Windows, `requestSingleInstanceLock` uses a Named Mutex with the app's `app.name` (from package.json name field). If running from different paths, ensure `app.name` is consistent.

---

## Tray

### Icon Format Requirements

| Platform | Format | Size | Notes |
|----------|--------|------|-------|
| macOS | `.png` or `.icns` | 16x16, 32x32 (Retina) | Template icons for dark/light menu bar |
| Linux | `.png` | 16x16, 22x22, 24x24 | Uses GTK status icon or AppIndicator |
| Windows | `.ico` preferred, `.png` works | 16x16 | `.ico` provides multi-resolution |

**Patching Strategy:**
```js
// BEFORE (macOS-specific)
const trayIcon = nativeImage.createFromPath(path.join(__dirname, 'icon-tray.png'));

// AFTER (cross-platform)
let trayIconPath;
if (process.platform === 'win32') {
  trayIconPath = path.join(__dirname, 'icon-tray.ico');
} else if (process.platform === 'darwin') {
  trayIconPath = path.join(__dirname, 'icon-trayTemplate.png'); // template for dark/light
} else {
  trayIconPath = path.join(__dirname, 'icon-tray.png');
}
const trayIcon = nativeImage.createFromPath(trayIconPath);
```

### Tooltip / Balloon

| Platform | API | Behavior |
|----------|-----|----------|
| macOS | `tray.setToolTip(text)` | Shows on hover in menu bar |
| Linux | `tray.setToolTip(text)` | Shows on hover in system tray |
| Windows | `tray.setToolTip(text)` + `tray.displayBalloon({title, content, icon})` | Balloon = Windows notification popup |

### Context Menu

| Platform | Behavior |
|----------|----------|
| macOS | Left-click shows menu, right-click shows menu |
| Linux | Left-click shows menu or activates app, right-click shows menu |
| Windows | Right-click shows menu, left-click should activate app |

```js
tray.on('click', () => {
  if (process.platform !== 'darwin') mainWindow.show();
});
```

---

## autoUpdater

### Feed URL & Mechanism

| Platform | Module | Feed Format | Default Channel |
|----------|--------|-------------|----------------|
| macOS | `electron-updater` (Squirrel.Mac) | JSON: `{url: "https://.../latest-mac.yml"}` | stable |
| Linux | `electron-updater` (AppImage) | JSON: `{url: "https://.../latest-linux.yml"}` | stable |
| Windows | `electron-updater` (Squirrel.Windows) | JSON: `{url: "https://.../latest.yml"}` | stable |

**Patching — Switch update feed per platform:**
```js
// BEFORE (macOS only)
autoUpdater.setFeedURL({ url: 'https://updates.example.com/darwin' });

// AFTER (cross-platform)
const feedURL = process.platform === 'darwin'
  ? 'https://updates.example.com/darwin'
  : process.platform === 'win32'
    ? 'https://updates.example.com/win32'
    : 'https://updates.example.com/linux';
autoUpdater.setFeedURL({ url: feedURL });
```

**Key differences:**
- macOS: Downloads `.dmg`, mounts, copies `.app` to `/Applications`
- Windows: Downloads `.nupkg` + `RELEASES` file, Squirrel handles install/restart
- Linux (AppImage): Downloads new `.AppImage`, replaces current file

**Alternative — electron-updater (recommended):**
```js
const { autoUpdater } = require('electron-updater');
autoUpdater.autoDownload = false;
autoUpdater.allowPrerelease = false;
// Uses `latest.yml` (win), `latest-mac.yml` (mac), `latest-linux.yml` (linux)
```

---

## screen.getAllDisplays()

### DPI Awareness

| Platform | Default | Manifest Setting | Behavior |
|----------|---------|------------------|----------|
| macOS | Per-monitor DPI | N/A (always aware) | Retina: `scaleFactor=2` |
| Linux | Varies by X11/Wayland | N/A | X11: per-monitor DPI; Wayland: fractional scaling |
| Windows | DPI-unaware by default | `<dpiAware>true/pm</dpiAware>` in manifest | Per-Monitor DPI v2 (Windows 10 1703+) |

**Patching — Handle DPI differences:**
```js
const primaryDisplay = screen.getPrimaryDisplay();
const scaleFactor = primaryDisplay.scaleFactor;

// Windows: ensure DPI awareness in main process
if (process.platform === 'win32') {
  app.commandLine.appendSwitch('high-dpi-support', '1');
  app.commandLine.appendSwitch('force-device-scale-factor', '1');
}
```

---

## dialog

### File Filters

| Platform | Filter Format | Notes |
|----------|--------------|-------|
| macOS | `{ name: 'Images', extensions: ['jpg', 'png'] }` | UTI-based fallback |
| Linux | Same as macOS | MIME-based fallback |
| Windows | Same format, but extensions are case-insensitive | No UTI support |

**Patching — Add platform-specific extensions:**
```js
const filters = [
  { name: 'Documents', extensions: ['pdf', 'doc', 'docx'] },
];
// macOS can also filter by UTI:
if (process.platform === 'darwin') {
  filters.push({ name: 'All Supported', extensions: ['pdf', 'doc', 'docx', 'txt'] });
}
```

---

## shell

### openPath / openExternal

| Platform | `openPath` | `openExternal` |
|----------|-----------|----------------|
| macOS | `open` (Launch Services) | `open` |
| Linux | `xdg-open` | `xdg-open` |
| Windows | `start ""` (ShellExecute) | `start ""` |

**Patching:**
```js
// BEFORE (macOS-specific)
const { exec } = require('child_process');
exec(`open "${filePath}"`);

// AFTER (use Electron API)
shell.openPath(filePath);    // Opens file with default app
shell.openExternal(url);     // Opens URL in default browser
```

---

## Notification

| Feature | macOS | Linux | Windows |
|---------|-------|-------|---------|
| Basic notification | ✅ | ✅ (libnotify) | ✅ (Toast) |
| Action buttons | ✅ (up to 1 custom) | ❌ | ✅ (up to 5) |
| Reply field | ✅ | ❌ | ✅ |
| Sound | ✅ (default) | Varies | ✅ (default) |
| Image | ✅ (avatar) | ✅ | ✅ (hero image) |
| Progress bar | ❌ | ❌ | ✅ |

**Patching:**
```js
const notify = new Notification({
  title: 'Update Ready',
  body: 'Click to restart',
  // macOS only: replyPlaceholder
  ...(process.platform === 'darwin' ? { replyPlaceholder: 'Type reply...' } : {}),
  // Windows only: progressPercentage
  ...(process.platform === 'win32' ? { progressPercentage: 100 } : {}),
});
```

---

## globalShortcut

| Platform | Register | Notes |
|----------|----------|-------|
| macOS | `globalShortcut.register('CmdOrCtrl+Shift+A', cb)` | System-wide, overrides app shortcuts |
| Linux | Same API | X11 only; Wayland may not support global shortcuts |
| Windows | Same API | Uses Win32 `RegisterHotKey` |

**Key Issue:** On Wayland (modern Linux), global shortcuts may not work. Use D-Bus activation or portal-based shortcuts instead.

---

## powerMonitor

| Event | macOS | Linux | Windows |
|-------|-------|-------|---------|
| `suspend` | ✅ (IOPM) | ✅ (UPower/logind) | ✅ (WM_POWERBROADCAST) |
| `resume` | ✅ | ✅ | ✅ |
| `on-ac` / `on-battery` | ✅ | ✅ (UPower) | ✅ (GetSystemPowerStatus) |
| `lock-screen` | ✅ | ❌ | ✅ (WTS_SESSION_LOCK) |

**Patching:**
```js
powerMonitor.on('suspend', () => { /* pause operations */ });
powerMonitor.on('resume', () => { /* resume operations */ });
// lock-screen not available on Linux, guard it:
if (process.platform !== 'linux') {
  powerMonitor.on('lock-screen', () => { /* secure state */ });
}
```

---

## net (Proxy Configuration)

| Platform | System Proxy Source | Electron Behavior |
|----------|--------------------|--------------------|
| macOS | System Preferences → Network → Proxies | Reads via `CFProxySupport` |
| Linux | `$http_proxy`, `$https_proxy`, `/etc/environment`, GNOME/KDE settings | Reads env vars; pac-agent for PAC |
| Windows | Internet Options → Connections → LAN settings | Reads via WinHTTP/WinINet |

**Patching — Set proxy explicitly:**
```js
const { net } = require('electron');
// On Linux, system proxy may not be auto-detected
if (process.platform === 'linux') {
  session.defaultSession.setProxy({
    proxyRules: process.env.https_proxy || '',
    pacScript: process.env.pac_url || '',
  });
}
```

---

## Menu

### Application Menu

| Platform | Behavior | Key Difference |
|----------|----------|----------------|
| macOS | Menu bar is ALWAYS visible at top of screen | Global menu, shared across windows |
| Linux | Menu bar in window (GTK) or global (Unity/KDE) | Varies by desktop environment |
| Windows | Menu bar in window (Win32 HMENU) | Per-window menu only |

**Patching — Remove macOS-specific menu items:**
```js
const template = [
  ...(process.platform === 'darwin' ? [{ role: 'appMenu' }] : []),
  { role: 'fileMenu' },
  { role: 'editMenu' },
  // ... rest of menus
];
```

---

## Clipboard

| Platform | Implementation | Key Difference |
|----------|---------------|----------------|
| macOS | NSPasteboard | Supports `NSFilenamesPboardType` for file lists |
| Linux | X11 CLIPBOARD selection | Uses GTK clipboard |
| Windows | Win32 Clipboard | Supports `CF_HDROP` for file lists |

```js
// Cross-platform: read file paths from clipboard
const clipboard = require('electron').clipboard;
if (process.platform === 'darwin') {
  // macOS: uses NSFilenamesPboardType
  const files = clipboard.read('public.file-url');
} else if (process.platform === 'win32') {
  // Windows: uses CF_HDROP
  const files = clipboard.readBuffer('FileGroupDescriptorW');
}
```

---

## Summary: Critical Patch Points

When converting a macOS Electron app, check for these in order of severity:

1. **`titleBarStyle: 'hiddenInset'`** — Crashes or no window controls on Windows/Linux
2. **Hardcoded macOS paths** — `~/Library/`, `/Applications/`, `/Users/` — Data won't persist
3. **Unix socket single-instance** — Fails silently on Windows
4. **Missing `.ico` tray icon** — Tray appears broken on Windows
5. **Squirrel.Mac autoUpdater** — Won't update on Windows/Linux
6. **`beforeunload` quit prevention** — Blocks Windows shutdown
7. **Missing `process.platform` guards** — Runtime errors on non-macOS
