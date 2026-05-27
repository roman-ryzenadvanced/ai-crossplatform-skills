# ASAR Patching Guide — Electron App Cross-Platform Conversion

Complete guide to extracting, patching, and repacking Electron ASAR archives
for macOS → Windows and macOS → Linux conversion.

---

## Overview

When converting a macOS Electron app to Windows/Linux, the app logic lives in
`app.asar` (an archive format similar to tar). We extract it, apply 7 categories
of patches, then repack it for the target platform.

---

## Step 1: Extract ASAR

```bash
# Install asar tool globally
npm install -g @electron/asar

# Extract
npx asar extract app.asar app_unpacked/

# List contents (verify structure)
npx asar list app.asar | head -50

# Get file count
npx asar list app.asar | wc -l
```

### Expected Structure
```
app_unpacked/
├── package.json          # App metadata, main entry point
├── main.js               # Or index.js — Electron main process
├── src/
│   ├── main/
│   │   ├── window.js     # BrowserWindow creation
│   │   ├── tray.js       # Tray icon setup
│   │   ├── updater.js    # Auto-updater config
│   │   └── ipc.js        # IPC handlers
│   └── renderer/
│       ├── index.html
│       └── ...
├── node_modules/
│   └── ...
└── resources/
    └── icon.png
```

### If app.asar.unpacked Exists
```bash
# This directory contains native .node modules that can't be inside asar
# These must be recompiled for the target platform
ls app.asar.unpacked/
# e.g., node_modules/sharp/build/Release/sharp-linux-x64.node
# These need native recompilation — check each module's prebuilt support
```

---

## Step 2: Analyze & Identify Patch Points

```bash
# Find macOS-specific code patterns
cd app_unpacked/

# Category 1: Window management
rg 'titleBarStyle|hiddenInset|trafficLight|titleBarOverlay' --type js -l

# Category 2: Paths
rg "Library/Application Support|/Applications/|/Users/|~/Library" --type js -l

# Category 3: Single instance
rg '\.sock|net\.connect|net\.createServer.*listen' --type js -l

# Category 4: Tray
rg 'new Tray|tray\.set|trayIcon|\.icns' --type js -l

# Category 5: Auto-updater
rg 'autoUpdater|squirrel|setFeedURL|darwin-updates' --type js -l

# Category 6: Desktop integration
rg 'CFBundleIdentifier|cfbundleid|com\.apple\.' --type js -l

# Category 7: Quit guard
rg 'beforeunload.*preventDefault|onbeforeunload' --type js -l
```

---

## Step 3: Apply 7-Category Patches

### Category 1: Window Management

**Problem:** `titleBarStyle: 'hiddenInset'` is macOS-only. Windows/Linux need `frame: true` or custom titlebar.

**Search Pattern:**
```regex
titleBarStyle\s*[:=]\s*['"]hiddenInset['"]
```

**Patch (Windows):**
```js
// BEFORE
new BrowserWindow({
  titleBarStyle: 'hiddenInset',
  trafficLightPosition: { x: 10, y: 10 },
  width: 1200,
  height: 800
})

// AFTER
const windowOpts = {
  width: 1200,
  height: 800,
  ...(process.platform === 'darwin'
    ? { titleBarStyle: 'hiddenInset', trafficLightPosition: { x: 10, y: 10 } }
    : process.platform === 'win32'
      ? { frame: true }  // or { frame: false, titleBarOverlay: { height: 32 } }
      : { titleBarStyle: 'hidden' })  // Linux: hidden titlebar
};
new BrowserWindow(windowOpts)
```

**Sed command for quick patch:**
```bash
# Replace titleBarStyle: 'hiddenInset' with platform check
find app_unpacked -name '*.js' -exec sed -i \
  "s/titleBarStyle\s*[:=]\s*['\"]hiddenInset['\"]/titleBarStyle: process.platform === 'darwin' ? 'hiddenInset' : undefined/g" {} +
```

**Also check for:**
```regex
titleBarOverlay|trafficLightPosition
```
These properties are macOS-only and will be ignored on other platforms, but `titleBarStyle: 'hiddenInset'` can cause rendering issues.

---

### Category 2: Path Translation

**Problem:** Hardcoded macOS paths like `~/Library/Application Support` don't exist on Windows/Linux.

**Search Pattern:**
```regex
(?:~/Library|/Users/|/Applications/|Library/Application Support)
```

**Patch:**
```js
// BEFORE
const configDir = path.join(os.homedir(), 'Library', 'Application Support', 'MyApp');
const logDir = path.join(os.homedir(), 'Library', 'Logs', 'MyApp');

// AFTER
const configDir = app.getPath('userData');
const logDir = app.getPath('logs');
```

**For non-Electron contexts:**
```js
function getAppDataDir(appName) {
  switch (process.platform) {
    case 'darwin':
      return path.join(os.homedir(), 'Library', 'Application Support', appName);
    case 'win32':
      return path.join(process.env.APPDATA || os.homedir(), appName);
    default: // linux
      return path.join(os.homedir(), '.config', appName);
  }
}
```

**Sed commands:**
```bash
# Replace ~/Library/Application Support/MyApp with electron API
find app_unpacked -name '*.js' -exec sed -i \
  "s|path\.join(os\.homedir(),\s*['\"]Library['\"],\s*['\"]Application Support['\"],\s*['\"]MyApp['\"])|app.getPath('userData')|g" {} +

# Replace /Applications/ references
find app_unpacked -name '*.js' -exec sed -i \
  "s|/Applications/MyApp\.app/Contents/MacOS/MyApp|process.execPath|g" {} +
```

**Important environment variable mappings:**
```js
// macOS → Windows → Linux
process.env.HOME           → process.env.USERPROFILE  → process.env.HOME
(process.env.HOME exists)  → process.env.APPDATA      → process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config')
                           → process.env.LOCALAPPDATA  → process.env.XDG_CACHE_HOME || path.join(os.homedir(), '.cache')
                           → process.env.TEMP          → '/tmp'
```

---

### Category 3: Single Instance

**Problem:** macOS apps often use Unix domain sockets for single-instance locking. Windows doesn't support Unix sockets.

**Search Pattern:**
```regex
\.sock['"\)]|net\.connect\(|net\.createServer.*listen\(|flock|lockfile
```

**Patch:**
```js
// BEFORE (Unix socket approach)
const net = require('net');
const SOCKET_PATH = '/tmp/myapp-instance.sock';
const server = net.createServer();
try {
  server.listen(SOCKET_PATH);
  server.on('error', (e) => {
    if (e.code === 'EADDRINUSE') {
      // Already running — connect to existing instance
      const client = net.connect(SOCKET_PATH, () => {
        client.write(JSON.stringify({ type: 'focus' }));
        client.end();
        process.exit(0);
      });
    }
  });
} catch (e) { process.exit(0); }

// AFTER (Electron cross-platform API)
const gotTheLock = app.requestSingleInstanceLock();
if (!gotTheLock) {
  app.quit();
} else {
  app.on('second-instance', (event, commandLine, workingDirectory) => {
    // Someone tried to run a second instance, focus our window
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.show();
      mainWindow.focus();
    }
  });
  // Continue app initialization...
}
```

**If using a custom Rust launcher for Windows:**
The launcher handles single-instance via `CreateMutexW`:
```rust
use windows::Win32::Foundation::*;
use windows::Win32::System::Threading::*;

unsafe {
    let mutex_name = w!("Global\\MyApp-SingleInstance");
    let mutex = CreateMutexW(None, FALSE, Some(mutex_name))?;
    if GetLastError() == ERROR_ALREADY_EXISTS.0 {
        // Already running, send focus signal and exit
        return Ok(());
    }
}
```

---

### Category 4: Tray Icon

**Problem:** macOS uses `.icns`/`.png`, Windows requires `.ico`, Linux uses `.png`.

**Search Pattern:**
```regex
new Tray\(|tray\.setImage|trayIcon|\.icns|icon-tray
```

**Patch:**
```js
// BEFORE
const trayIcon = nativeImage.createFromPath(path.join(__dirname, 'assets', 'icon-tray.png'));
const tray = new Tray(trayIcon);

// AFTER
function getTrayIconPath() {
  const iconDir = path.join(__dirname, 'assets');
  switch (process.platform) {
    case 'win32':
      return path.join(iconDir, 'icon-tray.ico');
    case 'darwin':
      return path.join(iconDir, 'icon-trayTemplate.png'); // Template for auto dark/light
    default:
      return path.join(iconDir, 'icon-tray.png');
  }
}
const trayIcon = nativeImage.createFromPath(getTrayIconPath());
const tray = new Tray(trayIcon);
```

**Icon preparation commands:**
```bash
# Convert .icns to .ico (requires ImageMagick + icns tool)
icns2png -x icon.icns -o icons/
magick icon_16x16.png icon_32x32.png icon_48x48.png icon_256x256.png icon-tray.ico

# Convert .icns to .png (Linux tray)
magick convert icon.icns -resize 22x22 icon-tray.png

# Batch convert all icon sizes
magick icon.icns -resize 256x256 icon-256.png  # For .desktop file
```

**Tooltip behavior:**
```js
// macOS/Linux: tooltip on hover
tray.setToolTip('MyApp is running');

// Windows: can also show balloon notification
if (process.platform === 'win32') {
  tray.displayBalloon({
    title: 'MyApp',
    content: 'Application is running in the background',
    iconType: 'info'
  });
}
```

---

### Category 5: Auto-Updater

**Problem:** Squirrel.Mac (macOS) has different feed format and behavior than Squirrel.Windows and AppImage update systems.

**Search Pattern:**
```regex
autoUpdater|squirrel|setFeedURL|latest-mac|darwin.*update
```

**Patch:**
```js
// BEFORE (macOS only)
const { autoUpdater } = require('electron');
autoUpdater.setFeedURL({
  url: 'https://updates.example.com/darwin',
  headers: { 'Authorization': `Bearer ${token}` }
});
autoUpdater.checkForUpdates();

// AFTER (cross-platform using electron-updater)
const { autoUpdater } = require('electron-updater');
autoUpdater.autoDownload = false;
autoUpdater.allowPrerelease = false;
autoUpdater.setFeedURL({
  provider: 'generic',
  url: process.platform === 'darwin'
    ? 'https://updates.example.com/darwin'
    : process.platform === 'win32'
      ? 'https://updates.example.com/win32'
      : 'https://updates.example.com/linux'
});
autoUpdater.checkForUpdates();
```

**If removing auto-update entirely (launcher handles it):**
```js
// Disable autoUpdater, let the launcher handle updates
if (process.platform !== 'darwin') {
  // Don't call autoUpdater at all on Windows/Linux
  // The Rust launcher or installer handles update checking
  module.exports = { checkForUpdates: () => Promise.resolve(null) };
}
```

**Feed file differences:**

| Platform | Feed file | Update artifact |
|----------|-----------|-----------------|
| macOS | `latest-mac.yml` | `.dmg` or `.zip` |
| Windows | `latest.yml` | `.exe` (NSIS) or `.nupkg` (Squirrel) |
| Linux | `latest-linux.yml` | `.AppImage` |

---

### Category 6: Desktop Integration Names

**Problem:** macOS uses `CFBundleIdentifier` (reverse DNS like `com.example.myapp`). Windows uses registry paths. Linux uses `.desktop` filenames.

**Search Pattern:**
```regex
CFBundleIdentifier|cfbundleid|com\.apple\.|bundleId
```

**Patch:**
```js
// BEFORE
const appId = 'com.example.myapp';  // Only used for macOS
app.setAboutPanelOptions({ applicationName: 'MyApp' });

// AFTER (set app ID for all platforms)
const appId = 'com.example.myapp';
if (process.platform === 'win32') {
  app.setAppUserModelId(appId);  // Required for Windows toast notifications & taskbar grouping
} else if (process.platform === 'linux') {
  app.setAppUserModelId(appId);  // Used for D-Bus name
}
app.setAboutPanelOptions({ applicationName: 'MyApp' });
```

**Windows AppUserModelId** — Critical for:
- Taskbar button grouping
- Toast notification attribution
- Jump lists
- Must match the `appId` in `package.json` for `electron-builder`

---

### Category 7: Quit Guard

**Problem:** macOS apps commonly prevent quit via `beforeunload` event. On Windows, this blocks system shutdown and annoys users.

**Search Pattern:**
```regex
beforeunload.*preventDefault|onbeforeunload|event\.returnValue
```

**Patch:**
```js
// BEFORE (blocks quit on all platforms)
window.addEventListener('beforeunload', (e) => {
  e.preventDefault();
  e.returnValue = '';
});

// AFTER (only block on macOS, allow clean quit on Windows/Linux)
if (process.platform === 'darwin') {
  window.addEventListener('beforeunload', (e) => {
    if (hasUnsavedChanges) {
      e.preventDefault();
      e.returnValue = '';
    }
  });
}
// On Windows/Linux: use 'close' event on BrowserWindow instead
mainWindow.on('close', (e) => {
  if (hasUnsavedChanges && process.platform !== 'darwin') {
    e.preventDefault();
    mainWindow.hide(); // Minimize to tray instead of blocking
  }
});
```

**Electron main process quit handling:**
```js
// macOS: Cmd+Q doesn't quit, just closes window (standard macOS behavior)
// Windows/Linux: closing last window quits the app
app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') {
    app.quit();
  }
});

app.on('activate', () => {
  // macOS: re-create window when dock icon clicked
  if (BrowserWindow.getAllWindows().length === 0) {
    createWindow();
  }
});
```

---

## Step 4: Repack ASAR

```bash
# After all patches applied to app_unpacked/ directory:
npx asar pack app_unpacked/ app.asar

# Verify: list contents of new asar
npx asar list app.asar | wc -l
# Should match original file count

# Verify: check specific file was patched
npx asar extract-file app.asar main.js /tmp/verify_main.js
rg 'titleBarStyle' /tmp/verify_main.js
```

---

## Step 5: Integrity Verification

```bash
# Hash the original ASAR (before any changes)
sha256sum original/app.asar > /tmp/original.sha256

# Hash the patched ASAR
sha256sum patched/app.asar > /tmp/patched.sha256

# They SHOULD differ (we changed content)
# Verify they're both valid asar archives:
npx asar list original/app.asar > /tmp/original_files.txt
npx asar list patched/app.asar > /tmp/patched_files.txt
diff /tmp/original_files.txt /tmp/patched_files.txt
# Should show no differences (same file list, just different content)

# Spot-check critical files
npx asar extract-file patched/app.asar package.json /tmp/pkg.json
node -e "const p=require('/tmp/pkg.json'); console.log(p.name, p.version, p.main)"
```

---

## Automated Patching

Use the provided script for automated patching:

```bash
# Windows target
node {baseDir}/scripts/patch-windows.js --input ./app_source --output ./app_win --target win32

# Linux target
node {baseDir}/scripts/patch-windows.js --input ./app_source --output ./app_linux --target linux

# Dry run (show patches without applying)
node {baseDir}/scripts/patch-windows.js --input ./app_source --output ./app_win --target win32 --dry-run
```

---

## Common Pitfalls

| Issue | Cause | Fix |
|-------|-------|-----|
| `asar extract` fails | Corrupt asar or wrong path | Verify path; re-extract from DMG |
| Patched app crashes on launch | Syntax error in patched JS | Validate with `node --check main.js` |
| Missing icons on Windows | No `.ico` file | Generate from `.icns` using ImageMagick |
| `app.getPath` returns wrong path | `app.name` not set correctly | Set `app.name` before first `getPath` call |
| Single instance doesn't work on Windows | Still using Unix socket | Replace with `requestSingleInstanceLock()` |
| App blocks Windows shutdown | `beforeunload` preventDefault | Remove on Windows (Category 7) |
| Native modules fail | `.node` binaries are macOS-only | Recompile or find prebuilt for target platform |
| `keytar` fails on Linux | Missing `libsecret` | `apt install libsecret-1-0 libsecret-1-dev` |
| Tray disappears on Linux | AppIndicator vs GTK status icon | Use `app-indicator` module or ensure libappindicator is installed |

---

## Advanced: Minified/Obfuscated Code

If the ASAR contains minified code, regex patching is harder:

```bash
# Pretty-print minified JS first
npx prettier --write app_unpacked/**/*.js
# OR
npx js-beautify app_unpacked/main.js -o app_unpacked/main.pretty.js

# Then apply patches on pretty-printed version
# After patching, you can optionally re-minify:
npx terser app_unpacked/main.js -o app_unpacked/main.min.js --compress --mangle
```

**Warning:** Re-minifying may change function names that are referenced elsewhere.
It's usually better to keep the code pretty-printed for cross-platform versions.
