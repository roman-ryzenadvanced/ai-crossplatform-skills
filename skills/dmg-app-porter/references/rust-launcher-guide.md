# Rust Launcher Guide — Windows .exe for Electron Apps

Complete guide to building a Rust .exe launcher that manages an Electron/Node.js
server process on Windows. Based on real production experience.

---

## Why a Rust Launcher?

When converting a macOS Electron app to Windows, the app often runs a local
HTTP server (Node.js) and opens a browser window. A Rust launcher:

1. **Manages process lifecycle** — kills children when parent dies (via Job Objects)
2. **Enforces single instance** — via Named Mutex
3. **Allocates a port** — binds to `127.0.0.1:0`, reads the assigned port
4. **Opens the browser** — `ShellExecuteW` to open URL
5. **Small binary** — ~2.2MB with LTO + strip (vs 5.3MB unoptimized)

---

## Project Setup

### Cargo.toml

```toml
[package]
name = "myapp-launcher"
version = "1.0.0"
edition = "2021"

[dependencies]
windows = { version = "0.58", features = [
    "Win32_Foundation",
    "Win32_System_Threading",
    "Win32_Security",
    "Win32_System_LibraryLoader",
    "Win32_UI_Shell",
    "Win32_System_SystemInformation",
] }
reqwest = { version = "0.12", default-features = false, features = ["rustls-tls"] }
tokio = { version = "1", features = ["full"] }

[profile.release]
lto = true
strip = true
codegen-units = 1
opt-level = "s"
```

### Critical: Use rustls-tls, NOT native-tls

```toml
# ✅ CORRECT — No Windows SDK dependency
reqwest = { version = "0.12", default-features = false, features = ["rustls-tls"] }

# ❌ WRONG — Requires Windows SDK, fails on Linux cross-compile
reqwest = { version = "0.12", features = ["default-tls"] }
# Error: could not find native library `schannel`
```

---

## Cross-Compilation Setup (Linux → Windows)

```bash
# Install Rust target
rustup target add x86_64-pc-windows-gnu

# Install cargo-zigbuild (easier than setting up MinGW)
cargo install cargo-zigbuild

# Build
cargo zigbuild --target x86_64-pc-windows-gnu --release

# Output
ls target/x86_64-pc-windows-gnu/release/myapp-launcher.exe
# Expected: ~2.2MB (with LTO + strip)
```

### If cargo-zigbuild Fails

```bash
# Alternative: Use MinGW directly
sudo apt install mingw-w64
cargo build --target x86_64-pc-windows-gnu --release

# If linking fails, set linker in .cargo/config.toml:
cat > .cargo/config.toml << 'EOF'
[target.x86_64-pc-windows-gnu]
linker = "x86_64-w64-mingw32-gcc"
EOF
```

---

## Implementation: main.rs

### Full Working Example

```rust
use std::process::{Command, Stdio};
use std::time::Duration;
use windows::Win32::Foundation::*;
use windows::Win32::System::Threading::*;
use windows::Win32::UI::Shell::*;
use windows::core::PCWSTR;

const APP_NAME: &str = "MyApp";
const MUTEX_NAME: &str = "Global\\MyApp-SingleInstance";
const SERVER_EXE: &str = "server.exe";  // Node.js server bundled with app

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Phase 1: Single instance check
    single_instance_guard()?;

    // Phase 2: Find available port
    let port = find_available_port()?;

    // Phase 3: Launch server process
    let (job, _process) = launch_server(port)?;

    // Phase 4: Wait for server ready
    wait_for_server(port)?;

    // Phase 5: Open browser
    open_browser(&format!("http://127.0.0.1:{}", port))?;

    // Phase 6: Monitor — keep alive until server exits
    monitor_loop(job)?;

    Ok(())
}

/// Single instance enforcement via Named Mutex
fn single_instance_guard() -> Result<(), Box<dyn std::error::Error>> {
    use windows::core::HSTRING;

    let mutex_name = HSTRING::from(MUTEX_NAME);
    unsafe {
        let mutex = CreateMutexW(None, FALSE, PCWSTR(mutex_name.as_ptr()))?;

        // windows crate v0.58: CreateMutexW returns Result<HANDLE>
        // Check if mutex already existed
        let err = GetLastError();
        if err == ERROR_ALREADY_EXISTS.0 {
            println!("{} is already running.", APP_NAME);
            std::process::exit(0);
        }

        // Keep mutex alive for process lifetime
        std::mem::forget(mutex);
    }
    Ok(())
}

/// Find an available port by binding to port 0
fn find_available_port() -> Result<u16, Box<dyn std::error::Error>> {
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    drop(listener); // Release port so server can bind to it
    Ok(port)
}

/// Launch Node.js server process inside a Job Object
fn launch_server(port: u16) -> Result<(HANDLE, HANDLE), Box<dyn std::error::Error>> {
    use windows::core::HSTRING;

    // Create Job Object
    let job = unsafe { CreateJobObjectW(None, None)? };

    // Configure: kill all processes in job when handle closes
    let mut info = JOBOBJECT_BASIC_LIMIT_INFORMATION::default();
    info.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    unsafe {
        SetInformationJobObject(
            &job,
            JobObjectBasicLimitInformation,
            &info as *const _ as *const _,
            std::mem::size_of::<JOBOBJECT_BASIC_LIMIT_INFORMATION>() as u32,
        )?;
    }

    // Launch server process
    let exe_path = std::env::current_exe()?
        .parent()
        .unwrap()
        .join(SERVER_EXE);
    let exe_str = HSTRING::from(exe_path.to_str().unwrap());

    let mut startup_info: STARTUPINFOW = unsafe { std::mem::zeroed() };
    startup_info.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    let mut proc_info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    let cmd_line = HSTRING::from(format!(
        "{} --port {} --data-dir \"{}\"",
        exe_path.to_str().unwrap(),
        port,
        get_data_dir()
    ));

    unsafe {
        CreateProcessW(
            Some(PCWSTR(exe_str.as_ptr())),
            Some(PWSTR(cmd_line.as_ptr() as *mut u16)),
            None,
            None,
            FALSE,
            CREATE_NO_WINDOW,
            None,
            None,
            &startup_info,
            &mut proc_info,
        )?;
    }

    let process = unsafe { proc_info.hProcess };
    let thread = unsafe { proc_info.hThread };

    // Assign process to Job Object
    unsafe {
        AssignProcessToJobObject(&job, process)?;
    }

    // Close thread handle — we don't need it
    unsafe { CloseHandle(thread)?; }

    // Return job and process handles (keep alive)
    Ok((job, process))
}

/// Get application data directory
fn get_data_dir() -> String {
    let app_data = std::env::var("APPDATA")
        .unwrap_or_else(|_| {
            std::env::var("USERPROFILE")
                .map(|p| format!("{}\\AppData\\Roaming", p))
                .unwrap_or_else(|_| "C:\\Users\\Default\\AppData\\Roaming".to_string())
        });
    format!("{}\\{}", app_data, APP_NAME)
}

/// Wait for server to be ready (health check)
fn wait_for_server(port: u16) -> Result<(), Box<dyn std::error::Error>> {
    let rt = tokio::runtime::Runtime::new()?;
    let url = format!("http://127.0.0.1:{}/health", port);

    rt.block_on(async {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()?;

        for attempt in 0..30 {
            match client.get(&url).send().await {
                Ok(resp) if resp.status().is_success() => {
                    println!("Server ready on port {}", port);
                    return Ok(());
                }
                _ => {
                    if attempt < 29 {
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                }
            }
        }
        Err("Server failed to start within 15 seconds".into())
    })
}

/// Open URL in default browser
fn open_browser(url: &str) -> Result<(), Box<dyn std::error::Error>> {
    use windows::core::HSTRING;

    let url_hstr = HSTRING::from(url);
    unsafe {
        ShellExecuteW(
            None,
            windows::core::w!("open"),
            PCWSTR(url_hstr.as_ptr()),
            None,
            None,
            SW_SHOWNORMAL,
        );
    }
    Ok(())
}

/// Monitor loop — wait for server process to exit
fn monitor_loop(_job: HANDLE) -> Result<(), Box<dyn std::error::Error>> {
    // The Job Object handle keeps the children alive
    // When our process exits (user closes, Ctrl+C, etc.), the handle closes,
    // and JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE kills the server process.

    // Simple approach: just sleep until Ctrl+C
    // For a production app, you might add a system tray with "Quit" option

    println!("{} is running. Press Ctrl+C to quit.", APP_NAME);

    // Handle Ctrl+C gracefully
    ctrlc::set_handler(|| {
        println!("Shutting down...");
        std::process::exit(0);
    })?;

    // Wait indefinitely
    loop {
        std::thread::sleep(Duration::from_secs(1));
    }
}
```

### Add ctrlc dependency

```toml
[dependencies]
ctrlc = "3.4"
```

---

## Release Profile Optimization

The difference between default and optimized release builds:

| Setting | Default | Optimized | Impact |
|---------|---------|-----------|--------|
| `lto` | false | true | Cross-crate inlining, removes dead code → -60% size |
| `strip` | false | true | Removes debug symbols → -40% size |
| `codegen-units` | 16 | 1 | Better optimization, slower compile → -10% size |
| `opt-level` | 3 | "s" | Optimize for size → -15% size, slight perf loss |

**Result:** 5.3MB → 2.2MB (58% reduction)

---

## windows Crate Version Differences

### v0.52 vs v0.58

```rust
// v0.52 — CreateMutexW returns Result, but error handling differs
let mutex = unsafe { CreateMutexW(None, FALSE, w!("Global\\MyApp")) };

// v0.58 — CreateMutexW returns Result<HANDLE>
let mutex = unsafe { CreateMutexW(None, FALSE, PCWSTR(w!("Global\\MyApp").as_ptr()))? };

// v0.52 — Checking for already exists
if GetLastError() == ERROR_ALREADY_EXISTS.0 { /* already running */ }

// v0.58 — Same approach, but Result is now explicit
let mutex = unsafe { CreateMutexW(None, FALSE, PCWSTR(mutex_name.as_ptr()))? };
if GetLastError() == ERROR_ALREADY_EXISTS.0 { /* already running */ }
```

### Common v0.58 Patterns

```rust
use windows::core::PCWSTR;
use windows::Win32::Foundation::*;

// Creating wide strings
let wide = HSTRING::from("My String");
let pcwstr = PCWSTR(wide.as_ptr());

// Process creation
let result = unsafe {
    CreateProcessW(
        Some(PCWSTR(exe_path.as_ptr())),
        Some(PWSTR(cmd_line.as_mut_ptr())),
        None, None,
        FALSE,
        CREATE_NO_WINDOW,
        None,
        None,
        &startup_info,
        &mut proc_info,
    )
};
result?; // Result<(), Error> in v0.58
```

---

## Common Errors & Fixes

### Error 1: `native-tls` link failure on cross-compile

```
error: could not find native library `schannel` referenced by package `reqwest`
```

**Fix:** Use `rustls-tls` instead of `native-tls`:
```toml
reqwest = { version = "0.12", default-features = false, features = ["rustls-tls"] }
```

### Error 2: `unused import` warnings in windows crate

```
warning: unused import: `GetLastError`
```

**Fix:** Add `#[allow(unused_imports)]` or use `GetLastError` explicitly:
```rust
use windows::Win32::Foundation::GetLastError;  // Actually use it for mutex check
```

### Error 3: `AssignProcessToJobObject` fails with Access Denied

```
Error: Access is denied. (os error 5)
```

**Fix:** The child process must not already be in a job. On Windows 8+, a process
can be in multiple jobs. On Windows 7, remove the process from its current job first.
Alternatively, create the process with `CREATE_SUSPENDED`, assign to job, then resume:

```rust
unsafe {
    CreateProcessW(
        /* ... */,
        CREATE_SUSPENDED, // Start suspended
        /* ... */,
    )?;
    AssignProcessToJobObject(&job, proc_info.hProcess)?;
    ResumeThread(proc_info.hThread);
}
```

### Error 4: zigbuild target not found

```
error: linker `x86_64-w64-mingw32-gcc` not found
```

**Fix:**
```bash
rustup target add x86_64-pc-windows-gnu
cargo install cargo-zigbuild
# Use zigbuild instead of cargo build:
cargo zigbuild --target x86_64-pc-windows-gnu --release
```

### Error 5: Binary too large (5MB+)

**Fix:** Add release profile optimizations to `Cargo.toml`:
```toml
[profile.release]
lto = true
strip = true
codegen-units = 1
opt-level = "s"
```

---

## Building the Full Windows Package

```
dist/win/
├── MyApp.exe             # Rust launcher (2.2MB)
├── server/               # Node.js server files
│   ├── server.js
│   ├── node_modules/
│   └── package.json
├── resources/
│   ├── app.asar          # Patched Electron app
│   └── icon.ico          # App icon
└── electron/
    ├── electron.exe      # Electron binary for Windows
    ├── *.dll             # Required DLLs
    └── locales/          # Language packs
```

### Build Script

```bash
#!/bin/bash
set -euo pipefail

APP_NAME="MyApp"
VERSION="1.0.0"
DIST="dist/win"

# 1. Build Rust launcher
cd launcher-win
cargo zigbuild --target x86_64-pc-windows-gnu --release
cp target/x86_64-pc-windows-gnu/release/myapp-launcher.exe "../${DIST}/${APP_NAME}.exe"
cd ..

# 2. Download Electron for Windows
ELECTRON_VER="v28.0.0"
curl -L "https://github.com/electron/electron/releases/download/${ELECTRON_VER}/electron-${ELECTRON_VER}-win32-x64.zip" -o electron-win.zip
mkdir -p "${DIST}/electron"
unzip electron-win.zip -d "${DIST}/electron"

# 3. Copy patched ASAR
cp app_win/Resources/app.asar "${DIST}/resources/"

# 4. Copy icons
cp icons/myapp.ico "${DIST}/resources/icon.ico"

# 5. Copy server
cp -r server/* "${DIST}/server/"

echo "Windows distribution ready at ${DIST}/"
```
