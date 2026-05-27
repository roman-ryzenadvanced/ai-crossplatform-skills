# Agent Briefing: ai-crossplatform-skills

Structured reference for AI agents. Minimal prose, maximum signal.

## Skills Available

| Skill | Directory | What It Does | When to Use |
|-------|-----------|-------------|-------------|
| **DMG App Porter** | `skills/dmg-app-porter/` | Convert macOS DMG/App bundles into Linux + Windows desktop apps | User wants to port Mac app, convert DMG, build Windows installer from Mac app, ASAR patching, cross-platform desktop packaging |
| **Universal Reverse Engineer** | `skills/universal-reverse-engineer/` | Reverse engineer ANY binary on Android/Linux/macOS/Windows | User wants to analyze binary, decompile, debug, bypass anti-RE, perform malware analysis, CTF challenges, vulnerability research |

## Decision Tree

### "I need to port a Mac app to Windows/Linux"
```
Is it an Electron app? (check for app.asar)
├── YES → Use dmg-app-porter Phase 3 (ASAR patching)
│   ├── Need Windows .exe? → Phase 5 (Rust launcher) + Phase 7 (NSIS)
│   ├── Need Linux package? → Phase 6 (Shell launcher) + Phase 8 (AppImage/dpkg)
│   └── Need both? → Run full pipeline
└── NO → Native Cocoa app
    ├── Wine wrapping possible? → Use Wine
    └── Full rewrite needed → Use platform-equivalents reference for mapping
```

### "I need to reverse engineer a binary"
```
What platform is the binary?
├── Android (APK/DEX) → Read references/android-re.md, use JADX + Frida
├── Linux (ELF) → Read references/linux-re.md, use Ghidra + GDB + angr
├── macOS (Mach-O) → Read references/macos-re.md, use Ghidra + LLDB + class-dump
├── Windows (PE/.NET) → Read references/windows-re.md, use Ghidra + x64dbg + ILSpy
└── Unknown → Run Phase 0 (Platform Detection), then follow appropriate path
```

## Quick Start Commands

### DMG App Porter
```bash
# Full pipeline
dmg=app.dmg; name=MyApp; ver=1.0.0
7z x "$dmg" -odmg_raw && mount_hfs dmg_raw/*.hfs /mnt/dmg
node skills/dmg-app-porter/scripts/patch-windows.js --input ./app_source --output ./app_win
```

### Universal Reverse Engineer
```bash
# Auto-triage any binary
bash skills/universal-reverse-engineer/scripts/triage.sh target_binary
# Decompile
python3 skills/universal-reverse-engineer/scripts/decompile.py target_binary
# Extract strings
python3 skills/universal-reverse-engineer/scripts/strings-extract.py target_binary
```

## Configuration Requirements
- **dmg-app-porter**: 7-Zip, hfsutils, Node.js 18+, Rust + cargo-zigbuild, NSIS
- **universal-reverse-engineer**: Ghidra, radare2/rizin, Frida, GDB or LLDB, JADX (Android), ILSpy (.NET)

## Output Contracts
- **dmg-app-porter**: Windows .exe installer (NSIS) + Linux AppImage/dpkg package
- **universal-reverse-engineer**: Structured markdown report with IOCs, offsets, and recommendations

## Error Handling
| Error | Skill | Fix |
|-------|-------|-----|
| `hfsplus mount fails` | dmg-app-porter | `modprobe hfsplus; apt install hfsprogs` |
| `native-tls link error` | dmg-app-porter | Switch to `rustls-tls` in Cargo.toml |
| `Ghidra OOM` | universal-re | Increase `-Xmx` in launch.properties |
| `JADX fails on DEX` | universal-re | Try `--show-bad-code` or `dex2jar` |
| `Frida detection` | universal-re | Use stealth mode or alternate port |
