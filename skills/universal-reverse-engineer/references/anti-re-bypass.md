# Anti-Reverse Engineering Bypass Reference — All Platforms

## Comprehensive Bypass Table

| Technique | Platform | Detection Method | Bypass Strategy | Tool |
|-----------|----------|-----------------|-----------------|------|
| IsDebuggerPresent | Windows | PEB.BeingDebugged | Patch PEB byte to 0 | x64dbg/ScyllaHide/Frida |
| CheckRemoteDebuggerPresent | Windows | API call | Hook and return 0 | ScyllaHide/Frida |
| NtQueryInformationProcess | Windows | ProcessDebugPort(7), ProcessDebugObjectHandle(0x1E), ProcessDebugFlags(0x1F) | Hook and zero debug fields | ScyllaHide/Frida |
| PEB.BeingDebugged (direct) | Windows | Read FS:[30]+0x02 (x86) or GS:[60]+0x02 (x64) | Set byte to 0 | x64dbg command |
| PEB.NtGlobalFlag | Windows | Check FS:[30]+0x68 for FLG_HEAP_ENABLE_TAIL_CHECK(0x10), FLG_HEAP_ENABLE_FREE_CHECK(0x20), FLG_HEAP_VALIDATE_PARAMETERS(0x40) | Patch to 0 | x64dbg/Frida |
| Heap flags | Windows | Heap flags at FS:[30]+0x10+0x40 (ForceFlags) | Set to normal values | x64dbg/Frida |
| rdtsc timing | Windows | CPU timestamp counter delta | Patch comparison or hook | x64dbg/ScyllaHide |
| GetTickCount | Windows | API timing | Hook and return consistent value | ScyllaHide/Frida |
| QueryPerformanceCounter | Windows | High-res timing | Hook | ScyllaHide/Frida |
| timeGetTime | Windows | Multimedia timer | Hook | ScyllaHide/Frida |
| Hardware BP detect | Windows | GetThreadContext → DR0-DR7 | Zero DR registers in CONTEXT | ScyllaHide/Frida |
| ptrace(PTRACE_TRACEME) | Linux | Syscall returns -1 if already traced | LD_PRELOAD hook or GDB catch | GDB/LD_PRELOAD |
| /proc/self/status TracerPid | Linux | Read TracerPid field | Mount fake /proc or Frida hook | Frida/bind mount |
| /proc/self/maps | Linux | Check for debugger/Frida in memory maps | Hook open(), filter output | Frida |
| signal(SIGTRAP) | Linux | Self-signal detection | Handle signal in debugger | GDB `handle SIGTRAP nostop` |
| int 0x3 (software BP) | All | Detect 0xCC opcode in code | Use hardware breakpoints instead | x64dbg/GDB/LLDB |
| Timing (clock_gettime) | Linux | Clock difference exceeds threshold | Patch comparison | GDB/Frida |
| sysctl P_FLAG | macOS | kern.proc info P_TRACED flag | Hook sysctl, clear P_TRACED | LLDB/Frida |
| Code signing | macOS | codesign verification fails | Re-sign or remove signature | codesign |
| Hardened runtime | macOS | Blocks DYLD_INSERT, task_for_pid | Re-sign with entitlements | codesign + entitlements |
| SIP | macOS | Blocks system modifications | Disable SIP in Recovery | csrutil disable |
| AMFI | macOS | Enforces code signing on load | boot-args amfi_get_out_of_my_way=1 | nvram |
| Library validation | macOS | Rejects unsigned dylibs | Re-sign with com.apple.security.cs.disable-library-validation | codesign |
| TracerPid (Android) | Android | /proc/self/status TracerPid | Frida: hook open() + rewrite | Frida |
| Root detection | Android | File existence, su command, Magisk | Magisk Hide / Frida hook | Magisk/Frida |
| Emulator detection | Android | Build.*, CPU, IMEI, sensors | Frida: spoof Build fields | Frida |
| Frida detection | All | Port 27042, frida-agent in /proc/maps | Custom port, rename binary, stalker | Frida |
| Debug flag | Android | android:debuggable in manifest | Modify manifest, am set-debug-app | apktool |
| VM detection | Windows | CPUID leaf 0x1 ECX bit 31, registry keys, drivers | Spoof CPUID, clean registry | ScyllaHide/HyperHide |
| VM detection | Linux | CPUID, /proc/cpuinfo, DMI tables | Spoof responses | Custom kernel module |
| VM detection | macOS | ioreg, sysctl, IOPlatformSerialNumber | Frida hook | Frida |
| DBI detection (Frida) | All | /proc/maps, port scan, thread enumeration | Random port, gadget injection, magisk | Frida |
| DBI detection (Pin) | All | Pin's injected library, breakpoints | Use DBI-less approach | Manual analysis |
| Code integrity | All | Hash/checksum of code sections | Hook hash function to return expected | Frida/GDB |
| Opaque predicates | All | Complex conditions always true/false | Symbolic execution to prove | angr/Z3 |
| Control flow flattening | All | Switch-based dispatcher pattern | D-810 Ghidra plugin, GOOMBA | Ghidra/Miasm |
| MBA obfuscation | All | Mixed Boolean-Arithmetic expressions | Z3 simplification | Z3/simplify |
| String encryption | All | Encoded strings decoded at runtime | Hook decrypt function, dump plaintext | Frida/GDB |
| Packing (UPX) | All | High entropy, UPX markers | upx -d or manual unpacking | UPX/debugger |
| Packing (Themida) | Windows | Virtualized code sections, anti-debug | Manual unpacking with ScyllaHide | x64dbg/Scylla |
| Packing (VMProtect) | Windows | Virtualized handlers, mutation | VM trace + handler mapping | x64dbg/unvmprotect |
| Packing (ASPack) | Windows | ASPack signature, high entropy | ESP law / section hopping | x64dbg |
| Anti-dump | Windows | Erased PE header, SizeOfImage mismatch | Reconstruct header, dump early | Scylla/hex editor |
| API hashing | Windows | Hash instead of import name | Build hash→API lookup table | Custom script |
| Code morphing | All | Self-modifying code at runtime | Hardware BP on execute, trace real code | x64dbg/GDB |
| Instruction trace inversion | All | Encrypted/encoded instructions decoded at runtime | Single-step, dump decoded instructions | GDB/LLDB/Frida |
| Stack canary check | All | __stack_chk_fail after canary overwrite | Leak canary or avoid overwriting | GDB/pwndbg |
| Return address verification | All | Check return address on stack | Ensure consistent call chain | Manual analysis |

---

## Detailed Bypass Techniques

### 1. Debugging Detection Bypass

#### Windows: Full PEB Patch
```javascript
// Frida: Complete PEB patch
var peb = Process.enumerateModules()[0].base; // Not PEB, use NtCurrentTeb
// Access PEB via TEB
var teb = Process.getCurrentThreadId();
// Better: direct memory write
Interceptor.attach(Module.findExportByName("kernel32.dll","IsDebuggerPresent"), {
    onLeave: function(retval) { retval.replace(0); }
});
Interceptor.attach(Module.findExportByName("kernel32.dll","CheckRemoteDebuggerPresent"), {
    onEnter: function(args) { this.pbDebuggerPresent = args[1]; },
    onLeave: function(retval) { if(this.pbDebuggerPresent) this.pbDebuggerPresent.writeU32(0); }
});
```

#### Linux: Full ptrace Bypass
```c
// anti_debug_preload.c
#define _GNU_SOURCE
#include <dlfcn.h>
#include <sys/ptrace.h>

long ptrace(int req, ...) {
    return 0;  // Always succeed
}

// Also bypass /proc/self/status
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

int open(const char *path, int flags, ...) {
    int (*real_open)(const char*, int, ...) = dlsym(RTLD_NEXT, "open");
    int fd = real_open(path, flags);
    if (strstr(path, "/proc/self/status") || strstr(path, "/proc/") && strstr(path, "/status")) {
        // Return a modified fd via /dev/fuse or dup + write
        // Simplified: just return fd, handle in read()
    }
    return fd;
}

ssize_t read(int fd, void *buf, size_t count) {
    ssize_t (*real_read)(int, void*, size_t) = dlsym(RTLD_NEXT, "read");
    ssize_t n = real_read(fd, buf, count);
    // Patch TracerPid in output
    char *p = memmem(buf, n, "TracerPid:\t", 11);
    if (p) {
        p += 11;
        while (*p >= '0' && *p <= '9') *p++ = '0';
    }
    return n;
}
```
```bash
gcc -shared -fPIC -o anti_debug.so anti_debug_preload.c -ldl
LD_PRELOAD=./anti_debug.so ./target
```

#### macOS: sysctl P_FLAG Bypass
```javascript
// Frida
var sysctl_ptr = Module.findExportByName("libsystem_c.dylib", "sysctl");
Interceptor.attach(sysctl_ptr, {
    onEnter: function(args) {
        var info = args[2];
        this.info = info;
        this.infoSize = args[3].readU32();
    },
    onLeave: function(retval) {
        // kinfo_proc structure: P_TRACED flag at offset 32 (kp_proc.p_flag)
        // Check if this is a KERN_PROC query
        if (this.info && this.infoSize > 0x20) {
            var flags = this.info.add(0x20).readU32();
            if (flags & 0x00000800) { // P_TRACED
                this.info.add(0x20).writeU32(flags & ~0x00000800);
            }
        }
    }
});
```

### 2. Timing-Based Detection Bypass

```javascript
// Universal timing bypass (all platforms)
// Hook all timing-related APIs

// Linux
Interceptor.attach(Module.findExportByName(null, "clock_gettime"), {
    onEnter: function(args) { this.tp = args[1]; },
    onLeave: function(retval) {
        // Add small jitter to prevent detection
        var sec = this.tp.readS64();
        var nsec = this.tp.add(8).readS64();
        nsec = nsec + Math.floor(Math.random() * 1000);
        this.tp.add(8).writeS64(nsec);
    }
});

// Windows
Interceptor.attach(Module.findExportByName("kernel32.dll","GetTickCount"), {
    onLeave: function(retval) {
        // Return incrementing value instead of real time
        if (!this._base) this._base = retval.toInt32();
        this._base += 15; // ~15ms increment
        retval.replace(this._base);
    }
});

// macOS
Interceptor.attach(Module.findExportByName("libsystem_kernel.dylib","gettimeofday"), {
    onEnter: function(args) { this.tv = args[0]; },
    onLeave: function(retval) {
        // Adjust time to hide debugger pauses
    }
});
```

### 3. VM/Emulator Detection Bypass

```javascript
// Windows VM detection bypass
Interceptor.attach(Module.findExportByName("kernel32.dll","GetVolumeInformationW"), {
    onLeave: function(retval) {
        // Spoof volume serial number
    }
});

// Android emulator bypass (already covered in android-re.md)
// macOS: check ioreg output
// Linux: patch /proc/cpuinfo, /sys/class/dmi/id/*
```

### 4. DBI (Frida/Pin) Detection Bypass

```bash
# Change Frida server port
frida-server -l 0.0.0.0:12345

# Rename Frida binary
cp frida-server frida-agent-64
# or use random name
FRIDA_NAME=$(head -c 8 /dev/urandom | xxd -p)
cp frida-server /data/local/tmp/$FRIDA_NAME

# Frida gadget injection instead of server (harder to detect)
# See android-re.md for gadget injection guide

# Anti-Frida-detection script
```
```javascript
// anti-frida-detect.js
// Hide Frida from /proc/maps
var openPtr = Module.findExportByName(null, "open");
var readPtr = Module.findExportByName(null, "read");
var fopenPtr = Module.findExportByName(null, "fopen");

Interceptor.attach(openPtr, {
    onEnter: function(args) {
        var path = args[0].readUtf8String();
        if (path && (path.includes("/proc/") && path.includes("/maps") ||
                     path.includes("/proc/self/maps"))) {
            this.isMaps = true;
        }
    },
    onLeave: function(retval) {
        if (this.isMaps) {
            // Store FD for filtering in read()
            this._mapsFd = retval.toInt32();
        }
    }
});

Interceptor.attach(readPtr, {
    onEnter: function(args) {
        this.fd = args[0].toInt32();
        this.buf = args[1];
    },
    onLeave: function(retval) {
        if (retval.toInt32() > 0) {
            try {
                var content = this.buf.readUtf8String(retval.toInt32());
                if (content && (content.includes("frida") || content.includes("gadget") ||
                    content.includes("linjector"))) {
                    // Filter out Frida lines
                    var filtered = content.split('\n').filter(
                        line => !line.includes("frida") && !line.includes("gadget")
                    ).join('\n');
                    this.buf.writeUtf8String(filtered);
                    retval.replace(filtered.length);
                }
            } catch(e) {}
        }
    }
});
```

### 5. Control Flow Flattening Deobfuscation

#### D-810 Ghidra Plugin
```
Installation:
1. Download from https://github.com/MAVProxyUser/D-810
2. In Ghidra: File → Install Extensions → select D-810 zip
3. Restart Ghidra
4. Window → D-810

Usage:
1. Select flattened function in Ghidra
2. D-810 panel → Select deobfuscation recipe:
   - "Remove artificial instructions" for basic patterns
   - "CFF deobfuscation" for OLLVM CFF
   - Custom recipe for specific patterns
3. Apply → function is rewritten with recovered control flow
```

#### GOOMBA
```bash
# Install
pip3 install goomba

# Usage (automated CFF deobfuscation)
goomba --binary target --function 0x401000 --output deobfuscated.c
```

### 6. MBA Obfuscation with Z3

```python
from z3 import *

def simplify_mba(expr_str, bits=32):
    """Simplify MBA-obfuscated expression using Z3"""
    x = BitVec('x', bits)
    y = BitVec('y', bits)

    # Common MBA patterns and their simplifications
    patterns = {
        "(x ^ y)": "(x ^ y)",
        "(x & y) + (x | y)": "x + y",
        "(x | y) - (x & y)": "x ^ y",
        "2*(x & y) + (x ^ y)": "x + y",
        "(~x & y) | (x & ~y)": "x ^ y",
        "(x & ~y) - (~x & y)": "(x & ~y) - (~x & y)",  # depends on context
    }

    # For complex expressions, use Z3 symbolic simplification
    # Example: simplify a known MBA pattern
    expr = (x | y) - (x & y)  # = x ^ y
    result = simplify(expr)
    print(f"Simplified: {result}")

    # More complex example
    expr2 = ((~x & y) | (x & ~y)) + 2*(x & y)  # = x + y
    result2 = simplify(expr2)
    print(f"Simplified: {result2}")

    # Prove equivalence
    s = Solver()
    s.add(expr2 != x + y)
    if s.check() == unsat:
        print("Proved: expression equals x + y")

simplify_mba("")
```

### 7. VMProtect/Themida Devirtualization

```
VMProtect Devirtualization Approach:
1. Identify VM entry (jump table / handler dispatch)
2. Trace all VM handlers (single-step through VM)
3. Map handlers to semantic operations (PUSH, POP, ADD, etc.)
4. Reconstruct original control flow from handler trace
5. Apply to decompiled output

Tools:
- unvmprotect: https://github.com/JKornev/unvmprotect
  - IDA plugin for VMProtect devirtualization
- VMHunt: https://github.com/s3team/VMHunt
  - Research tool for virtualization deobfuscation
- Manual approach with x64dbg:
  1. Set hardware breakpoint on VM entry
  2. Log all handler addresses (script)
  3. Classify handlers by behavior
  4. Build VM instruction set mapping
  5. Translate VM bytecode to pseudo-C

Themida Approach:
- Similar to VMProtect but with different VM architecture
- Often uses oreans virtual machine
- Key: identify VM context structure (registers, stack pointer)
- Trace execution and map opcodes to operations
```

### 8. String Encryption Bypass

```javascript
// Universal string decryption hook
// Step 1: Identify decrypt function (usually called before string use)
// Step 2: Hook decrypt function and dump plaintext

// Generic pattern: hook function that returns char*
Interceptor.attach(Module.findExportByName(null, "target_decrypt_func"), {
    onEnter: function(args) {
        this.arg0 = args[0]; // Usually encrypted string or key
        console.log("[DECRYPT] Input: " + hexdump(args[0], {length: 32}));
    },
    onLeave: function(retval) {
        try {
            var decrypted = retval.readUtf8String();
            console.log("[DECRYPT] Output: " + decrypted);
        } catch(e) {
            console.log("[DECRYPT] Output (hex): " + hexdump(retval, {length: 64}));
        }
    }
});

// For C++ std::string returns, adjust reading:
Interceptor.attach(addr, {
    onLeave: function(retval) {
        // std::string internal: [ptr to data][size][capacity] or SSO
        try {
            var str_ptr = retval.readPointer();
            var str_len = retval.add(Process.pointerSize).readU64();
            console.log("[DECRYPT] std::string: " + str_ptr.readUtf8String(str_len));
        } catch(e) {}
    }
});
```

### 9. Code Integrity Verification Bypass

```javascript
// Hook common hash/checksum functions to return expected values
Interceptor.attach(Module.findExportByName(null, "CRC32"), {
    onLeave: function(retval) { retval.replace(expected_crc32); }
});

Interceptor.attach(Module.findExportByName("advapi32.dll", "CryptHashData"), {
    onEnter: function(args) {
        console.log("[INTEGRITY] CryptHashData called");
        // Optionally modify data being hashed
    }
});

// For custom integrity checks: find the check function and patch it
// Pattern: compute hash → compare → branch
// Patch: NOP the branch or force jump
```

### 10. Packing/Unpacking Decision Tree

```
Is the binary packed?
├─ Check: entropy > 7.0 in any section? → YES
├─ Check: imports very few (e.g., only LoadLibrary + GetProcAddress)? → YES
├─ Check: section names like UPX0/UPX1, .vmp, .themida? → YES
│
├─ UPX?
│   ├─ Check: "UPX" in section names or strings
│   ├─ Try: upx -d binary -o unpacked
│   └─ If modified headers: restore UPX markers first
│
├─ ASPack?
│   ├─ Check: ".aspack" section
│   ├─ Method: ESP law (set HW BP on ESP after pushad)
│   └─ Run until OEP
│
├─ PECompact?
│   ├─ Check: "PEC2" or "PECompact" in strings
│   └─ Method: similar to ASPack
│
├─ VMProtect?
│   ├─ Check: ".vmp" or ".vmp0" section
│   ├─ Method: set BP on VirtualProtect, find OEP manually
│   └─ Devirtualization: see section 7 above
│
├─ Themida?
│   ├─ Check: ".winlicense" section
│   ├─ Method: ScyllaHide + manual OEP finding
│   └─ Devirtualization: see section 7 above
│
├─ Custom/Unknown?
│   ├─ Method 1: Break on VirtualAlloc + VirtualProtect
│   ├─ Method 2: Memory breakpoint on .text section write
│   ├─ Method 3: Single-step through unpacker stub
│   └─ After finding OEP: dump with Scylla, fix imports
```
