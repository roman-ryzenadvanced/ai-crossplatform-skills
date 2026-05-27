# macOS / Mach-O Reverse Engineering Reference

## 1. Mach-O Format Internals

### Mach-O Header (64-bit)
```
Offset  Size  Field              Description
0x00    4     magic              0xFEEDFACF (MH_MAGIC_64), 0xFEEDFACE (MH_MAGIC_32)
0x04    4     cputype            CPU_TYPE_X86_64(0x01000007), CPU_TYPE_ARM64(0x0100000C)
0x08    4     cpusubtype         CPU_SUBTYPE_X86_ALL(3), CPU_SUBTYPE_ARM64_ALL(0)
0x0C    4     filetype           MH_EXECUTE(2), MH_DYLIB(6), MH_BUNDLE(8), MH_KEXT_BUNDLE(11)
0x10    4     ncmds              Number of load commands
0x14    4     sizeofcmds         Total size of load commands
0x18    4     flags              MH_PIE, MH_NO_HEAP_EXECUTION, etc.
0x1C    4     reserved           (64-bit only, always 0)
```

### Key Filetype Values
| Value | Name | Description |
|-------|------|-------------|
| 1 | MH_OBJECT | Relocatable object (.o) |
| 2 | MH_EXECUTE | Executable |
| 5 | MH_CORE | Core dump |
| 6 | MH_DYLIB | Dynamic library (.dylib) |
| 8 | MH_BUNDLE | Loadable bundle (.bundle) |
| 11 | MH_KEXT_BUNDLE | Kernel extension |

### Key Header Flags
| Flag | Value | Meaning |
|------|-------|---------|
| MH_NOUNDEFS | 0x1 | No undefined references |
| MH_DYLDLINK | 0x4 | Dynamic linking |
| MH_PIE | 0x200000 | Position Independent Executable (ASLR) |
| MH_NO_HEAP_EXECUTION | 0x1000000 | Heap not executable |
| MH_ALLOW_STACK_EXECUTION | 0x20000 | Stack executable (BAD) |

### Critical Load Commands
| Command | Value | Purpose |
|---------|-------|---------|
| LC_SEGMENT_64 | 0x19 | 64-bit segment definition |
| LC_SYMTAB | 0x2 | Symbol table info |
| LC_DYSYMTAB | 0xB | Dynamic symbol table |
| LC_LOAD_DYLIB | 0xC | Load dynamic library |
| LC_LOAD_WEAK_DYLIB | 0x80000018 | Load dylib (optional) |
| LC_FUNCTION_STARTS | 0x26 | Function start addresses |
| LC_MAIN | 0x80000028 | Entry point (replaces LC_UNIXTHREAD) |
| LC_CODE_SIGNATURE | 0x1D | Code signature offset |
| LC_ENCRYPTION_INFO_64 | 0x2C | Encryption info (App Store) |
| LC_BUILD_VERSION | 0x32 | Build version info |
| LC_DYLD_INFO | 0x22 | Dyld info (bindings, rebase) |

### Segment Layout
```
__PAGEZERO    → 0x0 (null page, catches NULL deref, 4GB on 64-bit)
__TEXT        → Executable code and read-only data
  __text      → Machine code
  __stubs     → Stub functions (like PLT)
  __stub_helper → Stub helpers
  __const     → Read-only data
  __objc_methname → Obj-C method names
  __objc_classname → Obj-C class names
__DATA        → Writable data
  __la_symbol_ptr → Lazy symbol pointers (like GOT.PLT)
  __nl_symbol_ptr → Non-lazy symbol pointers (like GOT)
  __got       → Global offset table
  __data      → Initialized data
  __objc_classlist → Obj-C class list
  __objc_protolist → Obj-C protocol list
  __objc_nlclslist → Non-lazy class list
__DATA_CONST  → Read-only after dyld fixups
__LINKEDIT    → Linker info: symbol table, string table, code signature
```

### Universal (FAT) Binary
```
Offset  Size  Field
0x00    4     magic       0xCAFEBABE (big-endian) or 0xBEBAFECA (little-endian)
0x04    4     nfat_arch   Number of architectures

For each arch:
  0x00  4     cputype     CPU type
  0x04  4     cpusubtype  CPU subtype
  0x08  8     offset      Offset to Mach-O within fat binary
  0x10  8     size        Size of Mach-O
  0x18  4     align       Alignment (power of 2)
```

---

## 2. Objective-C Metadata Analysis

Obj-C binaries contain rich metadata that makes analysis significantly easier than pure C/C++:

```bash
# Dump all classes, methods, protocols
class-dump -H /path/to/binary -o /tmp/headers/

# Output format example:
# @interface MyViewController : UIViewController
# - (void)viewDidLoad;
# - (IBAction)loginButtonPressed:(id)sender;
# @property (nonatomic, retain) NSString *apiToken;
# @end

# Quick class listing
class-dump /path/to/binary | grep "@interface"

# Find specific method
class-dump /path/to/binary | grep -A5 "loginButton"

# Using nm for Obj-C symbols
nm /path/to/binary | grep "_OBJC_CLASS"        # All classes
nm /path/to/binary | grep "_OBJC_PROTOCOL"      # All protocols
nm /path/to/binary | grep "objc_msgSend"         # Message sends

# Obj-C method name strings (from __objc_methname section)
strings /path/to/binary | grep -E "^[+-]\["     # Method signatures
otool -oV /path/to/binary | grep "name"          # Obj-C metadata dump
```

### Obj-C Metadata Sections
| Section | Content | Analysis Command |
|---------|---------|-----------------|
| `__objc_classlist` | Class pointers | `otool -oV binary` |
| `__objc_protolist` | Protocol pointers | `nm binary \| grep PROTOCOL` |
| `__objc_methname` | Method name strings | `strings binary \| grep -E "^[a-z]"` |
| `__objc_classname` | Class name strings | `nm binary \| grep _OBJC_CLASS` |
| `__objc_methtype` | Method type encodings | `otool -oV binary` |
| `__objc_refs` | Class/protocol references | `otool -oV binary` |

### Frida Obj-C Hooking
```javascript
// Hook Obj-C method
if (ObjC.available) {
    var MyClass = ObjC.classes.MyViewController;
    Interceptor.attach(MyClass["- viewDidLoad"].implementation, {
        onEnter: function(args) {
            console.log("[OBJC] -[MyViewController viewDidLoad] called");
        }
    });

    // Hook all methods of a class
    var className = "SecretManager";
    var methods = ObjC.classes[className].$ownMethods;
    methods.forEach(function(method) {
        console.log("[HOOK] " + className + " " + method);
        try {
            Interceptor.attach(ObjC.classes[className][method].implementation, {
                onEnter: function(args) {
                    console.log("[OBJC] " + className + " " + method + " called");
                    if (method.indexOf(":") !== -1) {
                        // Method takes arguments
                        for (var i = 2; i < args.length; i++) {
                            try {
                                console.log("  arg" + (i-2) + ": " + ObjC.Object(args[i]).toString());
                            } catch(e) {
                                console.log("  arg" + (i-2) + ": " + args[i]);
                            }
                        }
                    }
                },
                onLeave: function(retval) {
                    try {
                        console.log("  ret: " + ObjC.Object(retval).toString());
                    } catch(e) {
                        console.log("  ret: " + retval);
                    }
                }
            });
        } catch(e) {}
    });
}
```

---

## 3. Tool Deep-Dives

### 3A: otool
```bash
# Header info
otool -h /path/to/binary

# Load commands (most important)
otool -l /path/to/binary

# Linked libraries
otool -L /path/to/binary

# Text section disassembly
otool -tV /path/to/binary

# Data section
otool -d /path/to/binary

# Obj-C metadata
otool -oV /path/to/binary

# Combined: segments + sections + symbols
otool -l /path/to/binary | grep -A5 "sectname"
```

### 3B: class-dump
```bash
# Install
brew install class-dump

# Generate headers
class-dump -H /path/to/binary -o /tmp/headers/

# Dump to stdout
class-dump /path/to/binary

# Show only class names
class-dump /path/to/binary | grep "^@interface"

# Dump specific class
class-dump /path/to/binary | grep -A20 "ClassName"
```

### 3C: nm (Symbol Analysis)
```bash
# All symbols
nm /path/to/binary

# Defined symbols only
nm -gU /path/to/binary         # Global + defined only

# Demangled C++
nm -gU -C /path/to/binary

# Obj-C classes
nm /path/to/binary | grep "_OBJC_CLASS_\$_"

# Sort by address
nm -n /path/to/binary

# Dynamic symbols from dylib
nm -gU /path/to/lib.dylib
```

### 3D: lipo (Universal Binary Management)
```bash
# List architectures in fat binary
lipo -info /path/to/binary
# Output: Non-fat file: /path/to/binary is architecture: x86_64
# Or:     Architectures in the fat file: /path/to/binary are: x86_64 arm64

# Extract single architecture
lipo -extract arm64 /path/to/binary -output binary_arm64

# Thin to single architecture
lipo -thin arm64 /path/to/binary -output binary_arm64

# Create fat binary
lipo -create binary_x86_64 binary_arm64 -output binary_universal
```

### 3E: codesign
```bash
# Verify signature
codesign -v /path/to/binary
codesign -vvv /path/to/binary     # Verbose

# Display signing info
codesign -dvvv /path/to/binary

# Display entitlements
codesign -d --entitlements :- /path/to/binary

# Display code directory
codesign -dvvvv /path/to/binary

# Check notarization
spctl --assess --type execute /path/to/binary
```

### 3F: dyld_info
```bash
# Rebase and binding info
dyld_info -rebase /path/to/binary
dyld_info -bind /path/to/binary
dyld_info -weak_bind /path/to/binary
dyld_info -lazy_bind /path/to/binary
dyld_info -export /path/to/binary

# All info
dyld_info -all /path/to/binary
```

### 3G: LLDB
```bash
# Start debugging
lldb /path/to/binary

# Set breakpoint
breakpoint set -n main
breakpoint set -a 0x100001234
breakpoint set -r "validate"       # Regex breakpoint

# Run
run
run -arg1 -arg2

# Step
next           # Step over (source)
step           # Step into (source)
nexti          # Step over (instruction)
stepi          # Step into (instruction)

# Examine
dis -p         # Disassemble at PC
dis -n 20      # Next 20 instructions
frame variable # Local variables
image list     # Loaded images/libraries
memory read 0x100001000   # Read memory
x/20i $rip     # GDB-compatible disassembly

# Obj-C debugging
po [[UIApplication sharedApplication] delegate]     # Print Obj-C object
po [NSString stringWithFormat:@"%@", someObj]
expr -l objc -O -- someObject

# Scripting (Python)
script
import lldb
target = lldb.debugger.GetSelectedTarget()
process = target.GetProcess()
thread = process.GetSelectedThread()
frame = thread.GetSelectedFrame()
print(frame.FindVariable("someVar"))
```

### 3H: DTrace
```bash
# List available probes
sudo dtrace -l | head -50

# Trace all function entries in a process
sudo dtrace -n 'pid$target:::entry' -p <PID>

# Trace specific function
sudo dtrace -n 'pid$target::validate_license:entry' -p <PID>

# Trace with arguments
sudo dtrace -n 'pid$target::open:entry { printf("%s", copyinstr(arg0)); }' -p <PID>

# Trace Obj-C method calls
sudo dtrace -n 'objc$target::-[* *license*]:entry { printf("%s", probemod); }' -p <PID>

# Trace system calls
sudo dtrace -n 'syscall::open:entry { printf("%s", copyinstr(arg0)); }'
```

### 3I: Frida (macOS)
```bash
# List processes
frida-ps

# Attach to process
frida -n "AppName"

# Attach by PID
frida -p 1234

# Spawn and attach
frida -f /path/to/binary

# With script
frida -n "AppName" -l hook.js
```

---

## 4. Swift Binary Analysis

```bash
# Swift binaries have additional metadata sections
# __swift5_typeref, __swift5_reflstr, __swift5_fieldmd, __swift5_proto, __swift5_types

# Demangle Swift symbols
swift-demangle < mangled_symbols.txt

# Find Swift types
nm /path/to/binary | swift-demangle | grep "struct\|class\|enum"

# Ghidra Swift analysis
# Use Ghidra's Swift analysis extension (File → Configure → Swift)

# Frida Swift hooking (limited - works better with @objc exposed methods)
if (ObjC.available) {
    // Hook @objc-exposed Swift methods same as Obj-C
    var SwiftClass = ObjC.classes.SwiftViewController;
    // ...
}
```

---

## 5. Anti-RE Techniques & Bypass

### Code Signing Enforcement
```bash
# macOS requires valid code signatures for most binaries
# SIP (System Integrity Protection) enforces this

# Check SIP status
csrutil status

# Disable SIP (requires Recovery Mode):
# 1. Reboot into Recovery (Cmd+R on boot)
# 2. Terminal: csrutil disable
# 3. Reboot

# Remove code signature (for modification)
codesign --remove-signature /path/to/binary

# Re-sign after modification
codesign -s - --force --deep /path/to/binary    # Ad-hoc sign
codesign -s "Developer ID" /path/to/binary       # Sign with cert

# Bypass library validation (allows unsigned dylib injection)
# Disable: csrutil disable
# Or use DYLD_INSERT_LIBRARIES with SIP-disabled system
```

### Hardened Runtime
```bash
# Check if hardened runtime is enabled
codesign -dvvv /path/to/binary | grep "Runtime"

# Hardened runtime blocks:
# - DYLD_INSERT_LIBRARIES
# - Task_for_pid
# - Unsigned code execution
# - Kernel debugging

# Bypass:
# 1. Re-sign without hardened runtime
codesign --remove-signature /path/to/binary
codesign -s - --force /path/to/binary

# 2. Use entitlements to allow debugging
cat > debug.entitlements <<'XML'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.get-task-allow</key>
    <true/>
    <key>com.apple.security.cs.allow-unsigned-executable-memory</key>
    <true/>
    <key>com.apple.security.cs.allow-dyld-environment-variables</key>
    <true/>
    <key>com.apple.security.cs.disable-library-validation</key>
    <true/>
</dict>
</plist>
XML
codesign -s - --force --entitlements debug.entitlements /path/to/binary
```

### AMFI (Apple Mobile File Integrity)
```bash
# AMFI enforces code signing on iOS and increasingly on macOS
# Bypass requires: checkra1n/unc0ver (iOS) or SIP disable (macOS)

# On macOS, check AMFI boot argument:
sudo nvram boot-args="amfi_get_out_of_my_way=1"  # Disable AMFI (SIP must be off)
```

### DYLD_INSERT_LIBRARIES Hooking
```bash
# Create hook dylib
cat > hook.m <<'OBJC'
#import <Foundation/Foundation.h>
__attribute__((constructor))
static void hook_init(void) {
    NSLog(@"[HOOK] Library injected successfully");
}
OBJC

# Compile
clang -dynamiclib -framework Foundation -o hook.dylib hook.m

# Inject
DYLD_INSERT_LIBRARIES=./hook.dylib /path/to/binary

# Note: Blocked by hardened runtime and SIP
# Must re-sign with com.apple.security.cs.allow-dyld-environment-variables
```

---

## 6. App Sandbox Analysis

```bash
# Check sandbox profile
codesign -d --entitlements :- /path/to/binary | plutil -p -

# Common entitlements to check:
# com.apple.security.app-sandbox → Sandboxed
# com.apple.security.network.client → Network access
# com.apple.security.files.user-selected.read-only → File read
# com.apple.security.files.user-selected.read-write → File write
# com.apple.security.device.camera → Camera access
# com.apple.security.personal-information.location → Location
# com.apple.security.keychain → Keychain access

# Sandbox profile of running app
sandbox-exec -p /path/to/profile /path/to/binary

# Monitor sandbox denials
log stream --predicate 'subsystem == "com.apple.sandbox"' --level debug
```

---

## 7. Keychain Data Extraction

```bash
# List keychains
security list-keychains

# Dump all keychain items (requires user approval on macOS)
security dump-keychain -d ~/Library/Keychains/login.keychain-db

# Find specific items
security find-generic-password -s "ServiceName" -a "AccountName" -w  # -w = password

# Dump with keychain-dumper (iOS/jailbroken)
# https://github.com/ptoomey3/keychain-dumper
keychain_dumper > keychain_dump.txt

# With Frida (iOS)
frida -U -n "TargetApp" -e '
var SecItemCopyMatching = Module.findExportByName("Security","SecItemCopyMatching");
Interceptor.attach(SecItemCopyMatching, {
    onEnter: function(args) { console.log("Keychain query: " + ObjC.Object(args[0]).toString()); },
    onLeave: function(retval) { if(retval.toInt32()===0) console.log("Result: " + ObjC.Object(args[1]).toString()); }
});
'
```

---

## 8. Complete macOS Triage Workflow

```bash
#!/bin/bash
# macOS Mach-O triage
BINARY="$1"

echo "=== FILE INFO ==="
file "$BINARY"

echo -e "\n=== FAT BINARY CHECK ==="
lipo -info "$BINARY" 2>/dev/null || echo "Not a fat binary"

echo -e "\n=== MACH-O HEADER ==="
otool -h "$BINARY"

echo -e "\n=== LOAD COMMANDS ==="
otool -l "$BINARY" | grep -A4 "LC_"

echo -e "\n=== LINKED LIBRARIES ==="
otool -L "$BINARY"

echo -e "\n=== CODE SIGNING ==="
codesign -dvvv "$BINARY" 2>&1

echo -e "\n=== ENTITLEMENTS ==="
codesign -d --entitlements :- "$BINARY" 2>&1

echo -e "\n=== EXPORTED SYMBOLS ==="
nm -gU "$BINARY" 2>/dev/null | head -50

echo -e "\n=== OBJC CLASSES ==="
nm "$BINARY" 2>/dev/null | grep "_OBJC_CLASS" | head -30

echo -e "\n=== DYLD BINDINGS ==="
dyld_info -bind "$BINARY" | head -30

echo -e "\n=== STRINGS (notable) ==="
strings "$BINARY" | grep -iE "http|https|password|key|secret|token|api|\.plist|\.dylib" | head -50

echo -e "\n=== INIT FUNCTIONS ==="
otool -l "$BINARY" | grep -A2 "__mod_init_func\|__init_offsets"

echo -e "\n=== ENTROPY ==="
python3 -c "
import math,sys
d=open(sys.argv[1],'rb').read(); s=len(d)
e=-sum((d.count(b)/s)*math.log2(d.count(b)/s) for b in set(d)) if s else 0
print(f'Overall entropy: {e:.4f}/8.0000 ({\"PACKED\" if e>7.0 else \"NORMAL\"})')
" "$BINARY"
```
