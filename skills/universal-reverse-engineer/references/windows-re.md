# Windows PE Reverse Engineering Reference

## 1. PE Format Internals

### PE Structure Overview
```
+-------------------+
| DOS Header        |  0x00 - MZ signature
| (64 bytes)        |  0x3C - e_lfanew (offset to PE signature)
+-------------------+
| DOS Stub          |  "This program cannot be run in DOS mode."
| (variable)        |
+-------------------+
| PE Signature      |  "PE\0\0" (0x00004550)
+-------------------+
| COFF Header       |  Machine, NumberOfSections, TimeDateStamp
| (20 bytes)        |  SizeOfOptionalHeader, Characteristics
+-------------------+
| Optional Header   |
|   Standard Fields |  Magic (0x10B=PE32, 0x20B=PE32+)
|   Windows Fields  |  ImageBase, SectionAlignment, FileAlignment
|   Data Directories|  16 entries (Import, Export, Resource, etc.)
+-------------------+
| Section Headers   |
|   .text           |  Executable code
|   .data           |  Initialized data
|   .rdata          |  Read-only data (imports, strings, constants)
|   .rsrc           |  Resources (icons, dialogs, strings)
|   .reloc          |  Relocation table
|   .idata          |  Import tables
|   .edata          |  Export tables
|   .tls            |  Thread-local storage
|   .gfids          |  Guard function IDs (CFG)
+-------------------+
| Section Data      |
+-------------------+
```

### DOS Header (key fields)
```
Offset  Size  Field        Description
0x00    2     e_magic      "MZ" (0x5A4D)
0x3C    4     e_lfanew     Offset to PE signature
```

### COFF Header
```
Offset  Size  Field               Description
0x00    4     Machine             0x14C=i386, 0x8664=AMD64, 0xAA64=ARM64
0x04    2     NumberOfSections
0x06    4     TimeDateStamp       Unix timestamp
0x0A    4     PointerToSymbolTable
0x0E    4     NumberOfSymbols
0x12    2     SizeOfOptionalHeader
0x14    2     Characteristics     0x0002=EXECUTABLE_IMAGE, 0x0020=LARGE_ADDRESS_AWARE, 0x0100=32BIT, 0x2000=DLL
```

### Optional Header Data Directories
```
Index  Name                    Description
0      Export Table            Functions exported by this DLL/EXE
1      Import Table            DLLs and functions imported
2      Resource Table          .rsrc section
3      Exception Table         .pdata section (x64)
4      Certificate Table       Authenticode signature
5      Base Relocation Table   .reloc section
6      Debug Directory         PDB path, debug info
7      Architecture            Architecture-specific data
8      Global Ptr              Global pointer register value
9      TLS Table               Thread-local storage
10     Load Config Table       Security cookies, CFG, SafeSEH
11     Bound Import            Pre-bound imports
12     IAT                     Import Address Table
13     Delay Import Descriptor Delay-loaded DLLs
14     CLR Header              .NET metadata
15     Reserved
```

### Import Table Structure (IAT)
```
IMAGE_IMPORT_DESCRIPTOR (per DLL):
  +0x00  OriginalFirstThunk   → RVA to Import Lookup Table (ILT)
  +0x0C  Name                 → RVA to DLL name string
  +0x10  FirstThunk           → RVA to Import Address Table (IAT)

Before resolution:
  ILT[i] → RVA to IMAGE_IMPORT_BY_NAME (Hint + Name)
  IAT[i] → Same as ILT[i]

After resolution:
  IAT[i] → Actual function address in memory
  ILT[i] → Still points to name (intact)

API hashing: some malware replaces names with hash values
  Common hash algorithms: CRC32, DJB2, ROR13
```

### Section Flags
| Flag | Value | Meaning |
|------|-------|---------|
| IMAGE_SCN_MEM_EXECUTE | 0x20000000 | Executable |
| IMAGE_SCN_MEM_READ | 0x40000000 | Readable |
| IMAGE_SCN_MEM_WRITE | 0x80000000 | Writable |
| IMAGE_SCN_CNT_CODE | 0x00000020 | Contains code |
| IMAGE_SCN_CNT_INITIALIZED_DATA | 0x00000040 | Contains initialized data |
| IMAGE_SCN_CNT_UNINITIALIZED_DATA | 0x00000080 | Contains uninitialized data |

---

## 2. .NET CLR Internals

### CLR Header
```
Offset  Size  Field               Description
0x00    4     cb                   Header size (72 bytes)
0x04    2     MajorRuntimeVersion  Minimum CLR version
0x06    2     MinorRuntimeVersion
0x08    8     MetaData             RVA and Size of metadata
0x10    4     Flags                COMIMAGE_FLAGS_IL_ONLY(1), COMIMAGE_FLAGS_32BITREQUIRED(2)
0x14    4     EntryPointToken      Method token or NULL
0x18    8     Resources            RVA and Size of managed resources
0x20    8     StrongNameSignature  RVA and Size of strong name
0x28    8     CodeManagerTable     Always 0
0x30    8     VTableFixups         RVA and Size
0x38    8     ExportAddressTableJumps
0x40    8     ManagedNativeHeader  Always 0
```

### .NET Metadata Streams
```
#~       → Metadata tables (TypeDef, MethodDef, FieldDef, etc.)
#Strings → String heap (names)
#Blob    → Blob heap (signatures, constants)
#GUID    → GUID heap (Module MVID, etc.)
#US      → User string heap (literal strings in code)
```

### Key Metadata Tables
| Table | Index | Content |
|-------|-------|---------|
| Module | 0x00 | Module definition |
| TypeRef | 0x01 | References to external types |
| TypeDef | 0x02 | Type definitions |
| FieldPtr | 0x03 | Field pointer table |
| Field | 0x04 | Field definitions |
| MethodPtr | 0x05 | Method pointer table |
| MethodDef | 0x06 | Method definitions |
| Param | 0x08 | Parameter definitions |
| InterfaceImpl | 0x09 | Interface implementations |
| MemberRef | 0x0A | Member references |
| Constant | 0x0B | Constant values |
| CustomAttribute | 0x0C | Custom attributes |
| Assembly | 0x20 | Assembly definition |
| AssemblyRef | 0x23 | Assembly references |

---

## 3. Tool Deep-Dives

### 3A: Ghidra (Windows PE)
```bash
# Headless analysis
analyzeHeadless /tmp/project proj -import malware.exe -overwrite

# With post-script for IAT reconstruction
analyzeHeadless /tmp/project proj -import malware.exe \
  -postScript /dev/stdin <<'PY'
from ghidra.program.model.symbol import SymbolType
from ghidra.program.model.mem import Memory
# List all imports
listing = currentProgram.getListing()
st = currentProgram.getSymbolTable()
for ext in st.getExternalEntryPointIterator():
    print(f"IMPORT: {ext}")
# Check .NET
block = currentProgram.getMemory().getBlock(".text")
print(f"Text section: {block.getStart()} - {block.getEnd()}")
PY
```

### 3B: x64dbg
```
# Basic debugging workflow
1. File → Open → target.exe (or drag & drop)
2. Set breakpoint: bp <address> or bp CreateFileW
3. Run: F9
4. Step over: F8, Step into: F7
5. View → Memory Map, Symbols, References

# Key command-line commands:
bp CreateFileW                   # Break on API
bp LoadLibraryA                  # Break on DLL load
bph <addr> x                     # Hardware breakpoint (execute)
bph <addr> w                     # Hardware breakpoint (write)
bpc                              # Clear all breakpoints

# Conditional breakpoints
bp CreateFileW
SetBreakpointCondition CreateFileW, 0  # Always break
# Or in command: bpcond CreateFileW, "utf8(arg1).contains('config')"

# Logging breakpoints
SetBreakpointLog CreateFileW, "CreateFileW: {utf8(arg1)}"

# Memory breakpoints
bpm <addr>, 1, w                 # Break on write to address

# ScyllaHide integration (anti-anti-debug)
# Plugins → ScyllaHide → Options:
#   - Enable: NtSetInformationThread, OutputDebugString, GetTickCount, etc.
#   - Select hook type: DLL Injection or Debug API

# Dumping process
# Right-click in Memory Map → Dump to file
# Or: savedata C:\dump.bin, <addr>, <size>

# Import reconstruction (Scylla)
# Plugins → Scylla
# 1. Attach to process (or use IAT Autosearch)
# 2. IAT Autosearch → finds IAT start/size
# 3. Get Imports → resolves all imports
# 4. Fix Dump → applies imports to dumped binary
```

### 3C: ILSpy (.NET Decompiler)
```bash
# Install
# Download from https://github.com/icsharpcode/ILSpy/releases
# Or: dotnet tool install --global ilspycmd

# Command-line decompilation
ilspycmd target.exe > decompiled.cs
ilspycmd target.dll > decompiled.cs

# Decompile specific type
ilspycmd -t Namespace.ClassName target.exe

# List types
ilspycmd -l target.exe

# Decompile to project
ilspycmd -p -o output_dir target.exe
```

### 3D: de4dot (.NET Deobfuscator)
```bash
# Install
# Download from https://github.com/de4dot/de4dot/releases

# Auto-detect and deobfuscate
de4dot target.exe -o cleaned.exe

# Force specific obfuscator
de4dot -f target.exe --keep-types -o cleaned.exe

# Supported obfuscators (auto-detected):
# - dotfuscator
# - .NET Reactor
# - Crypto Obfuscator
# - SmartAssembly
# - CodeVeil
# - CodeWall
# - Eazfuscator.NET
# - Agile.NET (CliSecure)
# - Babel.NET
# - Confuser
# - ConfuserEx
# -dotNETGuard
# - Mpress
# - Rummage
# And 20+ more

# List detected obfuscator
de4dot target.exe --detect-only

# Rename obfuscated symbols
de4dot target.exe --rename-params -o cleaned.exe
```

### 3E: ScyllaHide & HyperHide
```
# ScyllaHide (x64dbg plugin)
# https://github.com/x64dbg/ScyllaHide
# Installation: Copy ScyllaHide.dp32/64 to x64dbg/plugins/

# Options (right-click → ScyllaHide Options):
# Basic:
#   ☑ NtSetInformationThread      (hide from debugger)
#   ☑ OutputDebugString            (filter debug output)
#   ☑ GetTickCount                (timing anti-debug)
#   ☑ GetLocalTime/GetSystemTime  (timing anti-debug)
#   ☑ QueryPerformanceCounter     (timing anti-debug)
# Advanced:
#   ☑ IsDebuggerPresent           (PEB.BeingDebugged)
#   ☑ CheckRemoteDebuggerPresent
#   ☑ NtQueryInformationProcess   (ProcessDebugPort, ProcessDebugObjectHandle)
#   ☑ NtQuerySystemInformation    (SystemKernelDebuggerInformation)
#   ☑ CloseHandle (invalid handle)
#   ☑ FindWindowW/A               (anti-debugger window)
#   ☑ GetProcAddress              (anti-debug API resolution)
#   ☑ BlockInput                  (prevent input blocking)

# HyperHide (alternative, ring-0 hiding)
# https://github.com/mefistotelis/HyperHide
# Uses hypervisor to hide debugger at CPU level
# Harder for malware to detect than ScyllaHide
```

### 3F: API Monitor
```
# https://www.rohitab.com/apimonitor
# Monitor API calls in real-time

# Setup:
# 1. Select API filters (e.g., File, Network, Registry, Process)
# 2. Monitor → Start → select target process
# 3. All API calls logged with parameters and return values

# Key monitoring categories:
# - Kernel32: CreateFile, ReadFile, WriteFile, VirtualAlloc, CreateProcess
# - Advapi32: RegOpenKey, RegQueryValue, CryptEncrypt
# - WinINet/WinHTTP: HttpOpenRequest, HttpSendRequest
# - WS2_32: connect, send, recv, WSASocket
# - Ntdll: NtCreateFile, NtReadFile, NtQueryInformationProcess
```

### 3G: Process Monitor (Procmon)
```
# https://docs.microsoft.com/en-us/sysinternals/downloads/procmon

# Filters:
# Process Name | is | target.exe | Include
# Operation | is | CreateFile | Include
# Operation | is | RegOpenKey | Include
# Operation | is | TCP Connect | Include

# Key features:
# - File system activity
# - Registry activity
# - Network activity
# - Process/thread activity
# - Boot logging (via Procmon boot log)
```

---

## 4. x64dbg Scripting

```
// Auto-analyze script: find OEP after unpacking
// Save as find_oep.txt, run: scriptload find_oep.txt

// Step 1: Set breakpoints on common API calls
bp CreateProcessInternalW
bp VirtualAlloc
bp VirtualProtect

// Step 2: Run until VirtualProtect (common at unpacking end)
run

// Step 3: When hit, check return address
log "VirtualProtect called from {ret}"

// Step 4: Set breakpoint on return
bph ret, x

// Step 5: Continue
run

// Step 6: We should be at OEP
log "Possible OEP: {cip}"
msg "Possible OEP found! Check current address."
```

### IDAPython Scripting
```python
# Run in IDA: File → Script file
import idautils
import idc
import idaapi

# List all functions
for func_ea in idautils.Functions():
    func_name = idc.get_func_name(func_ea)
    print(f"0x{func_ea:08X}: {func_name}")

# Rename function
idc.set_name(0x401000, "decrypt_config")

# Add comment
idc.set_cmt(0x401000, "This is the main decrypt function", 0)  # 0=regular, 1=repeatable

# Find cross-references to address
for xref in idautils.XrefsTo(0x401000):
    print(f"Xref from 0x{xref.frm:08X} type={xref.type}")

# Find cross-references from address
for xref in idautils.XrefsFrom(0x401000):
    print(f"Xref to 0x{xref.to:08X} type={xref.type}")

# Search for byte pattern
pattern = "48 8B 05 ?? ?? ?? ?? 48 85 C0"  # mov rax, [rip+??]; test rax, rax
ea = idc.find_binary(0, idc.SEARCH_DOWN, pattern)
if ea != idc.BADADDR:
    print(f"Pattern found at 0x{ea:08X}")

# Extract all strings
for string in idautils.Strings():
    print(f"0x{string.ea:08X}: {string}")

# Get import table
import ida_nalt
ni = ida_nalt.get_import_module_qty()
for i in range(ni):
    name = ida_nalt.get_import_module_name(i)
    print(f"Import module: {name}")
    def imp_cb(ea, name, ordinal):
        print(f"  0x{ea:08X}: {name} (ordinal: {ordinal})")
        return True
    ida_nalt.enum_import_names(i, imp_cb)

# Find crypto constants
crypto_constants = {
    0x67452301: "MD5/SHA1 init",
    0x6A09E667: "SHA-256 init",
    0xBB67AE85: "SHA-256 init H1",
    0x9E3779B9: "TEA/XTEA delta",
    0x61707865: "ChaCha20/Salsa20",
    0x3320646E: "ChaCha20",
    0x5BE0CD19: "SHA-512 init",
}
for seg_ea in idautils.Segments():
    seg = idaapi.getseg(seg_ea)
    for head in idautils.Heads(seg.start_ea, seg.end_ea):
        val = idc.get_wide_dword(head)
        if val in crypto_constants:
            print(f"0x{head:08X}: Crypto constant {hex(val)} = {crypto_constants[val]}")
```

---

## 5. API Hashing Resolution

Malware often uses API hashing to hide imported functions:

```python
# Common API hash algorithms

def ror13_hash(name):
    """ROR13 hash (used by Shellcode, Carberp, etc.)"""
    h = 0
    for c in name.encode('ascii'):
        h = ((h >> 13) | (h << 19)) & 0xFFFFFFFF
        h = (h + c) & 0xFFFFFFFF
    return h

def djb2_hash(name):
    """DJB2 hash (used by some malware families)"""
    h = 5381
    for c in name.encode('ascii'):
        h = ((h * 33) + c) & 0xFFFFFFFF
    return h

def crc32_hash(name):
    """CRC32 hash"""
    import zlib
    return zlib.crc32(name.encode('ascii')) & 0xFFFFFFFF

# Build lookup table from known API names
import pefile

def resolve_api_hash(hash_value, hash_func, pe_path=None):
    """Resolve API hash to function name"""
    # Common Windows API names
    apis = [
        "CreateFileA", "CreateFileW", "WriteFile", "ReadFile",
        "VirtualAlloc", "VirtualProtect", "CreateProcessA",
        "LoadLibraryA", "GetProcAddress", "NtCreateFile",
        "NtReadFile", "NtWriteFile", "NtAllocateVirtualMemory",
        # Add more as needed
    ]

    for api in apis:
        if hash_func(api) == hash_value:
            return api

    # If PE provided, extract exports
    if pe_path:
        pe = pefile.PE(pe_path)
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            name = exp.name.decode('ascii') if exp.name else ""
            if name and hash_func(name) == hash_value:
                return name
    return None
```

---

## 6. Anti-RE Techniques & Bypass

### IsDebuggerPresent
```c
// Detection: reads PEB.BeingDebugged
// Bypass: Set PEB.BeingDebugged = 0
```
**x64dbg:** ScyllaHide handles this automatically
**Frida:**
```javascript
Interceptor.attach(Module.findExportByName("kernel32.dll","IsDebuggerPresent"), {
    onLeave: function(retval) { retval.replace(0); }
});
```
**Manual:** In x64dbg command: `SetByte(fs:[30], 0)` (32-bit) or `SetByte(gs:[60], 0)` (64-bit)

### NtQueryInformationProcess
```c
// Detection: ProcessDebugPort (7), ProcessDebugObjectHandle (0x1E), ProcessDebugFlags (0x1F)
// Bypass:
```
**Frida:**
```javascript
var NtQIP = Module.findExportByName("ntdll.dll","NtQueryInformationProcess");
Interceptor.attach(NtQIP, {
    onEnter: function(args) {
        this.infoClass = args[1].toInt32();
        this.infoPtr = args[2];
    },
    onLeave: function(retval) {
        if (this.infoClass === 7) {          // ProcessDebugPort
            this.infoPtr.writeU32(0);
        } else if (this.infoClass === 0x1E) { // ProcessDebugObjectHandle
            this.infoPtr.writeU32(0);
        } else if (this.infoClass === 0x1F) { // ProcessDebugFlags
            this.infoPtr.writeU32(1);         // 1 = no debugger
        }
    }
});
```

### CheckRemoteDebuggerPresent
```javascript
Interceptor.attach(Module.findExportByName("kernel32.dll","CheckRemoteDebuggerPresent"), {
    onLeave: function(retval) {
        // bDebuggerPresent is second arg, pointed to by args[1]
        // Write 0 to the BOOL pointer
        this.context.rdx.writeU32(0);  // rcx=process handle, rdx=pbDebuggerPresent
    }
});
```

### Timing Checks (rdtsc)
```javascript
// Hook GetTickCount
Interceptor.attach(Module.findExportByName("kernel32.dll","GetTickCount"), {
    onLeave: function(retval) { retval.replace(0x12345678); }  // Return consistent value
});
// Hook QueryPerformanceCounter
Interceptor.attach(Module.findExportByName("kernel32.dll","QueryPerformanceCounter"), {
    onLeave: function(retval) {
        // Keep value consistent between calls
    }
});
```

### Hardware Breakpoint Detection
```c
// Detection: Check DR0-DR7 registers via GetThreadContext
// Bypass: Hook GetThreadContext to zero DR registers
```
```javascript
Interceptor.attach(Module.findExportByName("kernel32.dll","GetThreadContext"), {
    onLeave: function(retval) {
        var ctx = this.context.rdx;  // LPCONTEXT
        // Zero DR0-DR3 in CONTEXT structure
        // Offset varies by architecture
    }
});
```

### Packing (UPX/Themida/VMProtect)

#### UPX Unpacking
```bash
# Easy case
upx -d packed.exe -o unpacked.exe

# If UPX headers modified (common anti-UPX):
# 1. Find UPX markers in hex editor: "UPX0", "UPX1", "UPX!"
# 2. Restore original markers
# 3. Try upx -d again
# OR manual unpacking:
#   - Set breakpoint on VirtualProtect
#   - Run until second call (end of unpacking)
#   - Dump with Scylla
```

#### Themida/VMProtect Manual Unpacking
```
1. Load in x64dbg with ScyllaHide enabled
2. Set breakpoints:
   bp VirtualProtect
   bp VirtualAlloc
3. Run (F9) - let unpacker decompress
4. After several hits, look for transition from unpacker stub to real code
5. Signs of OEP:
   - Section with RWX permissions changed to RX
   - Call to CRT init functions (___security_init_cookie, __initterm)
   - Standard function prologue: push rbp; mov rbp, rsp; sub rsp, XX
6. Once at OEP, use Scylla to dump:
   - IAT Autosearch
   - Get Imports
   - Fix Dump
```

### Anti-Dump Techniques
```
// SizeOfImage mismatch: unpacker modifies PE header in memory
// Bypass: Manually correct SizeOfImage in dump

// Stolen bytes: unpacker erases entry point bytes
// Bypass: Reconstruct from IAT/data references, or trace original code

// NtUnmapViewOfSection: unmaps sections after use
// Bypass: Dump early before unmap, or hook NtUnmapViewOfSection
```

---

## 7. Resource Analysis (.rsrc section)

```python
import pefile

pe = pefile.PE("target.exe")

if hasattr(pe, 'DIRECTORY_ENTRY_RESOURCE'):
    def dump_resources(entry, level=0):
        if hasattr(entry, 'directory'):
            for e in entry.directory.entries:
                name = e.name if e.name else f"ID:{e.id}"
                print("  " * level + f"Type: {name}")
                if hasattr(e, 'directory'):
                    dump_resources(e, level + 1)
        elif hasattr(entry, 'data'):
            print("  " * level + f"Offset: {entry.data.struct.OffsetToData} Size: {entry.data.struct.Size}")

    for res_type in pe.DIRECTORY_ENTRY_RESOURCE.entries:
        type_name = res_type.name if res_type.name else {
            1: "RT_CURSOR", 2: "RT_BITMAP", 3: "RT_ICON", 4: "RT_MENU",
            5: "RT_DIALOG", 6: "RT_STRING", 7: "RT_FONTDIR", 8: "RT_FONT",
            9: "RT_ACCELERATOR", 10: "RT_RCDATA", 11: "RT_MESSAGETABLE",
            12: "RT_GROUP_CURSOR", 14: "RT_GROUP_ICON", 16: "RT_VERSION",
            24: "RT_MANIFEST"
        }.get(res_type.id, f"RT_UNKNOWN({res_type.id})")
        print(f"\nResource Type: {type_name}")
        dump_resources(res_type)
```

---

## 8. Registry Analysis for Persistence

```bash
# Common persistence locations
# Run keys
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Run"
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce"
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce"

# Services
reg query "HKLM\SYSTEM\CurrentControlSet\Services" /s | findstr "ImagePath"

# Scheduled tasks
schtasks /query /fo LIST /v

# COM hijacking
reg query "HKCU\CLSID" /s
reg query "HKLM\SOFTWARE\Classes\CLSID" /s | findstr "InprocServer32"

# AppInit_DLLs (DLL injection)
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows" /v AppInit_DLLs

# Image File Execution Options (debugger injection)
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options" /s

# LSA notification packages
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v "Notification Packages"

# Winlogon
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v Shell
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v Userinit
```

---

## 9. Complete Windows PE Triage Workflow

```python
#!/usr/bin/env python3
"""Windows PE triage script using pefile"""
import pefile
import sys
import hashlib

def triage_pe(filepath):
    pe = pefile.PE(filepath)

    print("=== PE HEADER ===")
    print(f"Machine: {hex(pe.FILE_HEADER.Machine)}")
    machine_map = {0x14C:'i386', 0x8664:'AMD64', 0xAA64:'ARM64', 0x1C0:'ARM'}
    print(f"Architecture: {machine_map.get(pe.FILE_HEADER.Machine, 'Unknown')}")
    print(f"Sections: {pe.FILE_HEADER.NumberOfSections}")
    print(f"Timestamp: {pe.FILE_HEADER.TimeDateStamp}")
    print(f"Characteristics: {hex(pe.FILE_HEADER.Characteristics)}")
    is_dll = bool(pe.FILE_HEADER.Characteristics & 0x2000)
    print(f"Type: {'DLL' if is_dll else 'EXE'}")

    print("\n=== OPTIONAL HEADER ===")
    print(f"ImageBase: {hex(pe.OPTIONAL_HEADER.ImageBase)}")
    print(f"EntryPoint: {hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)}")
    print(f"Subsystem: {pe.OPTIONAL_HEADER.Subsystem}")

    print("\n=== SECURITY FLAGS ===")
    dll_chars = pe.OPTIONAL_HEADER.DllCharacteristics
    print(f"NX/DEP: {bool(dll_chars & 0x100)}")
    print(f"ASLR: {bool(dll_chars & 0x40)}")
    print(f"CFG: {bool(dll_chars & 0x4000)}")
    print(f"Force Integrity: {bool(dll_chars & 0x80)}")
    print(f"Isolation: {not bool(dll_chars & 0x200)}")

    print("\n=== SECTIONS ===")
    for section in pe.sections:
        name = section.Name.decode('utf-8','replace').rstrip('\x00')
        entropy = section.get_entropy()
        flags = []
        if section.Characteristics & 0x20000000: flags.append("X")
        if section.Characteristics & 0x40000000: flags.append("R")
        if section.Characteristics & 0x80000000: flags.append("W")
        print(f"  {name:10s} VA:{hex(section.VirtualAddress):10s} "
              f"Size:{section.SizeOfRawData:8d} Entropy:{entropy:.2f} "
              f"Flags:{'/'.join(flags)} {'[PACKED]' if entropy > 7.0 else ''}")

    print("\n=== IMPORTS ===")
    if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll_name = entry.dll.decode('utf-8','replace')
            print(f"  {dll_name}")
            for imp in entry.imports[:10]:
                name = imp.name.decode('utf-8','replace') if imp.name else f"ord({imp.ordinal})"
                print(f"    {name}")
            if len(entry.imports) > 10:
                print(f"    ... and {len(entry.imports)-10} more")

    print("\n=== EXPORTS ===")
    if hasattr(pe, 'DIRECTORY_ENTRY_EXPORT'):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols[:20]:
            name = exp.name.decode('utf-8','replace') if exp.name else f"ord({exp.ordinal})"
            print(f"  {name} @ {hex(exp.address)}")

    print("\n=== .NET CHECK ===")
    if hasattr(pe, 'DIRECTORY_ENTRY_COM_DESCRIPTOR'):
        print("  .NET assembly detected!")
        clr = pe.DIRECTORY_ENTRY_COM_DESCRIPTOR
        print(f"  CLR MetaData RVA: {hex(clr.struct.MetaDataRVA)}")
        print(f"  Flags: {hex(clr.struct.Flags)}")

    print("\n=== HASHES ===")
    with open(filepath, 'rb') as f:
        data = f.read()
    print(f"  MD5:    {hashlib.md5(data).hexdigest()}")
    print(f"  SHA256: {hashlib.sha256(data).hexdigest()}")

    pe.close()

if __name__ == "__main__":
    triage_pe(sys.argv[1])
```
