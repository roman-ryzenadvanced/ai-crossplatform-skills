# Linux/ELF Reverse Engineering Reference

## 1. ELF Format Internals

### ELF Header (64-bit)
```
Offset  Size  Field               Value/Description
0x00    16    e_ident             Magic: 7F 45 4C 46 + class(32/64) + endian + version + OS/ABI
0x10    2     e_type              ET_EXEC(2), ET_DYN(3), ET_REL(1), ET_CORE(4)
0x12    2     e_machine           EM_X86_64(62), EM_ARM(40), EM_AARCH64(183), EM_MIPS(8)
0x14    4     e_version           EV_CURRENT(1)
0x18    8     e_entry             Entry point virtual address
0x20    8     e_phoff             Program header table offset
0x28    8     e_shoff             Section header table offset
0x30    4     e_flags             Processor-specific flags
0x34    2     e_ehsize            ELF header size (64 for ELF64)
0x36    2     e_phentsize         Program header entry size
0x38    2     e_phnum             Number of program headers
0x3A    2     e_shentsize         Section header entry size
0x3C    2     e_shnum             Number of section headers
0x3E    2     e_shstrndx          Section name string table index
```

### Key Program Header Types
| Type | Value | Purpose |
|------|-------|---------|
| PT_LOAD | 1 | Loadable segment |
| PT_DYNAMIC | 2 | Dynamic linking info |
| PT_INTERP | 3 | Interpreter path (e.g., /lib64/ld-linux-x86-64.so.2) |
| PT_NOTE | 4 | Note sections (build-id, etc.) |
| PT_GNU_EH_FRAME | 0x6474E550 | Exception handling |
| PT_GNU_STACK | 0x6474E551 | Stack executability (NX flag) |
| PT_GNU_RELRO | 0x6474E552 | Read-only after relocation |

### Key Section Types
| Section | Type | Purpose |
|---------|------|---------|
| `.text` | SHT_PROGBITS | Executable code |
| `.data` | SHT_PROGBITS | Initialized data |
| `.bss` | SHT_NOBITS | Uninitialized data |
| `.rodata` | SHT_PROGBITS | Read-only data (strings, constants) |
| `.got` | SHT_PROGBITS | Global Offset Table |
| `.got.plt` | SHT_PROGBITS | GOT for PLT entries |
| `.plt` | SHT_PROGBITS | Procedure Linkage Table |
| `.symtab` | SHT_SYMTAB | Symbol table |
| `.dynsym` | SHT_DYNSYM | Dynamic symbol table |
| `.strtab` | SHT_STRTAB | Symbol strings |
| `.dynstr` | SHT_STRTAB | Dynamic symbol strings |
| `.rela.dyn` | SHT_RELA | Runtime relocations |
| `.rela.plt` | SHT_RELA | PLT relocations |
| `.init_array` | SHT_INIT_ARRAY | Constructors |
| `.fini_array` | SHT_FINI_ARRAY | Destructors |
| `.note.gnu.build-id` | SHT_NOTE | Build ID |

### GOT/PLT Mechanism
```
Call to printf@plt:
1. Jump to *printf@got         (initially points back to PLT stub)
2. PLT stub pushes relocation offset
3. Jumps to PLT[0] (dynamic linker resolver)
4. Dynamic linker resolves printf, writes address to printf@got
5. Subsequent calls: direct jump to printf via GOT

RELRO levels:
  No RELRO:  GOT fully writable
  Partial:   .got.plt writable, .got read-only (default)
  Full:      Entire GOT read-only after relocation (mprotect)
```

---

## 2. Tool Deep-Dives

### 2A: Ghidra Headless Analysis
```bash
# Basic analysis
$GHIDRA_HOME/support/analyzeHeadless /tmp/project project_name \
  -import /path/to/binary \
  -overwrite

# With post-analysis script
$GHIDRA_HOME/support/analyzeHeadless /tmp/project project_name \
  -import /path/to/binary \
  -postScript DecompileToStdout.java

# DecompileToStdout.java
# @category Analysis
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;

public class DecompileToStdout extends ghidra.app.script.GhidraScript {
    @Override
    public void run() throws Exception {
        DecompileInterface decompiler = new DecompileInterface();
        decompiler.open(currentProgram);
        FunctionManager fm = currentProgram.getFunctionManager();
        for (Function func : fm.getFunctions(true)) {
            DecompileResults results = decompiler.decompileFunction(func, 120, monitor);
            if (results.decompileCompleted()) {
                println("=== " + func.getName() + " @ " + func.getEntryPoint() + " ===");
                println(results.getDecompiledFunction().getC());
            }
        }
        decompiler.dispose();
    }
}

# Export function signatures (FLIRT pattern matching)
$GHIDRA_HOME/support/analyzeHeadless /tmp/project project_name \
  -import /path/to/binary \
  -postScript CreateFLIRTSigs.java
```

### 2B: radare2 / rizin
```bash
# Analysis pipeline
r2 -q -c "
e asm.cmt.right=true;
e asm.bytes=true;
aaa;                              # Full analysis
afl;                              # List functions
ii;                               # Import info
iE;                               # Export info
iz;                               # Strings in data sections
izz;                              # All strings
iS;                               # Sections
iSS;                              # Segments
is;                               # Symbols
ic;                               # Classes
av;                               # DWARF info
" /path/to/binary

# Decompile with r2ghidra (radare2 + Ghidra decompiler)
r2 -q -c "aaa; pdg @ sym.main" /path/to/binary

# Decompile with pdc (pseudo-C)
r2 -q -c "aaa; pdc @ sym.main" /path/to/binary

# Visual mode (TUI)
r2 -A /path/to/binary
# V  → visual mode
# p  → cycle disassembly modes
# VV → graph mode

# Scripting via r2pipe
pip3 install r2pipe
```

**r2pipe scripting (Python):**
```python
import r2pipe

r2 = r2pipe.open("/path/to/binary")
r2.cmd("aaa")

# List all functions
functions = r2.cmd("afl").strip().split('\n')
for func in functions:
    print(func)

# Decompile function
decompiled = r2.cmd("pdg @ sym.main")
print(decompiled)

# Find cross-references
xrefs = r2.cmd("axt @ 0x401234")
print(xrefs)

# Search for patterns
results = r2.cmd("/x 90909090")  # Search for NOP sled
print(results)

# Get binary info
info = r2.cmd("iI")  # Binary info
print(info)

r2.quit()
```

### 2C: angr (Symbolic Execution)
```python
import angr
import claripy

# Basic symbolic execution
proj = angr.Project("/path/to/binary", auto_load_libs=False)

# Find path to target, avoid failure
state = proj.factory.entry_state()
simgr = proj.factory.simulation_manager(state)
simgr.explore(find=0x401200, avoid=0x401300)

if simgr.found:
    found_state = simgr.found[0]
    print("Input:", found_state.posix.dumps(0))
    print("Stdout:", found_state.posix.dumps(1))
else:
    print("No path found")

# Symbolic memory read
proj = angr.Project("/path/to/binary", auto_load_libs=False)
state = proj.factory.entry_state()
sym_input = claripy.BVS("input", 8 * 20)  # 20-byte symbolic buffer
state.memory.store(0x601000, sym_input)
simgr = proj.factory.simulation_manager(state)
simgr.explore(find=0x401500)
if simgr.found:
    solution = simgr.found[0].solver.eval(sym_input, cast_to=bytes)
    print("Solution:", solution)

# Hook functions (replace with symbolic returns)
proj.hook(0x400600, angr.SIM_PROCEDURES["glibc"]["malloc"]())
proj.hook(0x400610, angr.SIM_PROCEDURES["glibc"]["free"]())

# Custom hook
class CustomHook(angr.SimProcedure):
    def run(self, arg1):
        return self.state.solver.BVV(1, 32)  # Always return 1

proj.hook(0x401000, CustomHook())
```

### 2D: GDB (with pwndbg/GEF/PEDA)
```bash
# Install pwndbg (recommended)
cd /opt && git clone https://github.com/pwndbg/pwndbg && cd pwndbg && ./setup.sh

# Install GEF
wget -O ~/.gdbinit-gef.py -q https://github.com/hugsy/gef/raw/main/scripts/gef.py
echo "source ~/.gdbinit-gef.py" >> ~/.gdbinit

# Basic debugging
gdb -q /path/to/binary
(gdb) break main
(gdb) run
(gdb) info registers
(gdb) x/20i $rip             # Disassemble at RIP
(gdb) x/10gx $rsp            # Examine stack
(gdb) stepi                   # Step one instruction
(gdb) nexti                   # Step over calls
(gdb) continue

# pwndbg commands
vmmap                        # Memory map
checksec                     # Binary protections
telescope $rsp 20            # Stack chain
leakfind                     # Search for leaked pointers
got                          # GOT table
plt                          # PLT entries
search-pattern "string"      # Search memory

# Set breakpoints on PLT entries
break *printf@plt
break *0x401234

# Watchpoints
watch *0x601000              # Break on write to address
rwatch *0x601000             # Break on read
awatch *0x601000             # Break on read/write
```

**GDB Python API scripting:**
```python
# Save as gdb_script.py, run with: gdb -x gdb_script.py /path/to/binary
import gdb

class DumpFunctions(gdb.Command):
    """Dump all function addresses: dump_funcs"""
    def __init__(self):
        super().__init__("dump_funcs", gdb.COMMAND_USER)

    def invoke(self, arg, from_tty):
        # Get all symbols
        output = gdb.execute("info functions", to_string=True)
        for line in output.split('\n'):
            if '0x' in line:
                print(line)

DumpFunctions()

# Auto-continue on breakpoint
class AutoContinueBP(gdb.Breakpoint):
    def stop(self):
        # Custom logic here; return False to auto-continue
        print(f"Hit breakpoint at {self.location}")
        regs = gdb.execute("info registers", to_string=True)
        print(regs)
        return False  # False = don't stop, True = stop

AutoContinueBP("*0x401234")

# Call on program start
gdb.execute("start")
```

### 2E: strace / ltrace
```bash
# Trace system calls
strace -f -o trace.log /path/to/binary
strace -e trace=open,read,write,connect,execve /path/to/binary
strace -e trace=network /path/to/binary
strace -p <PID>                   # Attach to running process

# Trace library calls
ltrace -f -o ltrace.log /path/to/binary
ltrace -e malloc+free+printf /path/to/binary

# Combined strace with timing
strace -T -tt -f /path/to/binary  # Include timestamps and duration
```

### 2F: checksec
```bash
# Install
sudo apt install checksec

# Check single binary
checksec --file=/path/to/binary

# Output interpretation:
# RELRO:      Full RELRO → GOT is read-only (good for defense, harder to exploit)
# Stack:      Canary found → Stack buffer overflow detection
# NX:         NX enabled → No execute on stack
# PIE:        PIE enabled → ASLR for binary itself
# Fortify:    Enabled → _FORTIFY_SOURCE buffer overflow checks

# Check directory of binaries
checksec --dir=/usr/bin/
```

---

## 3. Anti-RE Techniques & Bypass

### ptrace Anti-Debug
```c
// Malware pattern:
if (ptrace(PTRACE_TRACEME, 0, 1, 0) < 0) {
    printf("Debugger detected!\n");
    exit(1);
}
```

**Bypass methods:**
```bash
# Method 1: GDB catch + patch
gdb -q ./binary -ex 'catch syscall ptrace' \
  -ex 'commands 1' -ex 'set ($rax)=0' -ex 'continue' -ex 'end' -ex 'run'

# Method 2: LD_PRELOAD
cat > anti_debug.c <<'C'
long ptrace(int req, ...) { return 0; }
C
gcc -shared -fPIC -o anti_debug.so anti_debug.c
LD_PRELOAD=./anti_debug.so ./binary

# Method 3: Binary patching (replace PTRACE_TRACEME call)
# Find: E8 xx xx xx xx (call ptrace) → B8 00 00 00 00 (mov eax, 0)
objdump -d binary | grep "ptrace"
# Patch with hex editor or:
printf '\xb8\x00\x00\x00\x00' | dd of=binary bs=1 seek=<offset> conv=notrunc
```

### /proc/self/status TracerPid Check
```bash
# Detection:
# TracerPid: <non-zero if being traced>

# Bypass: Mount fake /proc/self/status
mkdir -p /tmp/fake_proc/self
sed 's/TracerPid:\s*[0-9]*/TracerPid:\t0/' /proc/self/status > /tmp/fake_proc/self/status
unshare -m -- sh -c 'mount --bind /tmp/fake_proc/self/status /proc/self/status && ./binary'
```

### Timing Checks
```c
// Detection:
struct timeval t1, t2;
gettimeofday(&t1, NULL);
// ... code ...
gettimeofday(&t2, NULL);
if (t2.tv_usec - t1.tv_usec > 10000) { // 10ms threshold
    exit(1); // Debugger detected
}
```

**Bypass:** Patch comparison or use GDB `set` to modify register after comparison.

### Code Integrity Verification
```c
// Detection:
int hash = compute_hash(&main, 0x1000);
if (hash != EXPECTED_HASH) exit(1);
```

**Bypass:** Hook `compute_hash` to return expected value, or patch comparison instruction.

### Opaque Predicates
```c
// Always-true condition that looks complex:
// if ((x*x - x) % 2 == 0) → always true for any integer x
// Use angr to prove:
import angr
proj = angr.Project("./binary", auto_load_libs=False)
state = proj.factory.entry_state()
x = state.solver.BVS("x", 32)
condition = (x*x - x) % 2
print(state.solver.eval(condition))  # Always 0
```

### Control Flow Flattening (OLLVM)
```
Characteristic pattern:
  dispatcher_block:
    switch(var) {
      case 1: goto block_A;  // var = 2 after
      case 2: goto block_B;  // var = 3 after
      ...
    }

Tools for deobfuscation:
1. D-810 Ghidra plugin: https://github.com/MAVProxyUser/D-810
   - Install in Ghidra: File → Install Extensions → select D-810
   - Window → D-810 → select CFF deobfuscation pattern
   - Apply and re-analyze

2. GOOMBA: https://github.com/nickcano/goomba
   - Automated CFF deobfuscation via symbolic execution

3. Miasm: Python framework
   from miasm.analysis.binary import Container
   from miasm.analysis.machine import Machine
   # Custom CFF recovery scripts
```

### MBA Obfuscation
```python
# Mixed Boolean-Arithmetic: (x ^ y) = (x | y) - (x & y)
# Or more complex: (x + y) = (x ^ y) + 2*(x & y)

# Z3 simplification
from z3 import *
x, y = BitVecs('x y', 32)
# Example obfuscated expression
expr = ((~x & y) | (x & ~y))  # This is x ^ y
print(simplify(expr))  # Output: x ^ y

# More complex MBA:
expr2 = (x | y) * (x ^ y) - (x & y) * (~(x ^ y))
print(simplify(expr2))
```

### Stripped Binaries
```bash
# Recover symbols using:
# 1. Ghidra function ID (FLIRT)
# 2. Rizzo (function signature matching)
# 3. DynSym if dynamically linked
nm -D binary | grep " T "   # Dynamic symbols still present

# Pattern matching for common functions
objdump -d binary | grep -E "push.*ebp.*mov.*ebp.*esp.*sub.*esp"
# Standard function prologue: identifies function boundaries
```

---

## 4. Exploit Mitigation Analysis

```bash
# Comprehensive checksec
checksec --file=binary --output=csv

# Manual checks:
readelf -l binary | grep GNU_STACK    # NX: no E = NX enabled
readelf -l binary | grep GNU_RELRO    # RELRO present
readelf -d binary | grep BIND_NOW     # Full RELRO if BIND_NOW + GNU_RELRO
readelf -h binary | grep Type         # DYN = PIE, EXEC = no PIE

# Find canary in .rodata
objdump -s -j .rodata binary | grep -i "%0x2a\|0x002a"  # Canary pattern

# Fortify source check
readelf -s binary | grep "_chk@"       # _chk functions = Fortify enabled
```

---

## 5. Cross-Architecture Analysis with QEMU

```bash
# Install QEMU user-mode
sudo apt install qemu-user qemu-user-static

# Run ARM binary on x86
qemu-arm ./arm_binary
qemu-arm -L /usr/arm-linux-gnueabihf ./arm_binary  # With sysroot

# Debug with GDB
qemu-arm -g 1234 ./arm_binary &
gdb-multiarch ./arm_binary -ex "target remote :1234"

# Run MIPS binary
qemu-mips ./mips_binary

# Run AARCH64
qemu-aarch64 -L /usr/aarch64-linux-gnu ./aarch64_binary
```

---

## 6. Firmware Analysis with binwalk

```bash
# Install
sudo apt install binwalk

# Scan for embedded files/signatures
binwalk firmware.bin

# Extract all found filesystems
binwalk -e firmware.bin

# Extract specific offset
binwalk --dd='.*' firmware.bin

# Entropy analysis
binwalk -E firmware.bin

# Compare two firmware versions
binwalk -W firmware_v1.bin firmware_v2.bin

# Common firmware signatures:
# - SquashFS: starts with "hsqs" or "sqsh"
# - JFFS2:   starts with 0x1985 or 0x1985 (reversed)
# - CramFS:  starts with 0x28cd3d45
# - UBI:     starts with "UBI#"
# - uImage:  starts with 0x27051956
# - LZMA:    starts with 0x5D
# - gzip:    starts with 0x1F8B
```

### Manual Firmware Extraction
```bash
# Find SquashFS offset
binwalk firmware.bin | grep Squashfs
# Extract: dd if=firmware.bin bs=1 skip=<offset> of=rootfs.sqsh
unsquashfs rootfs.sqsh

# Find and mount JFFS2
modprobe mtdblock
modprobe jffs2
# Use jefferson for JFFS2 extraction
pip3 install jefferson
jefferson firmware_extracted.jffs2 -d jffs2_out/

# Find and extract UBI
sudo modprobe ubi
sudo ubiattach /dev/ubi_ctrl -m 0
sudo mount -t ubifs /dev/ubi0_0 /mnt/ubi
```

---

## 7. Complete Static Analysis Workflow

```bash
#!/bin/bash
# Complete ELF static analysis pipeline
BINARY="$1"

echo "=== FILE INFO ==="
file "$BINARY"

echo -e "\n=== ELF HEADER ==="
readelf -h "$BINARY"

echo -e "\n=== SECTION HEADERS ==="
readelf -S "$BINARY"

echo -e "\n=== PROGRAM HEADERS ==="
readelf -l "$BINARY"

echo -e "\n=== DYNAMIC SYMBOLS ==="
readelf --dyn-syms "$BINARY"

echo -e "\n=== RELOCATIONS ==="
readelf -r "$BINARY"

echo -e "\n=== SECURITY CHECKS ==="
checksec --file="$BINARY" 2>/dev/null || readelf -l "$BINARY" | grep -E "GNU_STACK|GNU_RELRO"

echo -e "\n=== STRINGS (notable) ==="
strings -a "$BINARY" | grep -iE "http|https|ftp|/etc/|/tmp/|/var/|/home/|password|key|secret|token|flag|CTF|\.so|\.dll|\.exe" | head -50

echo -e "\n=== IMPORTED FUNCTIONS ==="
nm -D "$BINARY" 2>/dev/null | grep " U " | sort

echo -e "\n=== EXPORTED FUNCTIONS ==="
nm -D "$BINARY" 2>/dev/null | grep " T " | sort

echo -e "\n=== INIT_ARRAY (constructors) ==="
readelf -S "$BINARY" | grep init_array
objdump -s -j .init_array "$BINARY" 2>/dev/null

echo -e "\n=== ENTROPY ==="
python3 -c "
import math,sys
d=open(sys.argv[1],'rb').read(); s=len(d)
e=-sum((d.count(b)/s)*math.log2(d.count(b)/s) for b in set(d)) if s else 0
print(f'Overall entropy: {e:.4f}/8.0000 ({\"PACKED\" if e>7.0 else \"NORMAL\"})')
" "$BINARY"
```
