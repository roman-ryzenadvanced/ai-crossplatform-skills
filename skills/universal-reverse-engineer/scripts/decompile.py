#!/usr/bin/env python3
"""
Universal Binary Decompiler
Auto-detects binary format and uses the appropriate decompilation tool.
Supports: ELF, PE, Mach-O (Ghidra/radare2), APK/DEX (JADX), .NET (ILSpy)

Usage:
    python3 decompile.py <binary> [--output <dir>] [--tool <tool>] [--batch <dir>]
    python3 decompile.py malware.exe
    python3 decompile.py app.apk --tool jadx
    python3 decompile.py lib.so --tool r2
    python3 decompile.py ./binaries/ --batch
"""
import argparse
import json
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from datetime import datetime


# ── Format Detection ──────────────────────────────────────────────────────────

MAGIC_SIGS = {
    b'\x7fELF':   'ELF',
    b'MZ':        'PE',
    b'\xce\xfa\xed\xfe': 'MACHO_LE',
    b'\xfe\xed\xfa\xce': 'MACHO_BE',
    b'\xca\xfe\xba\xbe': 'FAT_MACHO',
    b'dex\n':     'DEX',
    b'\x00asm':   'WASM',
}

def detect_format(filepath):
    """Detect binary format from magic bytes."""
    with open(filepath, 'rb') as f:
        header = f.read(16)

    for sig, fmt in MAGIC_SIGS.items():
        if header.startswith(sig):
            if sig == b'MZ':
                return 'PE'
            return fmt

    # ZIP-based formats
    if header[:4] == b'PK\x03\x04':
        try:
            result = subprocess.run(
                ['unzip', '-l', filepath],
                capture_output=True, text=True, timeout=10
            )
            if 'AndroidManifest.xml' in result.stdout:
                return 'APK'
            if 'Payload/' in result.stdout:
                return 'IPA'
        except Exception:
            pass
        return 'ZIP'

    return 'UNKNOWN'


def is_dotnet(filepath):
    """Check if a PE file is a .NET assembly."""
    try:
        import pefile
        pe = pefile.PE(filepath)
        is_net = hasattr(pe, 'DIRECTORY_ENTRY_COM_DESCRIPTOR')
        pe.close()
        return is_net
    except ImportError:
        # Fallback: search for CLI header signature
        with open(filepath, 'rb') as f:
            data = f.read()
        return b'mscoree.dll' in data.lower() or b'#Strings' in data
    except Exception:
        return False


def detect_arch(filepath, fmt):
    """Detect target architecture."""
    if fmt == 'ELF':
        try:
            out = subprocess.run(
                ['readelf', '-h', filepath],
                capture_output=True, text=True, timeout=10
            )
            for line in out.stdout.split('\n'):
                if 'Machine:' in line:
                    return line.split(':')[1].strip()
        except Exception:
            pass
    elif fmt == 'PE':
        try:
            import pefile
            pe = pefile.PE(filepath)
            machine_map = {
                0x14C: 'i386', 0x8664: 'AMD64',
                0xAA64: 'ARM64', 0x1C0: 'ARM',
            }
            arch = machine_map.get(pe.FILE_HEADER.Machine, 'Unknown')
            pe.close()
            return arch
        except Exception:
            pass
    elif fmt in ('MACHO_LE', 'MACHO_BE', 'FAT_MACHO'):
        try:
            out = subprocess.run(
                ['lipo', '-info', filepath],
                capture_output=True, text=True, timeout=10
            )
            return out.stdout.strip()
        except Exception:
            pass
    return 'unknown'


# ── Tool Availability ─────────────────────────────────────────────────────────

def check_tool(name):
    """Check if a tool is available on PATH."""
    return shutil.which(name) is not None


def find_ghidra():
    """Find Ghidra installation."""
    # Check environment variable
    ghidra_home = os.environ.get('GHIDRA_HOME')
    if ghidra_home and os.path.isfile(os.path.join(ghidra_home, 'support', 'analyzeHeadless')):
        return ghidra_home

    # Common locations
    candidates = [
        '/opt/ghidra',
        os.path.expanduser('~/ghidra'),
        os.path.expanduser('~/ghidra_*'),
        '/usr/local/ghidra',
        '/Applications/ghidra',
    ]
    for candidate in candidates:
        if os.path.isdir(candidate):
            analyze = os.path.join(candidate, 'support', 'analyzeHeadless')
            if os.path.isfile(analyze):
                return candidate

    # Search in home directory
    home = os.path.expanduser('~')
    for entry in os.listdir(home):
        path = os.path.join(home, entry)
        if entry.startswith('ghidra') and os.path.isdir(path):
            analyze = os.path.join(path, 'support', 'analyzeHeadless')
            if os.path.isfile(analyze):
                return path

    return None


# ── Decompilation Functions ───────────────────────────────────────────────────

def decompile_ghidra(filepath, output_dir, ghidra_home=None):
    """Decompile binary using Ghidra headless."""
    if not ghidra_home:
        ghidra_home = find_ghidra()
    if not ghidra_home:
        print("[ERROR] Ghidra not found. Set GHIDRA_HOME environment variable.")
        return False

    analyze_cmd = os.path.join(ghidra_home, 'support', 'analyzeHeadless')
    project_dir = os.path.join(output_dir, 'ghidra_project')
    project_name = f"decompile_{os.path.basename(filepath)}_{int(datetime.now().timestamp())}"

    # Create export script
    export_script = os.path.join(output_dir, 'ghidra_export.py')
    with open(export_script, 'w') as f:
        f.write('''# @category Analysis
from ghidra.app.decompiler import DecompInterface
from ghidra.program.model.symbol import SymbolType
import json, os

output_dir = os.environ.get("DECOMPILE_OUTPUT_DIR", "/tmp")
os.makedirs(output_dir, exist_ok=True)

results = {"functions": [], "strings": [], "imports": []}

decompiler = DecompInterface()
decompiler.open(currentProgram)
fm = currentProgram.getFunctionManager()

func_count = 0
MAX_FUNCS = 2000

for func in fm.getFunctions(True):
    entry = str(func.getEntryPoint())
    name = func.getName()
    size = func.getBody().getNumAddresses()
    results["functions"].append({"name": name, "address": entry, "size": size})

    if func_count < MAX_FUNCS:
        decompile_results = decompiler.decompileFunction(func, 60, monitor)
        if decompile_results.decompileCompleted():
            c_code = decompile_results.getDecompiledFunction().getC()
            safe_name = "".join(c if c.isalnum() or c in "_-" else "_" for c in name)
            out_file = os.path.join(output_dir, f"{safe_name}_{entry.replace(':', '_')}.c")
            with open(out_file, 'w') as of:
                of.write(f"// Function: {name} @ {entry}\\n")
                of.write(f"// Size: {size} bytes\\n\\n")
                of.write(c_code)
            func_count += 1

decompiler.dispose()

listing = currentProgram.getListing()
for data in listing.getDefinedData(True):
    if data.hasStringValue():
        results["strings"].append({"value": data.getValue(), "address": str(data.getAddress())})

st = currentProgram.getSymbolTable()
for sym in st.getExternalEntryPointIterator():
    results["imports"].append(str(sym))

summary_file = os.path.join(output_dir, "decompile_summary.json")
with open(summary_file, 'w') as sf:
    json.dump(results, sf, indent=2)

print(f"Decompiled {func_count} functions, {len(results['strings'])} strings, {len(results['imports'])} imports")
''')

    # Set output dir env var
    decompile_out = os.path.join(output_dir, 'decompiled')
    os.makedirs(decompile_out, exist_ok=True)
    env = os.environ.copy()
    env['DECOMPILE_OUTPUT_DIR'] = decompile_out

    cmd = [
        analyze_cmd,
        project_dir, project_name,
        '-import', filepath,
        '-overwrite',
        '-postScript', export_script,
        '-scriptPath', output_dir,
    ]

    print(f"[*] Running Ghidra headless analysis...")
    print(f"    Command: {' '.join(cmd)}")
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=600, env=env)
        log_file = os.path.join(output_dir, 'ghidra_log.txt')
        with open(log_file, 'w') as f:
            f.write(result.stdout)
            f.write(result.stderr)
        if result.returncode == 0:
            print(f"[+] Ghidra analysis complete. Output in {decompile_out}")
            return True
        else:
            print(f"[!] Ghidra returned non-zero exit code: {result.returncode}")
            print(f"    See log: {log_file}")
            return False
    except subprocess.TimeoutExpired:
        print("[!] Ghidra timed out after 600 seconds")
        return False
    except Exception as e:
        print(f"[!] Ghidra error: {e}")
        return False


def decompile_radare2(filepath, output_dir):
    """Decompile binary using radare2 with r2ghidra."""
    if not check_tool('r2'):
        print("[ERROR] radare2 not found. Install: https://github.com/radareorg/radare2")
        return False

    decompile_out = os.path.join(output_dir, 'decompiled')
    os.makedirs(decompile_out, exist_ok=True)

    # Get function list
    print(f"[*] Running radare2 analysis on {filepath}...")
    try:
        r2_cmds = """
e asm.cmt.right=true;
aaa;
afl;
"""
        result = subprocess.run(
            ['r2', '-q', '-c', r2_cmds, filepath],
            capture_output=True, text=True, timeout=120
        )
        functions = []
        for line in result.stdout.strip().split('\n'):
            parts = line.strip().split()
            if len(parts) >= 3 and parts[0].startswith('0x'):
                functions.append({'addr': parts[0], 'name': parts[-1]})

        # Decompile each function
        decompiled_count = 0
        for func in functions[:500]:  # Limit to 500 functions
            addr = func['addr']
            name = func['name']
            try:
                # Try r2ghidra first
                decomp_result = subprocess.run(
                    ['r2', '-q', '-c', f'aaa; pdg @ {addr}', filepath],
                    capture_output=True, text=True, timeout=30
                )
                if decomp_result.stdout.strip() and 'pdg' not in decomp_result.stdout:
                    code = decomp_result.stdout
                else:
                    # Fallback to pseudo-C
                    decomp_result = subprocess.run(
                        ['r2', '-q', '-c', f'aaa; pdc @ {addr}', filepath],
                        capture_output=True, text=True, timeout=30
                    )
                    code = decomp_result.stdout

                if code.strip():
                    safe_name = "".join(
                        c if c.isalnum() or c in "_-" else "_"
                        for c in name
                    )
                    out_file = os.path.join(
                        decompile_out, f"{safe_name}_{addr}.c"
                    )
                    with open(out_file, 'w') as f:
                        f.write(f"// Function: {name} @ {addr}\n\n")
                        f.write(code)
                    decompiled_count += 1
            except Exception:
                continue

        print(f"[+] radare2 decompilation complete: {decompiled_count} functions")
        return True

    except subprocess.TimeoutExpired:
        print("[!] radare2 timed out")
        return False
    except Exception as e:
        print(f"[!] radare2 error: {e}")
        return False


def decompile_jadx(filepath, output_dir):
    """Decompile APK/DEX using JADX."""
    if not check_tool('jadx'):
        print("[ERROR] jadx not found. Download from https://github.com/skylot/jadx/releases")
        return False

    decompile_out = os.path.join(output_dir, 'jadx_out')
    cmd = [
        'jadx', filepath,
        '-d', decompile_out,
        '--show-bad-code',
        '--deobfuscation',
    ]

    print(f"[*] Running JADX decompilation...")
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        if result.returncode == 0 or os.path.isdir(decompile_out):
            print(f"[+] JADX decompilation complete. Output in {decompile_out}")
            return True
        else:
            print(f"[!] JADX error: {result.stderr[:500]}")
            return False
    except subprocess.TimeoutExpired:
        print("[!] JADX timed out")
        return False
    except Exception as e:
        print(f"[!] JADX error: {e}")
        return False


def decompile_ilspy(filepath, output_dir):
    """Decompile .NET assembly using ILSpy command-line."""
    if not check_tool('ilspycmd'):
        # Try dotnet tool
        if check_tool('dotnet'):
            try:
                subprocess.run(
                    ['dotnet', 'tool', 'install', '--global', 'ilspycmd'],
                    capture_output=True, timeout=60
                )
            except Exception:
                pass
        if not check_tool('ilspycmd'):
            print("[ERROR] ilspycmd not found. Install: dotnet tool install --global ilspycmd")
            return False

    decompile_out = os.path.join(output_dir, 'ilspy_out')
    out_file = os.path.join(decompile_out, 'decompiled.cs')
    os.makedirs(decompile_out, exist_ok=True)

    cmd = ['ilspycmd', filepath]
    print(f"[*] Running ILSpy decompilation...")
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if result.stdout:
            with open(out_file, 'w') as f:
                f.write(result.stdout)
            print(f"[+] ILSpy decompilation complete. Output: {out_file}")
            return True
        else:
            print(f"[!] ILSpy produced no output: {result.stderr[:500]}")
            return False
    except subprocess.TimeoutExpired:
        print("[!] ILSpy timed out")
        return False
    except Exception as e:
        print(f"[!] ILSpy error: {e}")
        return False


def decompile_wasm(filepath, output_dir):
    """Decompile WebAssembly using wasm2wat."""
    decompile_out = os.path.join(output_dir, 'wasm_out')
    os.makedirs(decompile_out, exist_ok=True)

    # Try wasm2wat (WABT toolkit)
    if check_tool('wasm2wat'):
        out_file = os.path.join(decompile_out, 'decompiled.wat')
        cmd = ['wasm2wat', filepath, '-o', out_file]
        try:
            subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            print(f"[+] WAT output: {out_file}")
            return True
        except Exception as e:
            print(f"[!] wasm2wat error: {e}")

    # Fallback: wasm-decompile
    if check_tool('wasm-decompile'):
        out_file = os.path.join(decompile_out, 'decompiled.dcmp')
        cmd = ['wasm-decompile', filepath, '-o', out_file]
        try:
            subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            print(f"[+] Decompile output: {out_file}")
            return True
        except Exception as e:
            print(f"[!] wasm-decompile error: {e}")

    print("[ERROR] No WASM decompiler found. Install WABT: https://github.com/WebAssembly/wabt")
    return False


# ── Main Dispatch ─────────────────────────────────────────────────────────────

def decompile_file(filepath, output_dir=None, tool=None):
    """Decompile a single binary file."""
    filepath = os.path.abspath(filepath)
    if not os.path.isfile(filepath):
        print(f"[ERROR] File not found: {filepath}")
        return False

    fmt = detect_format(filepath)
    print(f"[*] Detected format: {fmt}")

    if not output_dir:
        output_dir = os.path.join(
            os.path.dirname(filepath),
            f"decompile_{os.path.basename(filepath)}"
        )
    os.makedirs(output_dir, exist_ok=True)

    # Determine if .NET
    is_net = False
    if fmt == 'PE':
        is_net = is_dotnet(filepath)
        if is_net:
            print("[*] .NET assembly detected")

    # Select tool
    if tool:
        selected_tool = tool
    elif fmt in ('APK', 'DEX'):
        selected_tool = 'jadx'
    elif is_net:
        selected_tool = 'ilspy'
    elif fmt == 'WASM':
        selected_tool = 'wasm'
    else:
        # Native binary: prefer Ghidra, fallback to radare2
        if find_ghidra():
            selected_tool = 'ghidra'
        elif check_tool('r2'):
            selected_tool = 'r2'
        else:
            print("[ERROR] No decompiler found. Install Ghidra or radare2.")
            return False

    print(f"[*] Using decompiler: {selected_tool}")

    # Run decompiler
    if selected_tool == 'ghidra':
        return decompile_ghidra(filepath, output_dir)
    elif selected_tool == 'r2':
        return decompile_radare2(filepath, output_dir)
    elif selected_tool == 'jadx':
        return decompile_jadx(filepath, output_dir)
    elif selected_tool == 'ilspy':
        return decompile_ilspy(filepath, output_dir)
    elif selected_tool == 'wasm':
        return decompile_wasm(filepath, output_dir)
    else:
        print(f"[ERROR] Unknown tool: {selected_tool}")
        return False


def decompile_batch(directory, output_dir=None, tool=None):
    """Decompile all binaries in a directory."""
    targets = []
    for root, dirs, files in os.walk(directory):
        for fname in files:
            fpath = os.path.join(root, fname)
            fmt = detect_format(fpath)
            if fmt != 'UNKNOWN' and fmt != 'ZIP':
                targets.append((fpath, fmt))

    if not targets:
        print(f"[!] No recognizable binaries found in {directory}")
        return

    print(f"[*] Found {len(targets)} binaries to decompile")
    for fpath, fmt in targets:
        print(f"\n{'='*60}")
        print(f"  Decompiling: {fpath} ({fmt})")
        print(f"{'='*60}")
        if not output_dir:
            batch_out = os.path.join(directory, 'decompile_output')
        else:
            batch_out = output_dir
        file_out = os.path.join(batch_out, os.path.basename(fpath))
        decompile_file(fpath, output_dir=file_out, tool=tool)


# ── CLI ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description='Universal Binary Decompiler',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s malware.exe                    # Auto-detect and decompile
  %(prog)s app.apk --tool jadx            # Force JADX for APK
  %(prog)s lib.so --tool ghidra           # Force Ghidra
  %(prog)s lib.so --tool r2               # Force radare2
  %(prog)s program.exe --tool ilspy       # Force ILSpy for .NET
  %(prog)s ./binaries/ --batch            # Batch decompile directory
"""
    )
    parser.add_argument('target', help='Binary file or directory (with --batch)')
    parser.add_argument('--output', '-o', help='Output directory')
    parser.add_argument('--tool', '-t',
                       choices=['ghidra', 'r2', 'jadx', 'ilspy', 'wasm'],
                       help='Force specific decompiler tool')
    parser.add_argument('--batch', '-b', action='store_true',
                       help='Batch decompile all binaries in directory')

    args = parser.parse_args()

    if args.batch:
        decompile_batch(args.target, args.output, args.tool)
    else:
        success = decompile_file(args.target, args.output, args.tool)
        sys.exit(0 if success else 1)


if __name__ == '__main__':
    main()
