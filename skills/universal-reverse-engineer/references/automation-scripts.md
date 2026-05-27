# Automation Scripts Reference

All scripts are designed to be run independently or as part of the universal-reverse-engineer pipeline.

---

## 1. Python Triage Script (Auto-Detect + Full Static Analysis)

```python
#!/usr/bin/env python3
"""
Universal Binary Triage Script
Auto-detects binary format and runs all available static analysis tools.
"""
import os
import sys
import json
import struct
import hashlib
import math
import subprocess
import shutil
from pathlib import Path
from datetime import datetime

MAGIC_SIGNATURES = {
    b'\x7fELF': 'ELF',
    b'MZ': 'PE',
    b'\xce\xfa\xed\xfe': 'MACHO_LE',
    b'\xfe\xed\xfa\xce': 'MACHO_BE',
    b'\xca\xfe\xba\xbe': 'FAT_MACHO',
    b'dex\n': 'DEX',
    b'\x00asm': 'WASM',
}

def detect_format(filepath):
    """Auto-detect binary format from magic bytes."""
    with open(filepath, 'rb') as f:
        header = f.read(16)
    for sig, fmt in MAGIC_SIGNATURES.items():
        if header.startswith(sig):
            # ZIP check for APK
            if sig == b'MZ':
                return 'PE'
            return fmt
    # Check for ZIP (APK/IPA)
    if header[:4] == b'PK\x03\x04':
        # Check for APK indicators
        try:
            result = subprocess.run(['unzip', '-l', filepath], capture_output=True, text=True, timeout=10)
            if 'AndroidManifest.xml' in result.stdout:
                return 'APK'
            if 'Payload/' in result.stdout:
                return 'IPA'
        except:
            pass
        return 'ZIP'
    return 'UNKNOWN'

def calc_entropy(filepath):
    """Calculate Shannon entropy of file."""
    with open(filepath, 'rb') as f:
        data = f.read()
    if not data:
        return 0.0
    freq = {}
    for b in data:
        freq[b] = freq.get(b, 0) + 1
    entropy = 0.0
    for count in freq.values():
        p = count / len(data)
        if p > 0:
            entropy -= p * math.log2(p)
    return entropy

def calc_hashes(filepath):
    """Calculate MD5, SHA1, SHA256 hashes."""
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    with open(filepath, 'rb') as f:
        data = f.read()
    md5.update(data)
    sha1.update(data)
    sha256.update(data)
    return {'md5': md5.hexdigest(), 'sha1': sha1.hexdigest(), 'sha256': sha256.hexdigest()}

def check_tool(name):
    """Check if a tool is available."""
    return shutil.which(name) is not None

def run_tool(cmd, timeout=60):
    """Run a tool command and return output."""
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return result.stdout + result.stderr
    except subprocess.TimeoutExpired:
        return f"[TIMEOUT] Command timed out after {timeout}s"
    except Exception as e:
        return f"[ERROR] {e}"

def triage_elf(filepath):
    """Linux/ELF-specific triage."""
    results = {}
    if check_tool('readelf'):
        results['header'] = run_tool(['readelf', '-h', filepath])
        results['sections'] = run_tool(['readelf', '-S', filepath])
        results['segments'] = run_tool(['readelf', '-l', filepath])
        results['dynamic_symbols'] = run_tool(['readelf', '--dyn-syms', filepath])
        results['relocations'] = run_tool(['readelf', '-r', filepath])
    if check_tool('checksec'):
        results['checksec'] = run_tool(['checksec', '--file=' + filepath])
    if check_tool('nm'):
        results['symbols'] = run_tool(['nm', '-D', filepath])
    return results

def triage_pe(filepath):
    """Windows/PE-specific triage."""
    results = {}
    try:
        import pefile
        pe = pefile.PE(filepath)
        results['pe_info'] = pe.dump_info()
        pe.close()
    except ImportError:
        if check_tool('objdump'):
            results['pe_headers'] = run_tool(['objdump', '-f', filepath])
            results['pe_sections'] = run_tool(['objdump', '-h', filepath])
    return results

def triage_macho(filepath):
    """macOS/Mach-O-specific triage."""
    results = {}
    if check_tool('otool'):
        results['header'] = run_tool(['otool', '-h', filepath])
        results['load_commands'] = run_tool(['otool', '-l', filepath])
        results['libraries'] = run_tool(['otool', '-L', filepath])
    if check_tool('nm'):
        results['symbols'] = run_tool(['nm', '-gU', filepath])
    if check_tool('codesign'):
        results['signing'] = run_tool(['codesign', '-dvvv', filepath])
    if check_tool('lipo'):
        results['architectures'] = run_tool(['lipo', '-info', filepath])
    return results

def triage_apk(filepath):
    """Android APK-specific triage."""
    results = {}
    if check_tool('aapt'):
        results['badging'] = run_tool(['aapt', 'dump', 'badging', filepath])
        results['permissions'] = run_tool(['aapt', 'dump', 'permissions', filepath])
    if check_tool('apktool'):
        results['manifest'] = run_tool(['apktool', 'd', '-f', '-s', filepath, '-o', '/tmp/apk_triage'], timeout=120)
    return results

def extract_strings(filepath, min_length=4):
    """Extract strings using the strings command or Python fallback."""
    if check_tool('strings'):
        output = run_tool(['strings', '-a', '-n', str(min_length), filepath])
        return output.strip().split('\n')
    # Fallback: Python-based string extraction
    strings = []
    with open(filepath, 'rb') as f:
        data = f.read()
    current = []
    for b in data:
        if 32 <= b <= 126:  # Printable ASCII
            current.append(chr(b))
        else:
            if len(current) >= min_length:
                strings.append(''.join(current))
            current = []
    if len(current) >= min_length:
        strings.append(''.join(current))
    return strings

def classify_strings(strings_list):
    """Classify strings into categories."""
    import re
    classified = {
        'urls': [],
        'ips': [],
        'emails': [],
        'file_paths': [],
        'registry_keys': [],
        'crypto_indicators': [],
        'api_keys': [],
        'suspicious': [],
        'other': [],
    }
    url_re = re.compile(r'https?://[^\s"\'<>]+')
    ip_re = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
    email_re = re.compile(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}')
    path_re = re.compile(r'(?:/[\w.+-]+)|(?:[A-Z]:\\[\w.\\+-]+)', re.IGNORECASE)
    reg_re = re.compile(r'HKEY_[A-Z_]+\\[^\s"\'<>]+', re.IGNORECASE)
    crypto_re = re.compile(r'AES|RSA|SHA-?256|MD5|SHA1|DES|3DES|Blowfish|RC4|chacha|salsa|ECB|CBC|GCM|PKCS|X509|cipher|encrypt|decrypt|sign|verify|key|cert', re.IGNORECASE)
    api_key_re = re.compile(r'AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|sk-[a-zA-Z0-9]{20,}|ghp_[a-zA-Z0-9]{36}|xox[bpsa]-[a-zA-Z0-9-]+')

    for s in strings_list:
        if url_re.search(s):
            classified['urls'].append(s)
        elif ip_re.search(s):
            classified['ips'].append(s)
        elif email_re.search(s):
            classified['emails'].append(s)
        elif reg_re.search(s):
            classified['registry_keys'].append(s)
        elif api_key_re.search(s):
            classified['api_keys'].append(s)
        elif crypto_re.search(s):
            classified['crypto_indicators'].append(s)
        elif path_re.search(s):
            classified['file_paths'].append(s)
        else:
            classified['other'].append(s)

    return classified

def find_crypto_constants(filepath):
    """Search for known crypto constants in binary."""
    constants = {
        0x67452301: 'MD5/SHA1 init (H0)',
        0xEFCDAB89: 'MD5/SHA1 init (H1)',
        0x98BADCFE: 'MD5/SHA1 init (H2)',
        0x10325476: 'MD5/SHA1 init (H3)',
        0xC3D2E1F0: 'SHA1 init (H4)',
        0x6A09E667: 'SHA-256 init (H0)',
        0xBB67AE85: 'SHA-256 init (H1)',
        0x3C6EF372: 'SHA-256 init (H2)',
        0xA54FF53A: 'SHA-256 init (H3)',
        0x9E3779B9: 'TEA/XTEA delta',
        0x61707865: 'ChaCha20/Salsa20 sigma0',
        0x3320646E: 'ChaCha20/Salsa20 sigma1',
        0x79622D32: 'ChaCha20/Salsa20 sigma2',
        0x6B206574: 'ChaCha20/Salsa20 sigma3',
        0x5BE0CD19: 'SHA-512 init (H7)',
        0x428A2F98: 'SHA-256 K[0]',
    }
    found = []
    with open(filepath, 'rb') as f:
        data = f.read()
    for i in range(0, len(data) - 3, 4):
        val = struct.unpack('<I', data[i:i+4])[0]
        if val in constants:
            found.append({'offset': hex(i), 'value': hex(val), 'name': constants[val]})
    return found

def generate_report(filepath, fmt, hashes, entropy, strings_classified, tool_results, crypto_found):
    """Generate structured triage report."""
    report = {
        'file': os.path.abspath(filepath),
        'format': fmt,
        'size': os.path.getsize(filepath),
        'timestamp': datetime.now().isoformat(),
        'hashes': hashes,
        'entropy': round(entropy, 4),
        'packed': entropy > 7.0,
        'crypto_constants_found': crypto_found,
        'strings_summary': {
            k: len(v) for k, v in strings_classified.items()
        },
        'notable_strings': {
            'urls': strings_classified['urls'][:20],
            'ips': strings_classified['ips'][:20],
            'api_keys': strings_classified['api_keys'][:10],
            'crypto': strings_classified['crypto_indicators'][:20],
        },
        'tool_results': {k: v[:500] for k, v in tool_results.items()},  # Truncate
    }
    return report

def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <binary_file> [--json] [--output report.json]")
        sys.exit(1)

    filepath = sys.argv[1]
    if not os.path.exists(filepath):
        print(f"Error: {filepath} not found")
        sys.exit(1)

    output_json = '--json' in sys.argv

    # Phase 0: Platform Detection
    fmt = detect_format(filepath)
    print(f"[+] Format: {fmt}")

    # Basic info
    hashes = calc_hashes(filepath)
    entropy = calc_entropy(filepath)
    print(f"[+] Size: {os.path.getsize(filepath)} bytes")
    print(f"[+] SHA256: {hashes['sha256']}")
    print(f"[+] Entropy: {entropy:.4f}/8.0000 {'[PACKED]' if entropy > 7.0 else ''}")

    # Phase 1: Platform-specific triage
    tool_results = {}
    if fmt == 'ELF':
        tool_results = triage_elf(filepath)
    elif fmt == 'PE':
        tool_results = triage_pe(filepath)
    elif fmt in ('MACHO_LE', 'MACHO_BE', 'FAT_MACHO'):
        tool_results = triage_macho(filepath)
    elif fmt in ('DEX', 'APK'):
        tool_results = triage_apk(filepath)

    # Strings
    strings_list = extract_strings(filepath)
    strings_classified = classify_strings(strings_list)

    # Crypto constants
    crypto_found = find_crypto_constants(filepath)

    # Generate report
    report = generate_report(filepath, fmt, hashes, entropy, strings_classified, tool_results, crypto_found)

    if output_json:
        outfile = 'report.json'
        for i, arg in enumerate(sys.argv):
            if arg == '--output' and i + 1 < len(sys.argv):
                outfile = sys.argv[i + 1]
        with open(outfile, 'w') as f:
            json.dump(report, f, indent=2, default=str)
        print(f"[+] Report saved to {outfile}")
    else:
        print("\n=== TRIAGE REPORT ===")
        print(json.dumps(report, indent=2, default=str))

if __name__ == '__main__':
    main()
```

---

## 2. Ghidra Headless Batch Analysis

```bash
#!/bin/bash
# Ghidra headless batch analysis for all binaries in a directory
# Usage: ./ghidra_batch.sh <directory> [output_dir]

GHIDRA_HOME="${GHIDRA_HOME:-/opt/ghidra}"
INPUT_DIR="$1"
OUTPUT_DIR="${2:-./ghidra_output}"
PROJECT_NAME="batch_analysis_$(date +%s)"

if [ -z "$INPUT_DIR" ]; then
    echo "Usage: $0 <directory> [output_dir]"
    exit 1
fi

mkdir -p "$OUTPUT_DIR"

# Create analysis script
cat > /tmp/ghidra_export.py <<'PY'
# @category Analysis
from ghidra.app.decompiler import DecompInterface
from ghidra.program.model.symbol import SymbolType
import json, os

output_dir = os.environ.get("GHIDRA_OUTPUT_DIR", "/tmp/ghidra_output")
os.makedirs(output_dir, exist_ok=True)

results = {"functions": [], "strings": [], "imports": []}

# Decompile all functions
decompiler = DecompInterface()
decompiler.open(currentProgram)
fm = currentProgram.getFunctionManager()

count = 0
for func in fm.getFunctions(True):
    entry = str(func.getEntryPoint())
    name = func.getName()
    results["functions"].append({"name": name, "address": entry})

    # Decompile each function (limit to 500)
    if count < 500:
        decompile_results = decompiler.decompileFunction(func, 30, monitor)
        if decompile_results.decompileCompleted():
            c_code = decompile_results.getDecompiledFunction().getC()
            with open(os.path.join(output_dir, f"{name}_{entry.replace(':','_')}.c"), 'w') as f:
                f.write(c_code)
            count += 1

decompiler.dispose()

# Extract strings
listing = currentProgram.getListing()
for data in listing.getDefinedData(True):
    if data.hasStringValue():
        results["strings"].append({
            "value": data.getValue(),
            "address": str(data.getAddress())
        })

# Extract imports
st = currentProgram.getSymbolTable()
for sym in st.getExternalEntryPointIterator():
    results["imports"].append(str(sym))

# Save summary
with open(os.path.join(output_dir, "analysis_summary.json"), 'w') as f:
    json.dump(results, f, indent=2)

print(f"Analysis complete: {len(results['functions'])} functions, {len(results['strings'])} strings, {len(results['imports'])} imports")
PY

# Process each binary
find "$INPUT_DIR" -type f \( -perm -111 -o -name "*.so" -o -name "*.dll" -o -name "*.dylib" -o -name "*.exe" \) | while read binary; do
    echo "[+] Analyzing: $binary"
    binary_name=$(basename "$binary")
    export GHIDRA_OUTPUT_DIR="$OUTPUT_DIR/$binary_name"
    mkdir -p "$GHIDRA_OUTPUT_DIR"

    "$GHIDRA_HOME/support/analyzeHeadless" "$OUTPUT_DIR/ghidra_proj" "$PROJECT_NAME" \
        -import "$binary" \
        -overwrite \
        -postScript /tmp/ghidra_export.py \
        -scriptPath /tmp \
        2>&1 | tee "$GHIDRA_OUTPUT_DIR/ghidra_log.txt"
done
```

---

## 3. radare2 Scripted Analysis Pipeline

```python
#!/usr/bin/env python3
"""
radare2 scripted analysis pipeline via r2pipe.
"""
import r2pipe
import json
import sys

def analyze_binary(filepath):
    r2 = r2pipe.open(filepath)
    r2.cmd("aaa")  # Full analysis

    results = {}

    # Binary info
    results['info'] = json.loads(r2.cmd("ij"))

    # Functions
    results['functions'] = json.loads(r2.cmd("aflj"))

    # Imports
    results['imports'] = json.loads(r2.cmd("iij"))

    # Exports
    results['exports'] = json.loads(r2.cmd("iEj"))

    # Strings
    results['strings'] = json.loads(r2.cmd("izzj"))

    # Sections
    results['sections'] = json.loads(r2.cmd("iSj"))

    # Symbols
    results['symbols'] = json.loads(r2.cmd("isj"))

    # Cross-references (for each import)
    xrefs = {}
    for imp in results.get('imports', []):
        name = imp.get('name', '')
        if name:
            try:
                xrefs[name] = json.loads(r2.cmd(f"axtj @ {name}"))
            except:
                pass
    results['xrefs_to_imports'] = xrefs

    # Decompile main if exists
    main_funcs = [f for f in results['functions'] if 'main' in f.get('name', '').lower()]
    if main_funcs:
        addr = main_funcs[0]['offset']
        try:
            results['main_decompiled'] = r2.cmd(f"pdg @ {addr}")
        except:
            results['main_disasm'] = r2.cmd(f"pdf @ {addr}")

    r2.quit()
    return results

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <binary>")
        sys.exit(1)
    results = analyze_binary(sys.argv[1])
    print(json.dumps(results, indent=2, default=str))
```

---

## 4. Frida Auto-Hook Template

```javascript
// auto_hook.js — Universal Frida auto-hook template
// Usage: frida -U -f com.target.app -l auto_hook.js --no-pause

var CONFIG = {
    HOOK_JAVA: true,       // Hook Java methods (Android)
    HOOK_CRYPTO: true,     // Hook crypto operations
    HOOK_NETWORK: true,    // Hook network calls
    HOOK_FILE: true,       // Hook file I/O
    HOOK_NATIVE: true,     // Hook native functions
    NATIVE_LIBS: ["libnative.so", "libssl.so"],  // Native libs to hook
    JAVA_CLASSES: ["com.example.SecretClass"],    // Java classes to hook
    LOG_TAG: "[AUTO-HOOK]"
};

function log(msg) {
    console.log(CONFIG.LOG_TAG + " " + msg);
}

// === JAVA HOOKS (Android) ===
if (CONFIG.HOOK_JAVA && Java.available) {
    Java.perform(function() {
        log("Java runtime available, setting up hooks...");

        // Crypto hooks
        if (CONFIG.HOOK_CRYPTO) {
            try {
                var Cipher = Java.use("javax.crypto.Cipher");
                Cipher.doFinal.overload("[B").implementation = function(input) {
                    log("Cipher.doFinal() called");
                    log("  Algorithm: " + this.getAlgorithm());
                    log("  Input (" + input.length + " bytes): " + bytesToHex(input));
                    var result = this.doFinal(input);
                    if (result) log("  Output (" + result.length + " bytes): " + bytesToHex(result));
                    return result;
                };
            } catch(e) { log("Cipher hook failed: " + e); }

            try {
                var Mac = Java.use("javax.crypto.Mac");
                Mac.doFinal.overload("[B").implementation = function(input) {
                    log("Mac.doFinal() called, algorithm: " + this.getAlgorithm());
                    var result = this.doFinal(input);
                    if (result) log("  Result: " + bytesToHex(result));
                    return result;
                };
            } catch(e) {}

            try {
                var MessageDigest = Java.use("java.security.MessageDigest");
                MessageDigest.getInstance.overload("java.lang.String").implementation = function(algo) {
                    log("MessageDigest.getInstance: " + algo);
                    return this.getInstance(algo);
                };
                MessageDigest.digest.overload("[B").implementation = function(input) {
                    log("MessageDigest.digest(" + this.getAlgorithm() + ")");
                    var result = this.digest(input);
                    log("  Result: " + bytesToHex(result));
                    return result;
                };
            } catch(e) {}
        }

        // Network hooks
        if (CONFIG.HOOK_NETWORK) {
            try {
                var URL = Java.use("java.net.URL");
                URL.$init.overload("java.lang.String").implementation = function(url) {
                    log("URL: " + url);
                    return this.$init(url);
                };
            } catch(e) {}

            try {
                var OkHttpClient = Java.use("okhttp3.OkHttpClient");
                // Hook OkHttp Call
                var RealCall = Java.use("okhttp3.internal.connection.RealCall");
                RealCall.execute.implementation = function() {
                    var req = this.request();
                    log("OkHTTP " + req.method() + " " + req.url().toString());
                    var resp = this.execute();
                    log("  Response: " + resp.code());
                    return resp;
                };
            } catch(e) {}
        }

        // File I/O hooks
        if (CONFIG.HOOK_FILE) {
            try {
                var File = Java.use("java.io.File");
                File.$init.overload("java.lang.String").implementation = function(path) {
                    if (path.startsWith("/data/") || path.startsWith("/sdcard/")) {
                        log("File access: " + path);
                    }
                    return this.$init(path);
                };
            } catch(e) {}

            try {
                var FileInputStream = Java.use("java.io.FileInputStream");
                FileInputStream.$init.overload("java.lang.String").implementation = function(path) {
                    log("FileInputStream: " + path);
                    return this.$init(path);
                };
            } catch(e) {}

            try {
                var FileOutputStream = Java.use("java.io.FileOutputStream");
                FileOutputStream.$init.overload("java.lang.String").implementation = function(path) {
                    log("FileOutputStream: " + path);
                    return this.$init(path);
                };
            } catch(e) {}
        }

        // Custom class hooks
        CONFIG.JAVA_CLASSES.forEach(function(className) {
            try {
                var cls = Java.use(className);
                var methods = cls.class.getDeclaredMethods();
                methods.forEach(function(method) {
                    var methodName = method.getName();
                    try {
                        cls[methodName].implementation = function() {
                            log(className + "." + methodName + "() called");
                            for (var i = 0; i < arguments.length; i++) {
                                log("  arg" + i + ": " + arguments[i]);
                            }
                            var ret = this[methodName].apply(this, arguments);
                            log("  return: " + ret);
                            return ret;
                        };
                    } catch(e) {}
                });
            } catch(e) { log("Class hook failed for " + className + ": " + e); }
        });
    });
}

// === NATIVE HOOKS (All platforms) ===
if (CONFIG.HOOK_NATIVE) {
    // Generic libc/libc.so.6/libSystem hooks
    var openPtr = Module.findExportByName(null, "open");
    if (openPtr) {
        Interceptor.attach(openPtr, {
            onEnter: function(args) {
                try { log("open(" + args[0].readUtf8String() + ")"); } catch(e) {}
            }
        });
    }

    var connectPtr = Module.findExportByName(null, "connect");
    if (connectPtr) {
        Interceptor.attach(connectPtr, {
            onEnter: function(args) {
                var sockaddr = args[1];
                var family = sockaddr.readU16();
                if (family === 2) { // AF_INET
                    var port = (sockaddr.add(2).readU8() << 8) | sockaddr.add(3).readU8();
                    var ip = sockaddr.add(4).readU8() + "." + sockaddr.add(5).readU8() + "." +
                             sockaddr.add(6).readU8() + "." + sockaddr.add(7).readU8();
                    log("connect(" + ip + ":" + port + ")");
                }
            }
        });
    }

    // Platform-specific hooks
    var IsDebuggerPresent = Module.findExportByName("kernel32.dll", "IsDebuggerPresent");
    if (IsDebuggerPresent) {
        Interceptor.attach(IsDebuggerPresent, {
            onLeave: function(retval) { retval.replace(0); }
        });
        log("IsDebuggerPresent bypassed");
    }

    // Hook specified native libraries
    CONFIG.NATIVE_LIBS.forEach(function(libName) {
        var mod = Process.findModuleByName(libName);
        if (mod) {
            log("Found native lib: " + libName + " @ " + mod.base);
            mod.enumerateExports().forEach(function(exp) {
                if (exp.type === 'function') {
                    log("  Export: " + exp.name + " @ " + exp.address);
                }
            });
        }
    });
}

function bytesToHex(bytes) {
    if (!bytes) return "null";
    var hex = "";
    for (var i = 0; i < Math.min(bytes.length, 64); i++) {
        hex += ("0" + (bytes[i] & 0xFF).toString(16)).slice(-2);
    }
    return hex + (bytes.length > 64 ? "..." : "");
}
```

---

## 5. angr Symbolic Execution Template

```python
#!/usr/bin/env python3
"""
angr symbolic execution template.
Finds path from entry point to target address while avoiding bad paths.
"""
import angr
import claripy
import sys

def symbolic_execute(binary_path, find_addr=None, avoid_addrs=None,
                     start_addr=None, concrete_input=None):
    """Run symbolic execution on binary."""
    avoid_addrs = avoid_addrs or []

    proj = angr.Project(binary_path, auto_load_libs=False)

    # Create initial state
    if start_addr:
        state = proj.factory.blank_state(addr=start_addr)
    else:
        state = proj.factory.entry_state()

    # Add concrete input if provided
    if concrete_input:
        for addr, val in concrete_input.items():
            state.memory.store(addr, claripy.BVV(val, 32))

    # Set up simulation manager
    simgr = proj.factory.simulation_manager(state)

    # Run exploration
    if find_addr:
        print(f"[*] Exploring: find=0x{find_addr:x}, avoid={[hex(a) for a in avoid_addrs]}")
        simgr.explore(find=find_addr, avoid=avoid_addrs)
    else:
        print("[*] Running without target (exploration mode)")
        simgr.run(n=1000)

    # Report results
    print(f"[*] Active: {len(simgr.active)}, Found: {len(simgr.found)}, "
          f"Avoided: {len(simgr.avoid) if hasattr(simgr,'avoid') else 0}")

    if simgr.found:
        found_state = simgr.found[0]
        print("[+] Found path to target!")
        print(f"    Stdin:  {found_state.posix.dumps(0)}")
        print(f"    Stdout: {found_state.posix.dumps(1)}")

        # Extract constraints
        solver = found_state.solver
        for i, var in enumerate(found_state.solver.variables):
            val = solver.eval(var, as_bytes=True)
            print(f"    Var {i}: {val}")

        return found_state
    else:
        print("[-] No path found to target address")
        if simgr.errored:
            for err in simgr.errored[:5]:
                print(f"    Error: {err}")
        return None

if __name__ == '__main__':
    if len(sys.argv) < 3:
        print(f"Usage: {sys.argv[0]} <binary> <find_addr_hex> [avoid_addr1,avoid_addr2,...]")
        sys.exit(1)

    binary = sys.argv[1]
    find = int(sys.argv[2], 16) if sys.argv[2].startswith('0x') else int(sys.argv[2])
    avoid = []
    if len(sys.argv) > 3:
        avoid = [int(a, 16) if a.startswith('0x') else int(a) for a in sys.argv[3].split(',')]

    symbolic_execute(binary, find_addr=find, avoid_addrs=avoid)
```

---

## 6. Binary Diffing Script

```python
#!/usr/bin/env python3
"""
Binary diffing: compare two binaries and identify patched functions.
Requires: pip install r2pipe
"""
import r2pipe
import json
import sys

def extract_functions(filepath):
    """Extract function signatures from binary."""
    r2 = r2pipe.open(filepath)
    r2.cmd("aaa")
    funcs = json.loads(r2.cmd("aflj"))
    results = {}
    for f in funcs:
        name = f['name']
        addr = f['offset']
        size = f['size']
        # Get function bytes for comparison
        r2.cmd(f"s {addr}")
        bytes_hex = r2.cmd(f"p8 {size}").strip()
        # Get signature (mnemonics only, no offsets)
        disasm = r2.cmd(f"pdi {size} @ {addr}")
        sig_lines = []
        for line in disasm.split('\n'):
            parts = line.strip().split(';')[0]  # Remove comments
            parts = parts.split()
            if len(parts) >= 3:
                sig_lines.append(' '.join(parts[2:]))  # Mnemonic + operands (no address)
        results[name] = {
            'addr': addr,
            'size': size,
            'bytes': bytes_hex,
            'signature': '\n'.join(sig_lines),
        }
    r2.quit()
    return results

def diff_binaries(file1, file2):
    """Compare two binaries and find differences."""
    funcs1 = extract_functions(file1)
    funcs2 = extract_functions(file2)

    all_names = set(funcs1.keys()) | set(funcs2.keys())
    added = []
    removed = []
    modified = []
    unchanged = []

    for name in sorted(all_names):
        if name not in funcs1:
            added.append(name)
        elif name not in funcs2:
            removed.append(name)
        elif funcs1[name]['bytes'] != funcs2[name]['bytes']:
            modified.append(name)
        else:
            unchanged.append(name)

    print(f"=== BINARY DIFF: {file1} vs {file2} ===")
    print(f"  Added: {len(added)}")
    print(f"  Removed: {len(removed)}")
    print(f"  Modified: {len(modified)}")
    print(f"  Unchanged: {len(unchanged)}")

    if modified:
        print("\n  Modified functions:")
        for name in modified:
            print(f"    - {name} (v1: 0x{funcs1[name]['addr']:x}, v2: 0x{funcs2[name]['addr']:x})")

    if added:
        print("\n  Added functions:")
        for name in added:
            print(f"    + {name} (0x{funcs2[name]['addr']:x})")

    if removed:
        print("\n  Removed functions:")
        for name in removed:
            print(f"    - {name} (0x{funcs1[name]['addr']:x})")

    return {'added': added, 'removed': removed, 'modified': modified, 'unchanged': unchanged}

if __name__ == '__main__':
    if len(sys.argv) < 3:
        print(f"Usage: {sys.argv[0]} <binary_v1> <binary_v2>")
        sys.exit(1)
    diff_binaries(sys.argv[1], sys.argv[2])
```

---

## 7. String Extraction and Classification Script

*(See scripts/strings-extract.py for the standalone version)*

---

## 8. Import/Export Table Analysis Script

```python
#!/usr/bin/env python3
"""
Import/Export table analyzer for ELF, PE, Mach-O.
"""
import sys
import json

def analyze_elf(filepath):
    """Analyze ELF imports/exports using readelf."""
    import subprocess
    results = {'imports': [], 'exports': [], 'libs': []}

    # Dynamic symbols
    out = subprocess.run(['readelf', '--dyn-syms', filepath], capture_output=True, text=True)
    for line in out.stdout.split('\n'):
        if 'UND' in line:  # Undefined = import
            parts = line.strip().split()
            if len(parts) >= 8:
                results['imports'].append({'name': parts[7], 'section': 'UND'})
        elif 'FUNC' in line and 'GLOBAL' in line:
            parts = line.strip().split()
            if len(parts) >= 8:
                results['exports'].append({'name': parts[7], 'addr': parts[1]})

    # Needed libraries
    out = subprocess.run(['readelf', '-d', filepath], capture_output=True, text=True)
    for line in out.stdout.split('\n'):
        if 'NEEDED' in line:
            lib = line.split('[')[-1].split(']')[0] if '[' in line else ''
            if lib:
                results['libs'].append(lib)

    return results

def analyze_pe(filepath):
    """Analyze PE imports/exports using pefile."""
    import pefile
    pe = pefile.PE(filepath)
    results = {'imports': [], 'exports': [], 'libs': []}

    if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode('utf-8', 'replace')
            results['libs'].append(dll)
            for imp in entry.imports:
                name = imp.name.decode('utf-8', 'replace') if imp.name else f"ord({imp.ordinal})"
                results['imports'].append({'dll': dll, 'name': name, 'addr': hex(imp.address)})

    if hasattr(pe, 'DIRECTORY_ENTRY_EXPORT'):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            name = exp.name.decode('utf-8', 'replace') if exp.name else f"ord({exp.ordinal})"
            results['exports'].append({'name': name, 'addr': hex(exp.address)})

    pe.close()
    return results

def analyze_macho(filepath):
    """Analyze Mach-O imports/exports."""
    import subprocess
    results = {'imports': [], 'exports': [], 'libs': []}

    # Linked libraries
    out = subprocess.run(['otool', '-L', filepath], capture_output=True, text=True)
    for line in out.stdout.split('\n')[1:]:  # Skip first line (binary name)
        lib = line.strip().split()[0] if line.strip() else ''
        if lib:
            results['libs'].append(lib)

    # Exports
    out = subprocess.run(['nm', '-gU', filepath], capture_output=True, text=True)
    for line in out.stdout.split('\n'):
        parts = line.strip().split()
        if len(parts) >= 3 and parts[1] == 'T':
            results['exports'].append({'name': parts[2], 'addr': parts[0]})
        elif len(parts) >= 2 and parts[0] == 'U':
            results['imports'].append({'name': parts[1]})

    return results

if __name__ == '__main__':
    filepath = sys.argv[1]
    with open(filepath, 'rb') as f:
        magic = f.read(4)

    if magic[:4] == b'\x7fELF':
        results = analyze_elf(filepath)
    elif magic[:2] == b'MZ':
        results = analyze_pe(filepath)
    elif magic[:4] in (b'\xce\xfa\xed\xfe', b'\xfe\xed\xfa\xce', b'\xca\xfe\xba\xbe'):
        results = analyze_macho(filepath)
    else:
        print(f"Unknown format: {magic.hex()}")
        sys.exit(1)

    print(json.dumps(results, indent=2))
```

---

## 9. Entropy Analysis Script

```python
#!/usr/bin/env python3
"""
Section-level entropy analysis for any binary format.
High entropy (>7.0) suggests packing/encryption.
"""
import math
import sys
import struct
import json

def section_entropy(data):
    """Calculate Shannon entropy of byte data."""
    if not data:
        return 0.0
    freq = {}
    for b in data:
        freq[b] = freq.get(b, 0) + 1
    e = 0.0
    for count in freq.values():
        p = count / len(data)
        if p > 0:
            e -= p * math.log2(p)
    return e

def analyze_elf_sections(filepath):
    """Analyze ELF section entropy."""
    import subprocess
    results = []
    try:
        out = subprocess.run(['readelf', '-S', filepath], capture_output=True, text=True)
        with open(filepath, 'rb') as f:
            file_data = f.read()
        for line in out.stdout.split('\n'):
            if '] ' in line and 'PROGBITS' in line or 'NOBITS' in line:
                parts = line.strip().split()
                if len(parts) >= 6:
                    name = parts[line.strip().index('] ')+2:].split()[0] if '] ' in line else ''
                    try:
                        offset = int(parts[4], 16) if parts[4].startswith('0x') else int(parts[4])
                        size = int(parts[5], 16) if parts[5].startswith('0x') else int(parts[5])
                        section_data = file_data[offset:offset+size]
                        ent = section_entropy(section_data)
                        results.append({
                            'name': name, 'offset': hex(offset),
                            'size': size, 'entropy': round(ent, 4),
                            'packed': ent > 7.0
                        })
                    except (ValueError, IndexError):
                        pass
    except Exception as e:
        print(f"ELF analysis error: {e}")
    return results

def analyze_pe_sections(filepath):
    """Analyze PE section entropy using pefile."""
    import pefile
    pe = pefile.PE(filepath)
    results = []
    for section in pe.sections:
        name = section.Name.decode('utf-8', 'replace').rstrip('\x00')
        ent = section.get_entropy()
        results.append({
            'name': name,
            'virtual_size': section.Misc_VirtualSize,
            'raw_size': section.SizeOfRawData,
            'entropy': round(ent, 4),
            'packed': ent > 7.0
        })
    pe.close()
    return results

def analyze_generic(filepath, chunk_size=4096):
    """Generic sliding-window entropy analysis."""
    with open(filepath, 'rb') as f:
        data = f.read()

    results = []
    for offset in range(0, len(data), chunk_size):
        chunk = data[offset:offset+chunk_size]
        ent = section_entropy(chunk)
        results.append({
            'offset': hex(offset),
            'size': len(chunk),
            'entropy': round(ent, 4),
            'packed': ent > 7.0
        })
    return results

if __name__ == '__main__':
    filepath = sys.argv[1]
    with open(filepath, 'rb') as f:
        magic = f.read(4)

    if magic[:4] == b'\x7fELF':
        results = analyze_elf_sections(filepath)
    elif magic[:2] == b'MZ':
        results = analyze_pe_sections(filepath)
    else:
        results = analyze_generic(filepath)

    print(json.dumps(results, indent=2))
    packed = [r for r in results if r.get('packed')]
    if packed:
        print(f"\n[!] HIGH ENTROPY SECTIONS (likely packed/encrypted):")
        for s in packed:
            print(f"    {s['name']}: entropy={s['entropy']}")
```

---

## 10. Cross-Reference Analysis Script

```python
#!/usr/bin/env python3
"""
Cross-reference analysis: find which functions call which other functions.
Requires: pip install r2pipe
"""
import r2pipe
import json
import sys
from collections import defaultdict

def analyze_xrefs(filepath):
    r2 = r2pipe.open(filepath)
    r2.cmd("aaa")

    # Get all functions
    funcs = json.loads(r2.cmd("aflj"))
    func_map = {f['offset']: f['name'] for f in funcs}

    # Build call graph
    call_graph = defaultdict(list)
    called_by = defaultdict(list)

    for func in funcs:
        addr = func['offset']
        name = func['name']
        # Get XREFs from this function
        try:
            xrefs = json.loads(r2.cmd(f"axfj @ {addr}"))
            for xref in xrefs:
                target = xref.get('to', 0)
                if target in func_map:
                    call_graph[name].append(func_map[target])
                    called_by[func_map[target]].append(name)
        except:
            pass

    r2.quit()
    return dict(call_graph), dict(called_by)

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <binary>")
        sys.exit(1)

    call_graph, called_by = analyze_xrefs(sys.argv[1])

    print("=== CALL GRAPH (who calls whom) ===")
    for caller, callees in sorted(call_graph.items()):
        print(f"  {caller} → {', '.join(set(callees))}")

    print("\n=== CALLED BY (who is called by whom) ===")
    for callee, callers in sorted(called_by.items()):
        print(f"  {callee} ← {', '.join(set(callers))}")
```
