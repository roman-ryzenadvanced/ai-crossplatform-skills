#!/bin/bash
# =============================================================================
# Universal Binary Triage Script
# Auto-detects binary format and runs appropriate triage commands
# Supports: ELF, PE, Mach-O, DEX, APK, WASM
# =============================================================================
set -euo pipefail

VERSION="1.0.0"
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

usage() {
    echo "Usage: $0 <binary_file> [--output <dir>] [--verbose] [--json]"
    echo ""
    echo "Options:"
    echo "  --output <dir>   Output directory (default: ./triage_<filename>)"
    echo "  --verbose        Show all tool output"
    echo "  --json           Generate JSON report"
    echo "  --help           Show this help"
    exit 1
}

log_info()  { echo -e "${CYAN}[+]${NC} $1"; }
log_warn()  { echo -e "${YELLOW}[!]${NC} $1"; }
log_error() { echo -e "${RED}[-]${NC} $1"; }
log_good()  { echo -e "${GREEN}[✓]${NC} $1"; }

# Defaults
VERBOSE=0
JSON_OUTPUT=0
OUTPUT_DIR=""

# Parse args
TARGET=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --output)   OUTPUT_DIR="$2"; shift 2 ;;
        --verbose)  VERBOSE=1; shift ;;
        --json)     JSON_OUTPUT=1; shift ;;
        --help|-h)  usage ;;
        -*)
            log_error "Unknown option: $1"
            usage
            ;;
        *)
            if [ -z "$TARGET" ]; then
                TARGET="$1"
            else
                log_error "Multiple targets specified"
                usage
            fi
            shift
            ;;
    esac
done

if [ -z "$TARGET" ]; then
    log_error "No target file specified"
    usage
fi

if [ ! -f "$TARGET" ]; then
    log_error "File not found: $TARGET"
    exit 1
fi

# Setup output directory
BASENAME=$(basename "$TARGET")
if [ -z "$OUTPUT_DIR" ]; then
    OUTPUT_DIR="./triage_${BASENAME}"
fi
mkdir -p "$OUTPUT_DIR"

# Check for required tools
check_tool() {
    if command -v "$1" &>/dev/null; then
        return 0
    else
        return 1
    fi
}

suggest_install() {
    local tool="$1"
    local platform="$2"
    case "$platform" in
        linux)
            echo "  Install: sudo apt install $tool (Debian/Ubuntu) or sudo dnf install $tool (Fedora)"
            ;;
        macos)
            echo "  Install: brew install $tool"
            ;;
        *)
            echo "  Install $tool for your platform"
            ;;
    esac
}

DETECTED_OS="linux"
if [[ "$(uname)" == "Darwin" ]]; then
    DETECTED_OS="macos"
fi

# =============================================================================
# Phase 0: Format Detection
# =============================================================================
log_info "Phase 0: Platform Detection"

MAGIC=$(xxd -l 8 "$TARGET" | head -1)
MAGIC_HEX=$(xxd -p -l 8 "$TARGET" | head -1)
FORMAT="UNKNOWN"
PLATFORM="unknown"
ARCH="unknown"
BITNESS="unknown"

if [[ "$MAGIC_HEX" == 7f454c46* ]]; then
    FORMAT="ELF"
    PLATFORM="linux"
    log_good "Format: ELF (Linux/Unix)"
    # Detect architecture
    EI_CLASS=$(xxd -s 4 -l 1 -p "$TARGET")
    if [ "$EI_CLASS" == "01" ]; then BITNESS="32-bit"; else BITNESS="64-bit"; fi
    if check_tool readelf; then
        ARCH=$(readelf -h "$TARGET" 2>/dev/null | grep "Machine:" | awk '{print $2}' || echo "unknown")
    fi
    log_info "Architecture: $ARCH, $BITNESS"

elif [[ "$MAGIC_HEX" == 4d5a* ]]; then
    FORMAT="PE"
    PLATFORM="windows"
    log_good "Format: PE (Windows)"
    # Check for .NET
    if check_tool python3; then
        DOTNET=$(python3 -c "
try:
    import pefile
    pe=pefile.PE('$TARGET')
    if hasattr(pe,'DIRECTORY_ENTRY_COM_DESCRIPTOR'):
        print('yes')
    else:
        print('no')
    pe.close()
except:
    print('unknown')
" 2>/dev/null || echo "unknown")
        if [ "$DOTNET" == "yes" ]; then
            log_info ".NET assembly detected"
        fi
    fi

elif [[ "$MAGIC_HEX" == cefaedfe* ]]; then
    FORMAT="MACHO"
    PLATFORM="macos"
    log_good "Format: Mach-O 64-bit (macOS, little-endian)"

elif [[ "$MAGIC_HEX" == feedface* ]]; then
    FORMAT="MACHO"
    PLATFORM="macos"
    log_good "Format: Mach-O 32-bit (macOS, big-endian)"

elif [[ "$MAGIC_HEX" == cafebabe* ]]; then
    FORMAT="FAT_MACHO"
    PLATFORM="macos"
    log_good "Format: Universal/FAT Mach-O (macOS)"

elif [[ "$MAGIC_HEX" == 6465780a* ]]; then
    FORMAT="DEX"
    PLATFORM="android"
    log_good "Format: DEX (Android Dalvik)"

elif [[ "$MAGIC_HEX" == 0061736d* ]]; then
    FORMAT="WASM"
    PLATFORM="web"
    log_good "Format: WebAssembly"

elif [[ "$MAGIC_HEX" == 504b0304* ]]; then
    # ZIP — check for APK
    if unzip -l "$TARGET" 2>/dev/null | grep -q "AndroidManifest.xml"; then
        FORMAT="APK"
        PLATFORM="android"
        log_good "Format: APK (Android)"
    elif unzip -l "$TARGET" 2>/dev/null | grep -q "Payload/"; then
        FORMAT="IPA"
        PLATFORM="ios"
        log_good "Format: IPA (iOS)"
    else
        FORMAT="ZIP"
        log_warn "Format: ZIP (contents unknown)"
    fi
else
    log_warn "Unknown format. Magic: $MAGIC_HEX"
fi

# =============================================================================
# Phase 1: Triage
# =============================================================================
log_info "Phase 1: Triage"

# File info
echo "=== FILE INFO ===" > "$OUTPUT_DIR/triage.txt"
file "$TARGET" >> "$OUTPUT_DIR/triage.txt"
ls -la "$TARGET" >> "$OUTPUT_DIR/triage.txt"

# Hashes
echo -e "\n=== HASHES ===" >> "$OUTPUT_DIR/triage.txt"
md5sum "$TARGET" >> "$OUTPUT_DIR/triage.txt" 2>/dev/null || md5 "$TARGET" >> "$OUTPUT_DIR/triage.txt" 2>/dev/null
sha256sum "$TARGET" >> "$OUTPUT_DIR/triage.txt" 2>/dev/null || shasum -a 256 "$TARGET" >> "$OUTPUT_DIR/triage.txt" 2>/dev/null

# Entropy
echo -e "\n=== ENTROPY ===" >> "$OUTPUT_DIR/triage.txt"
ENTROPY=$(python3 -c "
import math,sys
d=open(sys.argv[1],'rb').read(); s=len(d)
e=-sum((d.count(b)/s)*math.log2(d.count(b)/s) for b in set(d)) if s else 0
print(f'{e:.4f}')
" "$TARGET" 2>/dev/null || echo "unknown")
if [ "$ENTROPY" != "unknown" ]; then
    IS_PACKED=$(python3 -c "print('PACKED' if float('$ENTROPY') > 7.0 else 'NORMAL')")
    echo "Overall entropy: $ENTROPY/8.0000 [$IS_PACKED]" >> "$OUTPUT_DIR/triage.txt"
    if [ "$IS_PACKED" == "PACKED" ]; then
        log_warn "High entropy detected ($ENTROPY) — binary may be packed/encrypted"
    else
        log_good "Entropy normal ($ENTROPY)"
    fi
fi

# Strings
echo -e "\n=== STRINGS ===" >> "$OUTPUT_DIR/triage.txt"
if check_tool strings; then
    strings -a -n 4 "$TARGET" > "$OUTPUT_DIR/strings.txt"
    STR_COUNT=$(wc -l < "$OUTPUT_DIR/strings.txt")
    log_info "Extracted $STR_COUNT strings"

    # Notable strings
    echo "Notable strings:" >> "$OUTPUT_DIR/triage.txt"
    rg -i "http|https|ftp|\.onion" "$OUTPUT_DIR/strings.txt" > "$OUTPUT_DIR/urls.txt" 2>/dev/null || true
    URL_COUNT=$(wc -l < "$OUTPUT_DIR/urls.txt" 2>/dev/null || echo 0)
    rg -iE "\b([0-9]{1,3}\.){3}[0-9]{1,3}\b" "$OUTPUT_DIR/strings.txt" > "$OUTPUT_DIR/ips.txt" 2>/dev/null || true
    IP_COUNT=$(wc -l < "$OUTPUT_DIR/ips.txt" 2>/dev/null || echo 0)
    rg -i "password|passwd|key|secret|token|api.key|AKIA[0-9A-Z]{16}" "$OUTPUT_DIR/strings.txt" > "$OUTPUT_DIR/secrets.txt" 2>/dev/null || true
    SECRET_COUNT=$(wc -l < "$OUTPUT_DIR/secrets.txt" 2>/dev/null || echo 0)

    log_info "  URLs: $URL_COUNT, IPs: $IP_COUNT, Potential secrets: $SECRET_COUNT"
else
    log_warn "'strings' not installed"
    suggest_install "binutils" "$DETECTED_OS"
fi

# =============================================================================
# Platform-specific triage
# =============================================================================

if [ "$FORMAT" == "ELF" ]; then
    log_info "Running ELF triage..."

    if check_tool readelf; then
        readelf -h "$TARGET" > "$OUTPUT_DIR/elf_header.txt" 2>/dev/null
        readelf -S "$TARGET" > "$OUTPUT_DIR/sections.txt" 2>/dev/null
        readelf -l "$TARGET" > "$OUTPUT_DIR/segments.txt" 2>/dev/null
        readelf --dyn-syms "$TARGET" > "$OUTPUT_DIR/dynamic_symbols.txt" 2>/dev/null
        readelf -r "$TARGET" > "$OUTPUT_DIR/relocations.txt" 2>/dev/null
        readelf -d "$TARGET" > "$OUTPUT_DIR/dynamic.txt" 2>/dev/null
        log_good "ELF headers, sections, symbols extracted"
    else
        log_warn "'readelf' not installed"
        suggest_install "binutils" "$DETECTED_OS"
    fi

    if check_tool checksec; then
        checksec --file="$TARGET" > "$OUTPUT_DIR/checksec.txt" 2>/dev/null
        log_good "Security mitigations checked"
        if [ "$VERBOSE" -eq 1 ]; then
            cat "$OUTPUT_DIR/checksec.txt"
        fi
    else
        log_warn "'checksec' not installed. Install: sudo apt install checksec"
    fi

    if check_tool nm; then
        nm -D "$TARGET" > "$OUTPUT_DIR/nm_dynamic.txt" 2>/dev/null
        log_good "Symbol table extracted"
    fi

elif [ "$FORMAT" == "PE" ]; then
    log_info "Running PE triage..."

    if python3 -c "import pefile" 2>/dev/null; then
        python3 -c "
import pefile, json
pe = pefile.PE('$TARGET')
info = {
    'machine': hex(pe.FILE_HEADER.Machine),
    'sections': pe.FILE_HEADER.NumberOfSections,
    'timestamp': pe.FILE_HEADER.TimeDateStamp,
    'entry_point': hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
    'image_base': hex(pe.OPTIONAL_HEADER.ImageBase),
    'dll_characteristics': hex(pe.OPTIONAL_HEADER.DllCharacteristics),
    'nx': bool(pe.OPTIONAL_HEADER.DllCharacteristics & 0x100),
    'aslr': bool(pe.OPTIONAL_HEADER.DllCharacteristics & 0x40),
    'cfg': bool(pe.OPTIONAL_HEADER.DllCharacteristics & 0x4000),
    'dotnet': hasattr(pe, 'DIRECTORY_ENTRY_COM_DESCRIPTOR'),
}
with open('$OUTPUT_DIR/pe_info.json', 'w') as f:
    json.dump(info, f, indent=2)
pe.close()
" 2>/dev/null
        log_good "PE analysis complete (pefile)"
    else
        log_warn "'pefile' not installed. Install: pip3 install pefile"
    fi

    if check_tool objdump; then
        objdump -f "$TARGET" > "$OUTPUT_DIR/pe_headers.txt" 2>/dev/null
        objdump -h "$TARGET" > "$OUTPUT_DIR/pe_sections.txt" 2>/dev/null
        objdump -p "$TARGET" > "$OUTPUT_DIR/pe_imports.txt" 2>/dev/null
        log_good "PE headers extracted (objdump)"
    fi

elif [ "$FORMAT" == "MACHO" ] || [ "$FORMAT" == "FAT_MACHO" ]; then
    log_info "Running Mach-O triage..."

    if check_tool otool; then
        otool -h "$TARGET" > "$OUTPUT_DIR/macho_header.txt" 2>/dev/null
        otool -l "$TARGET" > "$OUTPUT_DIR/load_commands.txt" 2>/dev/null
        otool -L "$TARGET" > "$OUTPUT_DIR/linked_libs.txt" 2>/dev/null
        log_good "Mach-O headers extracted"
    else
        log_warn "'otool' not found (macOS only)"
    fi

    if check_tool lipo; then
        lipo -info "$TARGET" > "$OUTPUT_DIR/architectures.txt" 2>/dev/null
        log_good "Architecture info extracted"
    fi

    if check_tool codesign; then
        codesign -dvvv "$TARGET" > "$OUTPUT_DIR/codesign.txt" 2>&1 || true
        codesign -d --entitlements :- "$TARGET" > "$OUTPUT_DIR/entitlements.txt" 2>&1 || true
        log_good "Code signing info extracted"
    fi

    if check_tool nm; then
        nm -gU "$TARGET" > "$OUTPUT_DIR/exports.txt" 2>/dev/null
        nm "$TARGET" > "$OUTPUT_DIR/symbols.txt" 2>/dev/null
        log_good "Symbols extracted"
    fi

    if check_tool class-dump; then
        class-dump "$TARGET" > "$OUTPUT_DIR/class_dump.txt" 2>/dev/null
        log_good "Obj-C classes dumped"
    else
        log_warn "'class-dump' not installed. Install: brew install class-dump"
    fi

elif [ "$FORMAT" == "APK" ]; then
    log_info "Running APK triage..."

    if check_tool aapt; then
        aapt dump badging "$TARGET" > "$OUTPUT_DIR/apk_badging.txt" 2>/dev/null
        aapt dump permissions "$TARGET" > "$OUTPUT_DIR/apk_permissions.txt" 2>/dev/null
        log_good "APK info extracted (aapt)"
    else
        log_warn "'aapt' not installed. Install via Android SDK build-tools"
    fi

    if check_tool apktool; then
        log_info "Decoding APK with apktool..."
        apktool d -f -s "$TARGET" -o "$OUTPUT_DIR/apk_decoded" >/dev/null 2>&1
        log_good "APK decoded"
    else
        log_warn "'apktool' not installed. Install: sudo apt install apktool"
    fi

    if check_tool jadx; then
        log_info "Decompiling with JADX..."
        jadx "$TARGET" -d "$OUTPUT_DIR/jadx_out" --show-bad-code >/dev/null 2>&1
        log_good "Decompilation complete"
    else
        log_warn "'jadx' not installed. Download from https://github.com/skylot/jadx/releases"
    fi

elif [ "$FORMAT" == "DEX" ]; then
    log_info "Running DEX triage..."

    if check_tool dexdump; then
        dexdump -f "$TARGET" > "$OUTPUT_DIR/dex_info.txt" 2>/dev/null
        log_good "DEX info extracted"
    fi

    if check_tool jadx; then
        jadx "$TARGET" -d "$OUTPUT_DIR/jadx_out" --show-bad-code >/dev/null 2>&1
        log_good "Decompilation complete"
    fi
fi

# =============================================================================
# Crypto constants search
# =============================================================================
log_info "Searching for crypto constants..."
python3 -c "
import struct, sys
constants = {
    0x67452301: 'MD5/SHA1 init', 0xEFCDAB89: 'MD5 init H1',
    0x98BADCFE: 'MD5 init H2', 0x10325476: 'MD5 init H3',
    0xC3D2E1F0: 'SHA1 init H4', 0x6A09E667: 'SHA-256 init',
    0x9E3779B9: 'TEA/XTEA delta', 0x61707865: 'ChaCha20 sigma0',
    0x428A2F98: 'SHA-256 K[0]',
}
data = open(sys.argv[1], 'rb').read()
found = []
for i in range(0, len(data)-3, 4):
    val = struct.unpack('<I', data[i:i+4])[0]
    if val in constants:
        found.append(f'  0x{i:08x}: {constants[val]} (0x{val:08x})')
if found:
    print(f'Found {len(found)} crypto constants:')
    for f in found[:20]: print(f)
else:
    print('No known crypto constants found')
" "$TARGET" > "$OUTPUT_DIR/crypto_constants.txt" 2>/dev/null
log_good "Crypto constant scan complete"

# =============================================================================
# Summary
# =============================================================================
echo ""
echo "============================================"
echo "  TRIAGE COMPLETE"
echo "============================================"
echo "  File:      $TARGET"
echo "  Format:    $FORMAT ($PLATFORM)"
echo "  Entropy:   $ENTROPY/8.0000"
echo "  Output:    $OUTPUT_DIR/"
echo ""
echo "  Files generated:"
ls -la "$OUTPUT_DIR/" | tail -n +2 | while read line; do
    echo "    $line"
done
echo ""

if [ "$JSON_OUTPUT" -eq 1 ]; then
    python3 -c "
import json, os
report = {
    'file': os.path.abspath('$TARGET'),
    'format': '$FORMAT',
    'platform': '$PLATFORM',
    'entropy': '$ENTROPY',
    'output_dir': '$OUTPUT_DIR',
}
with open('$OUTPUT_DIR/report.json', 'w') as f:
    json.dump(report, f, indent=2)
print('JSON report saved to $OUTPUT_DIR/report.json')
"
fi

log_good "Triage complete. Results in $OUTPUT_DIR/"
