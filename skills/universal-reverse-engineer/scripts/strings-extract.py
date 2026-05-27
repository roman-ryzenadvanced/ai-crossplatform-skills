#!/usr/bin/env python3
"""
Universal String Extraction & Classification Tool
Extracts and classifies strings from any binary format (ELF, PE, Mach-O, DEX, APK, WASM).
Outputs structured JSON with categorized strings.

Usage:
    python3 strings-extract.py <binary> [--min-length 4] [--output results.json] [--all]
    python3 strings-extract.py malware.exe --min-length 6 --output strings.json
    python3 strings-extract.py app.apk --all
"""
import argparse
import json
import os
import re
import struct
import sys
from collections import Counter
from datetime import datetime


# ── String Extraction ─────────────────────────────────────────────────────────

def extract_ascii_strings(data, min_length=4):
    """Extract ASCII strings from binary data."""
    strings = []
    current = []
    current_start = 0

    for i, b in enumerate(data):
        if 32 <= b <= 126:  # Printable ASCII
            if not current:
                current_start = i
            current.append(chr(b))
        else:
            if len(current) >= min_length:
                strings.append({
                    'offset': current_start,
                    'value': ''.join(current),
                    'encoding': 'ascii',
                })
            current = []

    if len(current) >= min_length:
        strings.append({
            'offset': current_start,
            'value': ''.join(current),
            'encoding': 'ascii',
        })

    return strings


def extract_utf16_strings(data, min_length=4):
    """Extract UTF-16LE strings from binary data (common in Windows PE)."""
    strings = []
    current = []
    current_start = 0

    i = 0
    while i < len(data) - 1:
        char = data[i] | (data[i+1] << 8)
        if 32 <= char <= 126 and data[i+1] == 0:
            if not current:
                current_start = i
            current.append(chr(char))
            i += 2
        else:
            if len(current) >= min_length:
                strings.append({
                    'offset': current_start,
                    'value': ''.join(current),
                    'encoding': 'utf-16le',
                })
            current = []
            i += 1

    if len(current) >= min_length:
        strings.append({
            'offset': current_start,
            'value': ''.join(current),
            'encoding': 'utf-16le',
        })

    return strings


# ── Classification Patterns ───────────────────────────────────────────────────

# URL patterns
URL_RE = re.compile(
    r'https?://[^\s"\'<>\)\]\}]+'
    r'|ftp://[^\s"\'<>\)\]\}]+'
    r'|ftps://[^\s"\'<>\)\]\}]+'
    r'|wss?://[^\s"\'<>\)\]\}]+'
    r'|[a-zA-Z0-9-]+\.onion[^\s"\'<>\)\]\}]*'
)

# IP addresses (v4)
IP_RE = re.compile(
    r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}'
    r'(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'
)

# IPv6 (simplified)
IPV6_RE = re.compile(
    r'\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b'
    r'|\b(?:[0-9a-fA-F]{1,4}:){1,7}:\b'
    r'|\b::(?:[0-9a-fA-F]{1,4}:){0,5}[0-9a-fA-F]{1,4}\b'
)

# Email addresses
EMAIL_RE = re.compile(
    r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'
)

# File paths (Unix and Windows)
UNIX_PATH_RE = re.compile(
    r'(?:(?:/home|/etc|/var|/tmp|/usr|/opt|/bin|/sbin|/dev|/proc|/sys|/root|/mnt|/data|/sdcard)/[^\s"\'<>\)\]\}]*)'
    r'|/(?:bin|sbin|lib|etc|var|tmp|usr|opt|dev|proc|sys)/[^\s"\'<>\)\]\}]*'
)
WIN_PATH_RE = re.compile(
    r'(?:[A-Za-z]:\\[^\s"\'<>\)\]\}]*)'
    r'|\\\\[^\s"\'<>\)\]\}]+'
    r'|(?:C:\\Users\\[^\s"\'<>\)\]\}]+)'
)

# Registry keys
REGISTRY_RE = re.compile(
    r'HKEY_[A-Z_]+\\[^\s"\'<>\)\]\}]+'
    r'|HKLM\\[^\s"\'<>\)\]\}]+'
    r'|HKCU\\[^\s"\'<>\)\]\}]+'
    r'|HKCR\\[^\s"\'<>\)\]\}]+',
    re.IGNORECASE
)

# API keys and tokens
API_KEY_RE = re.compile(
    r'AKIA[0-9A-Z]{16}'                    # AWS Access Key
    r'|AIza[0-9A-Za-z_-]{35}'              # Google API Key
    r'|sk-[a-zA-Z0-9]{20,}'                # OpenAI API Key
    r'|sk_live_[a-zA-Z0-9]{24,}'           # Stripe Live Key
    r'|sk_test_[a-zA-Z0-9]{24,}'           # Stripe Test Key
    r'|rk_live_[a-zA-Z0-9]{24,}'           # Stripe Restricted Key
    r'|ghp_[a-zA-Z0-9]{36}'                # GitHub Personal Access Token
    r'|gho_[a-zA-Z0-9]{36}'                # GitHub OAuth Token
    r'|ghu_[a-zA-Z0-9]{36}'                # GitHub User-to-Server Token
    r'|ghs_[a-zA-Z0-9]{36}'                # GitHub Server-to-Server Token
    r'|xox[bpsa]-[a-zA-Z0-9-]+'            # Slack Token
    r'|hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[a-zA-Z0-9]+'  # Slack Webhook
    r'|eyJ[a-zA-Z0-9_-]*\.eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*'  # JWT
    r'|ya29\.[a-zA-Z0-9_-]+'               # Google OAuth2 Token
    r'|key=[a-zA-Z0-9_-]{32,}'             # Generic API key pattern
    r'|token=[a-zA-Z0-9_-]{32,}'           # Generic token pattern
    r'|PRIVATE KEY-----'                    # PEM private key header
)

# Crypto indicators
CRYPTO_RE = re.compile(
    r'AES[-_]?(128|192|256|CBC|ECB|GCM|CTR|CFB|OFB)?'
    r'|RSA[-_]?(1024|2048|4096|SHA\d*)?'
    r'|SHA[-_]?(1|256|384|512)?'
    r'|MD[245]'
    r'|DES[-_]?CBC'
    r'|3DES|TripleDES'
    r'|Blowfish|Twofish'
    r'|RC[24]'
    r'|ChaCha20|Salsa20|XSalsa20'
    r'|PBKDF2|scrypt|bcrypt|Argon2'
    r'|X509|PKCS[157]'
    r'|ECDH?|ECDSA|Ed25519|Curve25519'
    r'|cipher|encrypt|decrypt|crypto|signature|verify|digest|hash'
    r'|BEGIN (RSA |DSA |EC )?PRIVATE KEY'
    r'|BEGIN CERTIFICATE'
    r'|BEGIN PUBLIC KEY',
    re.IGNORECASE
)

# Network indicators
NETWORK_RE = re.compile(
    r':(\d{1,5})'                           # Port numbers
    r'|\bsocket\b|\bconnect\b|\bbind\b|\blisten\b|\baccept\b'
    r'|\brecv\b|\bsend\b|\brecvfrom\b|\bsendto\b'
    r'|HTTP/[12]\.[01]'
    r'|\bGET\b\s+/|\bPOST\b\s+/|\bPUT\b\s+/|\bDELETE\b\s+/'
    r'|Content-Type:|User-Agent:|Host:|Authorization:'
    r'|User-Agent:'
    r'|Cookie:|Set-Cookie:',
    re.IGNORECASE
)

# C2 indicators (command & control patterns)
C2_RE = re.compile(
    r'/api/v[0-9]+/'
    r'|/gate\.php|/panel\.php|/admin\.php|/cmd\.php'
    r'|beacon|callback|checkin|heartbeat|c2|command'
    r'|/tasks/|/results/|/report/',
    re.IGNORECASE
)

# Executable indicators
EXECUTABLE_RE = re.compile(
    r'\.exe\b|\.dll\b|\.sys\b|\.drv\b|\.ocx\b|\.scr\b'     # Windows
    r'|\.so\b|\.so\.[0-9]+\b'                                  # Linux
    r'|\.dylib\b|\.kext\b|\.app\b'                             # macOS
    r'|\.jar\b|\.class\b|\.dex\b|\.apk\b'                      # Java/Android
    r'|\.py\b|\.pyc\b|\.pyd\b'                                  # Python
    r'|\.sh\b|\.bash\b|\.bat\b|\.cmd\b|\.ps1\b'               # Scripts
    r'|\.vbs\b|\.vbe\b|\.wsh\b|\.wsf\b',                       # VBScript
    re.IGNORECASE
)

# Base64 patterns (potential encoded data)
BASE64_RE = re.compile(
    r'(?:[A-Za-z0-9+/]{40,}={0,2})'  # Long base64 strings (40+ chars)
)

# Hex strings (potential encoded data)
HEX_STRING_RE = re.compile(
    r'(?:[0-9a-fA-F]{2}){16,}'  # At least 16 hex bytes
)


def classify_string(s):
    """Classify a single string into categories. Returns list of categories."""
    categories = []

    if URL_RE.search(s):
        categories.append('urls')
    if IP_RE.search(s):
        categories.append('ips')
    if IPV6_RE.search(s):
        categories.append('ipv6')
    if EMAIL_RE.search(s):
        categories.append('emails')
    if UNIX_PATH_RE.search(s):
        categories.append('file_paths')
    if WIN_PATH_RE.search(s):
        categories.append('file_paths')
    if REGISTRY_RE.search(s):
        categories.append('registry_keys')
    if API_KEY_RE.search(s):
        categories.append('api_keys')
    if CRYPTO_RE.search(s):
        categories.append('crypto')
    if NETWORK_RE.search(s):
        categories.append('network')
    if C2_RE.search(s):
        categories.append('c2_indicators')
    if EXECUTABLE_RE.search(s):
        categories.append('executables')
    if BASE64_RE.search(s) and len(s) >= 40:
        categories.append('base64')

    return categories if categories else ['other']


def classify_all_strings(strings_list):
    """Classify all extracted strings."""
    classified = {
        'urls': [],
        'ips': [],
        'ipv6': [],
        'emails': [],
        'file_paths': [],
        'registry_keys': [],
        'api_keys': [],
        'crypto': [],
        'network': [],
        'c2_indicators': [],
        'executables': [],
        'base64': [],
        'other': [],
    }

    for s in strings_list:
        categories = classify_string(s['value'])
        for cat in categories:
            classified[cat].append(s)

    return classified


# ── Crypto Constant Detection ─────────────────────────────────────────────────

CRYPTO_CONSTANTS = {
    # MD5 init values
    0x67452301: 'MD5 init H0',
    0xEFCDAB89: 'MD5 init H1',
    0x98BADCFE: 'MD5 init H2',
    0x10325476: 'MD5 init H3',
    # SHA-1 init
    0x67452301: 'SHA-1 init H0',
    0xEFCDAB89: 'SHA-1 init H1',
    0x98BADCFE: 'SHA-1 init H2',
    0x10325476: 'SHA-1 init H3',
    0xC3D2E1F0: 'SHA-1 init H4',
    # SHA-256 init
    0x6A09E667: 'SHA-256 init H0',
    0xBB67AE85: 'SHA-256 init H1',
    0x3C6EF372: 'SHA-256 init H2',
    0xA54FF53A: 'SHA-256 init H3',
    0x510E527F: 'SHA-256 init H4',
    0x9B05688C: 'SHA-256 init H5',
    0x1F83D9AB: 'SHA-256 init H6',
    0x5BE0CD19: 'SHA-256 init H7',
    # SHA-256 K constants (first few)
    0x428A2F98: 'SHA-256 K[0]',
    0x71374491: 'SHA-256 K[1]',
    0xB5C0FBCF: 'SHA-256 K[2]',
    0xE9B5DBA5: 'SHA-256 K[3]',
    # TEA/XTEA
    0x9E3779B9: 'TEA/XTEA delta constant',
    # ChaCha20/Salsa20
    0x61707865: 'ChaCha20/Salsa20 sigma0 ("expa")',
    0x3320646E: 'ChaCha20/Salsa20 sigma1 ("nd 3")',
    0x79622D32: 'ChaCha20/Salsa20 sigma2 ("2-by")',
    0x6B206574: 'ChaCha20/Salsa20 sigma3 ("te k")',
    # AES S-Box first byte
    0x63_7C_77_7B: 'AES S-Box start',
    # CRC32
    0xEDB88320: 'CRC32 polynomial',
    0x04C11DB7: 'CRC32 polynomial (normal)',
}


def find_crypto_constants(data):
    """Search for known crypto constants in binary data."""
    found = []
    for i in range(0, len(data) - 3):
        val = struct.unpack_from('<I', data, i)[0]
        if val in CRYPTO_CONSTANTS:
            found.append({
                'offset': i,
                'offset_hex': hex(i),
                'value': hex(val),
                'algorithm': CRYPTO_CONSTANTS[val],
            })
    return found


# ── Format-Specific String Extraction ─────────────────────────────────────────

def extract_from_apk(filepath, min_length=4):
    """Extract strings from APK by also examining DEX files."""
    import zipfile
    strings = []

    # Extract from the ZIP itself
    with open(filepath, 'rb') as f:
        data = f.read()
    strings.extend(extract_ascii_strings(data, min_length))
    strings.extend(extract_utf16_strings(data, min_length))

    # Extract from embedded DEX files
    try:
        with zipfile.ZipFile(filepath, 'r') as zf:
            for name in zf.namelist():
                if name.endswith('.dex'):
                    dex_data = zf.read(name)
                    strings.extend(extract_ascii_strings(dex_data, min_length))
    except Exception:
        pass

    # Deduplicate by (offset, value)
    seen = set()
    unique = []
    for s in strings:
        key = (s['offset'], s['value'])
        if key not in seen:
            seen.add(key)
            unique.append(s)

    return unique


# ── Main Processing ───────────────────────────────────────────────────────────

def process_file(filepath, min_length=4, extract_all=False):
    """Process a binary file: extract and classify all strings."""
    result = {
        'file': os.path.abspath(filepath),
        'size': os.path.getsize(filepath),
        'timestamp': datetime.now().isoformat(),
        'min_length': min_length,
        'strings': {},
        'crypto_constants': [],
        'summary': {},
    }

    # Detect format
    with open(filepath, 'rb') as f:
        header = f.read(8)
    magic_hex = header[:4].hex()

    if magic_hex.startswith('7f454c46'):
        result['format'] = 'ELF'
    elif magic_hex.startswith('4d5a'):
        result['format'] = 'PE'
    elif magic_hex in ('cefaedfe', 'feedface', 'cafebabe'):
        result['format'] = 'MACHO'
    elif magic_hex.startswith('6465780a'):
        result['format'] = 'DEX'
    elif magic_hex.startswith('0061736d'):
        result['format'] = 'WASM'
    elif magic_hex.startswith('504b0304'):
        try:
            import zipfile
            with zipfile.ZipFile(filepath) as zf:
                if 'AndroidManifest.xml' in zf.namelist():
                    result['format'] = 'APK'
                elif any(n.startswith('Payload/') for n in zf.namelist()):
                    result['format'] = 'IPA'
                else:
                    result['format'] = 'ZIP'
        except Exception:
            result['format'] = 'ZIP'
    else:
        result['format'] = 'UNKNOWN'

    # Extract strings
    if result['format'] == 'APK':
        all_strings = extract_from_apk(filepath, min_length)
    else:
        with open(filepath, 'rb') as f:
            data = f.read()
        all_strings = extract_ascii_strings(data, min_length)
        if result['format'] == 'PE' or extract_all:
            all_strings.extend(extract_utf16_strings(data, min_length))

    # Deduplicate
    seen = set()
    unique_strings = []
    for s in all_strings:
        if s['value'] not in seen:
            seen.add(s['value'])
            unique_strings.append(s)
    all_strings = unique_strings

    # Classify
    classified = classify_all_strings(all_strings)

    # Format classified output
    for category, items in classified.items():
        result['strings'][category] = [
            {
                'offset': hex(item['offset']),
                'value': item['value'],
                'encoding': item.get('encoding', 'ascii'),
            }
            for item in items
        ]

    # Crypto constants
    with open(filepath, 'rb') as f:
        data = f.read()
    result['crypto_constants'] = find_crypto_constants(data)

    # Summary
    result['summary'] = {
        'total_strings': len(all_strings),
        'by_category': {cat: len(items) for cat, items in classified.items()},
        'crypto_constants_found': len(result['crypto_constants']),
    }

    return result


def print_report(result, verbose=False):
    """Print human-readable report."""
    print(f"\n{'='*70}")
    print(f"  STRING EXTRACTION REPORT")
    print(f"{'='*70}")
    print(f"  File:       {result['file']}")
    print(f"  Format:     {result['format']}")
    print(f"  Size:       {result['size']:,} bytes")
    print(f"  Total:      {result['summary']['total_strings']} unique strings")
    print(f"{'='*70}")

    # Category breakdown
    print(f"\n  Category Breakdown:")
    for cat, count in sorted(
        result['summary']['by_category'].items(),
        key=lambda x: x[1],
        reverse=True
    ):
        if count > 0:
            print(f"    {cat:20s}: {count:5d}")

    # High-priority findings
    priority_cats = ['api_keys', 'c2_indicators', 'urls', 'ips', 'crypto', 'registry_keys']
    for cat in priority_cats:
        items = result['strings'].get(cat, [])
        if items:
            print(f"\n  ── {cat.upper()} ({len(items)} found) ──")
            for item in items[:30]:
                print(f"    [{item['offset']}] {item['value'][:120]}")
            if len(items) > 30:
                print(f"    ... and {len(items) - 30} more")

    # Crypto constants
    if result['crypto_constants']:
        print(f"\n  ── CRYPTO CONSTANTS ({len(result['crypto_constants'])} found) ──")
        for cc in result['crypto_constants'][:20]:
            print(f"    [{cc['offset_hex']}] {cc['algorithm']} ({cc['value']})")

    if not verbose:
        print(f"\n  Use --all flag to see all string categories")


# ── CLI ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description='Universal String Extraction & Classification Tool',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s malware.exe                     # Extract and classify strings
  %(prog)s app.apk --min-length 6          # Min string length 6
  %(prog)s binary --output strings.json    # Save JSON report
  %(prog)s binary --all                    # Show all categories including 'other'
  %(prog)s binary --verbose                # Verbose output with all strings
"""
    )
    parser.add_argument('target', help='Binary file to analyze')
    parser.add_argument('--min-length', '-n', type=int, default=4,
                       help='Minimum string length (default: 4)')
    parser.add_argument('--output', '-o', help='Output JSON file path')
    parser.add_argument('--all', '-a', action='store_true',
                       help='Show all string categories including uncategorized')
    parser.add_argument('--verbose', '-v', action='store_true',
                       help='Verbose output')
    parser.add_argument('--strings-only', action='store_true',
                       help='Output only raw strings (one per line)')

    args = parser.parse_args()

    if not os.path.isfile(args.target):
        print(f"[ERROR] File not found: {args.target}")
        sys.exit(1)

    # Process
    result = process_file(args.target, args.min_length, args.all)

    if args.strings_only:
        # Output raw strings only
        for cat, items in result['strings'].items():
            for item in items:
                print(item['value'])
        sys.exit(0)

    # Save JSON if requested
    if args.output:
        # Truncate 'other' category for readability unless --all
        output_result = result.copy()
        if not args.all and 'other' in output_result['strings']:
            other_count = len(output_result['strings']['other'])
            output_result['strings']['other'] = (
                output_result['strings']['other'][:100] +
                [{'note': f'... {other_count - 100} more strings omitted. Use --all to see all.'}]
                if other_count > 100 else output_result['strings']['other']
            )
        with open(args.output, 'w') as f:
            json.dump(output_result, f, indent=2, ensure_ascii=False)
        print(f"[+] JSON report saved to {args.output}")

    # Print report
    print_report(result, verbose=args.verbose)


if __name__ == '__main__':
    main()
