# Android Reverse Engineering Reference

## 1. APK Structure

An APK is a ZIP archive with this canonical layout:
```
app.apk
├── AndroidManifest.xml          # Binary XML (decoded by Apktool)
├── classes.dex                  # Dalvik bytecode (may be multiple: classes2.dex, etc.)
├── resources.arsc               # Compiled resources (strings, styles, etc.)
├── res/                         # Compiled resources (layouts, drawables)
│   ├── layout/
│   ├── drawable-*/
│   └── values/
├── assets/                      # Raw assets (configs, HTML, JS bundles)
├── lib/                         # Native libraries
│   ├── armeabi-v7a/
│   ├── arm64-v8a/
│   ├── x86/
│   └── x86_64/
├── META-INF/                    # Signing metadata
│   ├── MANIFEST.MF
│   ├── CERT.SF
│   └── CERT.RSA                 # Certificate (extract with: keytool -printcert -file CERT.RSA)
└── kotlin/                      # Kotlin metadata (if applicable)
```

**Quick APK extraction:**
```bash
unzip -l app.apk                          # List contents
unzip app.apk -d apk_extracted            # Extract all
keytool -printcert -file apk_extracted/META-INF/CERT.RSA  # View signing cert
```

---

## 2. DEX Format Internals

DEX (Dalvik Executable) internal structure:
```
Offset  Field                    Size
0x00    magic                    8 bytes   ("dex\n035\0" or "dex\n037\0" etc.)
0x08    checksum                 4 bytes   (Adler32 of rest of file)
0x0C    signature                20 bytes  (SHA-1 of rest of file)
0x20    file_size                4 bytes
0x24    header_size              4 bytes   (0x70)
0x28    endian_tag               4 bytes   (0x12345678)
0x2C    link_size                4 bytes
0x30    link_off                 4 bytes
0x34    map_off                  4 bytes   (offset to map_list)
0x38    string_ids_size          4 bytes
0x3C    string_ids_off           4 bytes
0x40    type_ids_size            4 bytes
0x44    type_ids_off             4 bytes
0x48    proto_ids_size           4 bytes
0x4C    proto_ids_off            4 bytes
0x50    field_ids_size           4 bytes
0x54    field_ids_off            4 bytes
0x58    method_ids_size          4 bytes
0x5C    method_ids_off           4 bytes
0x60    class_defs_size          4 bytes
0x64    class_defs_off           4 bytes
0x68    data_size                4 bytes
0x6C    data_off                 4 bytes
```

**DEX parsing order:** header → string IDs → type IDs → proto IDs → field IDs → method IDs → class defs → data

**Key DEX analysis commands:**
```bash
# DEX header info
dexdump -f classes.dex | head -50
# String table
strings classes.dex | sort -u > dex_strings.txt
# Method count
dexdump -f classes.dex | grep "method_ids_size"
# With Androguard (Python)
python3 -c "
from androguard.core.dex import DEX
d = DEX(open('classes.dex','rb').read())
for s in d.get_strings():
    print(s)
for cls in d.get_classes():
    print(f'CLASS: {cls.get_name()}')
    for m in cls.get_methods():
        print(f'  METHOD: {m.get_name()}{m.get_descriptor()}')
"
```

---

## 3. Tool Deep-Dives

### 3A: Apktool (Decode & Rebuild)
```bash
# Install
sudo apt install apktool       # Linux
brew install apktool           # macOS

# Decode APK (resources + smali)
apktool d app.apk -o decoded/

# Decode without resources
apktool d app.apk -o decoded/ -r

# Decode without dex (resources only)
apktool d app.apk -o decoded/ -s

# Rebuild modified APK
apktool b decoded/ -o modified.apk

# Key files after decoding:
#   decoded/AndroidManifest.xml    → readable XML
#   decoded/smali/                 → Dalvik bytecode in smali format
#   decoded/res/                   → decoded resources
#   decoded/lib/                   → native .so files
#   decoded/assets/                → raw assets
```

### 3B: JADX (Decompile to Java)
```bash
# Install
sudo apt install jadx           # or download from https://github.com/skylot/jadx/releases

# Basic decompilation
jadx app.apk -d output_dir/

# With options
jadx app.apk -d output_dir/ \
  --show-bad-code \             # Show decompilation errors instead of skipping
  --deobfuscation \             # Enable deobfuscation
  --deobfuscation-min 2 \       # Min name length for renaming
  --deobfuscation-max 64 \      # Max name length
  --log-level DEBUG             # Verbose output

# Single DEX file
jadx classes.dex -d output_dir/

# Export as gradle project
jadx app.apk -d output_dir/ --export-gradle
```

**What to look for in JADX output:**
- `sources/` — decompiled Java source files
- `resources/` — decoded resources
- Search for: crypto operations, network calls, file I/O, intent handling, SQL queries

### 3C: Frida (Dynamic Hooking)
```bash
# Install Frida
pip3 install frida-tools frida

# Server on device
adb push frida-server-16.x.x-android-arm64 /data/local/tmp/frida-server
adb shell "chmod 755 /data/local/tmp/frida-server"
adb shell "su -c /data/local/tmp/frida-server &"

# List running processes
frida-ps -U

# List installed apps
frida-ps -Uai

# Attach to running app
frida -U -n "com.example.app"

# Spawn and attach
frida -U -f com.example.app --no-pause

# Load script
frida -U -f com.example.app -l hook.js --no-pause

# Dump classes
frida -U -n "com.example.app" -e '
Java.perform(function(){
    Java.enumerateLoadedClasses({
        onMatch: function(name){ console.log(name); },
        onComplete: function(){}
    });
});
'
```

### 3D: MobSF (Automated Scanning)
```bash
# Install via Docker
docker run -it -p 8000:8000 opensecurity/mobile-security-framework-mobsf

# Or via pip
pip install mobsf
mobsf

# REST API
curl -X POST http://localhost:8000/api/v1/upload -F "file=@app.apk"
# Returns hash, then:
curl -X POST http://localhost:8000/api/v1/scan -d "hash=<hash>&scan_type=apk"
```

### 3E: Androguard (Python API)
```python
from androguard.misc import AnalyzeAPK
from androguard.core.analysis.analysis import ExternalMethod

a, d, dx = AnalyzeAPK("app.apk")

# APK info
print("Package:", a.get_package())
print("Main activity:", a.get_main_activity())
print("Permissions:", a.get_permissions())
print("Activities:", a.get_activities())
print("Services:", a.get_services())
print("Receivers:", a.get_receivers())
print("Min SDK:", a.get_min_sdk_version())
print("Target SDK:", a.get_target_sdk_version())

# Find all crypto usage
for method in dx.find_methods():
    for _, call, _ in method.get_xref_from():
        if "cipher" in str(call).lower() or "crypto" in str(call).lower():
            print(f"Crypto call: {call.class_name}->{call.name}")

# Find all URLs
for url in a.get_urls():
    print(f"URL: {url}")

# Find native libraries
for lib in a.get_libraries():
    print(f"Native lib: {lib}")

# Certificate info
for cert in a.get_certificates():
    print(f"Cert issuer: {cert.issuer}")
    print(f"Cert subject: {cert.subject}")
    print(f"Serial: {cert.serial_number}")
```

---

## 4. Static Analysis Workflow

```bash
# Step 1: Decode APK
apktool d app.apk -o decoded/

# Step 2: Review AndroidManifest.xml
# Look for: dangerous permissions, exported components, deep links, backup enabled
rg -i "INTERNET|READ_SMS|SEND_SMS|READ_CONTACTS|CAMERA|MOUNT_UNMOUNT|WRITE_SETTINGS|SYSTEM_ALERT_WINDOW" decoded/AndroidManifest.xml
rg -i "android:exported=\"true\"" decoded/AndroidManifest.xml
rg -i "android:allowBackup=\"true\"" decoded/AndroidManifest.xml
rg -i "scheme=" decoded/AndroidManifest.xml  # Deep links

# Step 3: Decompile Java
jadx app.apk -d jadx_out/ --show-bad-code --deobfuscation

# Step 4: Analyze native libraries
for so in decoded/lib/*/lib*.so; do
    echo "=== $so ==="
    file "$so"
    readelf -h "$so" 2>/dev/null | head -5
    nm -D "$so" 2>/dev/null | head -30
    strings "$so" | rg -i "key|password|secret|token|encrypt|decrypt|aes|rsa|sha|md5"
done

# Step 5: Check for hardcoded secrets
rg -i "api.key|secret|password|token|AKIA[0-9A-Z]{16}" jadx_out/ decoded/assets/
```

---

## 5. Dynamic Analysis Workflow

```bash
# Step 1: Setup
adb devices
adb shell "su -c /data/local/tmp/frida-server &"

# Step 2: Monitor system calls
adb logcat -s "AndroidRuntime" "ActivityManager" "dalvikvm"

# Step 3: Trace network traffic
# Option A: mitmproxy
mitmproxy --mode regular --listen-port 8080
adb shell settings put global http_proxy <HOST>:8080
# Install CA cert on device

# Option B: tcpdump on device
adb shell "su -c tcpdump -i any -s 0 -w /sdcard/capture.pcap"

# Step 4: Frida instrumentation
frida -U -f com.example.app -l hook.js --no-pause
```

### Comprehensive Frida Hook Script
```javascript
// hook.js — Comprehensive Android hooking
Java.perform(function() {
    // 1. Hook all crypto operations
    var Cipher = Java.use("javax.crypto.Cipher");
    Cipher.getInstance.overload("java.lang.String").implementation = function(transformation) {
        console.log("[CRYPTO] Cipher.getInstance: " + transformation);
        return this.getInstance(transformation);
    };
    Cipher.doFinal.overload("[B").implementation = function(input) {
        var result = this.doFinal(input);
        console.log("[CRYPTO] doFinal input: " + bytesToHex(input));
        console.log("[CRYPTO] doFinal output: " + bytesToHex(result));
        return result;
    };

    // 2. Hook SharedPreferences (credential storage)
    var SharedPreferences = Java.use("android.app.SharedPreferencesImpl");
    SharedPreferences.getString.implementation = function(key, defValue) {
        var result = this.getString(key, defValue);
        console.log("[PREFS] getString(" + key + ") = " + result);
        return result;
    };
    SharedPreferences.edit.implementation = function() {
        console.log("[PREFS] edit() called");
        return this.edit();
    };

    // 3. Hook network operations
    var URL = Java.use("java.net.URL");
    URL.$init.overload("java.lang.String").implementation = function(url) {
        console.log("[NET] URL: " + url);
        return this.$init(url);
    };

    var HttpURLConnection = Java.use("java.net.HttpURLConnection");
    HttpURLConnection.getResponseCode.implementation = function() {
        console.log("[NET] Response code: " + this.getResponseCode());
        return this.getResponseCode();
    };

    // 4. Hook Intent extras (IPC)
    var Intent = Java.use("android.content.Intent");
    Intent.getExtras.implementation = function() {
        var extras = this.getExtras();
        console.log("[INTENT] Extras: " + extras);
        return extras;
    };

    // 5. Hook file operations
    var File = Java.use("java.io.File");
    File.$init.overload("java.lang.String").implementation = function(path) {
        console.log("[FILE] Access: " + path);
        return this.$init(path);
    };

    // 6. Hook SQL operations
    var SQLiteDatabase = Java.use("android.database.sqlite.SQLiteDatabase");
    SQLiteDatabase.execSQL.implementation = function(sql) {
        console.log("[SQL] execSQL: " + sql);
        return this.execSQL(sql);
    };
    SQLiteDatabase.query.implementation = function() {
        console.log("[SQL] query: " + JSON.stringify(arguments));
        return this.query.apply(this, arguments);
    };
});

function bytesToHex(bytes) {
    if (!bytes) return "null";
    var hex = "";
    for (var i = 0; i < bytes.length; i++) {
        hex += ("0" + (bytes[i] & 0xFF).toString(16)).slice(-2);
    }
    return hex;
}
```

---

## 6. SSL Pinning Bypass (5-Layer)

### Layer 1: Frida Universal Bypass
```javascript
// ssl-pinning-bypass.js
Java.perform(function() {
    // OkHttp CertificatePinner
    try {
        var CertificatePinner = Java.use("okhttp3.CertificatePinner");
        CertificatePinner.check.overload("java.lang.String", "java.util.List").implementation = function(host, peerCertificates) {
            console.log("[SSL-BYPASS] OkHttp CertificatePinner.check bypassed for: " + host);
        };
    } catch(e) { console.log("[SSL] OkHttp not found"); }

    // TrustManager (X509)
    try {
        var TrustManager = Java.use("javax.net.ssl.X509TrustManager");
        var SSLContext = Java.use("javax.net.ssl.SSLContext");
        var TrustManagerImpl = Java.use("com.android.org.conscrypt.TrustManagerImpl");

        TrustManagerImpl.verifyChain.implementation = function() {
            console.log("[SSL-BYPASS] TrustManagerImpl.verifyChain bypassed");
            return arguments[0]; // Return unverified chain
        };
    } catch(e) { console.log("[SSL] TrustManager bypass: " + e); }

    // WebView SSL error handler
    try {
        var WebViewClient = Java.use("android.webkit.WebViewClient");
        WebViewClient.onReceivedSslError.implementation = function(view, handler, error) {
            console.log("[SSL-BYPASS] WebView SSL error bypassed");
            handler.proceed();
        };
    } catch(e) {}

    // Custom SSLContext
    try {
        var SSLContext = Java.use("javax.net.ssl.SSLContext");
        SSLContext.init.implementation = function(km, tm, sr) {
            console.log("[SSL-BYPASS] SSLContext.init intercepted - installing trust-all");
            var TrustAll = Java.registerClass({
                name: "com.bypass.TrustAllManager",
                implements: [Java.use("javax.net.ssl.X509TrustManager")],
                methods: {
                    checkClientTrusted: function(chain, authType) {},
                    checkServerTrusted: function(chain, authType) {},
                    getAcceptedIssuers: function() { return []; }
                }
            });
            this.init(km, [TrustAll.$new()], sr);
        };
    } catch(e) {}
});
```

### Layer 2: Apktool + Smali Patch
```bash
# Decode APK
apktool d app.apk -o decoded/

# Find SSL pinning in smali
rg -r '' "CertificatePinner|checkServerTrusted|PinningException" decoded/smali*/ -l

# Edit smali: In the check method, add `return-void` at start
# Example: decoded/smali/com/example/SecurityHelper.smali
# Change:
#   .method public check(Ljava/lang/String;Ljava/util/List;)V
# To add at start:
#   return-void

# Rebuild and sign
apktool b decoded/ -o modified.apk
```

### Layer 3: Network Proxy + CA Installation
```bash
# Generate CA cert
openssl req -x509 -newkey rsa:4096 -keyout ca.key -out ca.crt -days 365 -nodes

# Convert to Android system cert format
hash=$(openssl x509 -inform PEM -subject_hash_old -in ca.crt | head -1)
cp ca.crt ${hash}.0
adb shell "su -c mount -o rw,remount /system"
adb push ${hash}.0 /system/etc/security/cacerts/
adb shell "su -c chmod 644 /system/etc/security/cacerts/${hash}.0"
adb shell "su -c reboot"
```

### Layer 4: Xposed/Magisk Module
```bash
# Install MagiskTrustUserCerts module
# Moves user-installed CA certs to system store
# https://github.com/NVISOsecurity/MagiskTrustUserCerts
```

### Layer 5: iptables Redirect (No Proxy Config)
```bash
# On device, redirect all traffic through proxy
adb shell "su -c iptables -t nat -A OUTPUT -p tcp --dport 443 -j DNAT --to-destination PROXY_IP:8080"
adb shell "su -c iptables -t nat -A OUTPUT -p tcp --dport 80 -j DNAT --to-destination PROXY_IP:8080"
```

---

## 7. Root Detection Bypass

```javascript
// root-bypass.js
Java.perform(function() {
    // Common root detection methods
    var classes = [
        "com.scottyab.rootbeer.RootBeer",
        "com.joebabroot.RootBeer",
        "eu.chainfire.libsuperuser.Shell",
        "com.topjohnwu.superuser.Shell",
        "com.noshufou.android.su.Su",
        "stericson.RootTools"
    ];
    classes.forEach(function(cls) {
        try {
            var c = Java.use(cls);
            c.isRooted.implementation = function() { return false; };
            console.log("[ROOT-BYPASS] " + cls + ".isRooted → false");
        } catch(e) {}
    });

    // Bypass file-based root checks
    var File = Java.use("java.io.File");
    File.exists.implementation = function() {
        var path = this.getAbsolutePath();
        var rootPaths = ["/sbin/su","/system/bin/su","/system/xbin/su",
                        "/data/local/xbin/su","/data/local/bin/su",
                        "/system/sd/xbin/su","/system/app/Superuser.apk",
                        "/system/app/SuperSU.apk","/magisk","/proc/self/mounts"];
        for (var i = 0; i < rootPaths.length; i++) {
            if (path.indexOf(rootPaths[i]) >= 0) {
                console.log("[ROOT-BYPASS] File.exists(" + path + ") → false");
                return false;
            }
        }
        return this.exists();
    };

    // Bypass 'su' command check
    var Runtime = Java.use("java.lang.Runtime");
    Runtime.exec.overload("[Ljava.lang.String;").implementation = function(cmd) {
        if (cmd[0] && (cmd[0].indexOf("su") >= 0 || cmd[0].indexOf("which su") >= 0)) {
            console.log("[ROOT-BYPASS] Blocked exec: " + cmd);
            throw Java.use("java.io.IOException").$new("Permission denied");
        }
        return this.exec(cmd);
    };
});
```

---

## 8. Smali Editing Patterns

### Basic Smali Structure
```smali
.class public Lcom/example/MyClass;
.super Ljava/lang/Object;

.method public constructor <init>()V
    .registers 1
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
    return-void
.end method

.method public checkLicense()Z
    .registers 2
    const/4 v0, 0x0    # false
    # To bypass: change to const/4 v0, 0x1 (true)
    return v0
.end method
```

### Common Smali Patches
```smali
# 1. Force return true
# Before: const/4 v0, 0x0
# After:  const/4 v0, 0x1

# 2. Skip method body (return void immediately)
# Add at start of method:
    return-void

# 3. Replace string comparison
# Before:
    const-string v1, "VALID"
    invoke-virtual {v0, v1}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z
# After: force result
    const/4 v0, 0x1

# 4. Log method calls
# Insert before target code:
    const-string v0, "TAG"
    const-string v1, "Method called!"
    invoke-static {v0, v1}, Landroid/util/Log;->d(Ljava/lang/String;Ljava/lang/String;)I
```

---

## 9. Anti-RE Techniques & Bypass

| Technique | Detection Method | Bypass |
|-----------|-----------------|--------|
| TracerPid check | Read `/proc/self/status` | Frida: hook `open()` and rewrite TracerPid line |
| Root detection | File existence, `su` command | Magisk Hide / Frida hook |
| Emulator detection | CPU/IMEI/hardware props | Frida: spoof `Build` fields |
| ProGuard/DexGuard | Class/method renaming | JADX `--deobfuscation` |
| DEX runtime patching | Integrity check on classes.dex | Hook hash function to return expected value |
| Anti-Frida | Check port 27042, /proc/maps | `frida-server -l 0.0.0.0:RANDOM_PORT`, rename binary |
| Debug flag check | `android:debuggable="false"` | Modify manifest, use `am set-debug-app` |
| Signature verification | `PackageManager.getSignatures()` | Frida: hook and return expected signature |

### Emulator Detection Bypass
```javascript
Java.perform(function() {
    var Build = Java.use("android.os.Build");
    Build.PRODUCT.value = "bullhead";        // Nexus 5P
    Build.MANUFACTURER.value = "LGE";
    Build.MODEL.value = "Nexus 5P";
    Build.FINGERPRINT.value = "google/bullhead/bullhead:8.1.0/OPM7.181205.001/5080184:user/release-keys";
    Build.HARDWARE.value = "bullhead";
    Build.BRAND.value = "google";
    Build.DEVICE.value = "bullhead";
    Build.BOARD.value = "bullhead";

    // Bypass telephony checks
    var TelephonyManager = Java.use("android.telephony.TelephonyManager");
    TelephonyManager.getDeviceId.implementation = function() { return "353627071234567"; };
    TelephonyManager.getSubscriberId.implementation = function() { return "310260000000000"; };
    TelephonyManager.getNetworkOperator.implementation = function() { return "310260"; };
});
```

---

## 10. Repackaging and Signing

```bash
# Step 1: Decode
apktool d app.apk -o decoded/

# Step 2: Make modifications (edit smali, manifest, etc.)

# Step 3: Rebuild
apktool b decoded/ -o modified.apk

# Step 4: Generate keystore (if not existing)
keytool -genkey -v -keystore my-release-key.jks \
  -keyalg RSA -keysize 2048 -validity 10000 \
  -alias my-key-alias

# Step 5: Sign with apksigner (recommended over jarsigner)
apksigner sign --ks my-release-key.jks \
  --ks-key-alias my-key-alias \
  --ks-pass pass:password \
  --key-pass pass:password \
  --out signed.apk modified.apk

# Step 6: Verify signature
apksigner verify --verbose signed.apk

# Step 7: Install
adb install signed.apk

# Alternative: zipalign before signing (required for some ROMs)
zipalign -v 4 modified.apk aligned.apk
apksigner sign --ks my-release-key.jks --out signed.apk aligned.apk
```

### Frida-Gadget Injection (Non-Rooted Device)
```bash
# Step 1: Decode APK
apktool d app.apk -o decoded/

# Step 2: Download frida-gadget for target architecture
# https://github.com/frida/frida/releases
wget https://github.com/frida/frida/releases/download/16.x.x/frida-gadget-16.x.x-android-arm64.so.xz
unxz frida-gadget-16.x.x-android-arm64.so.xz

# Step 3: Place gadget
mkdir -p decoded/lib/arm64-v8a/
cp frida-gadget-16.x.x-android-arm64.so decoded/lib/arm64-v8a/libfrida-gadget.so

# Step 4: Create gadget config
cat > decoded/lib/arm64-v8a/libfrida-gadget.config.so <<'JSON'
{
  "interaction": {
    "type": "script",
    "path": "/data/local/tmp/hook.js",
    "on_change": "reload"
  }
}
JSON

# Step 5: Inject load in smali (Application class or main activity)
# Add to onCreate:
#   const-string v0, "frida-gadget"
#   invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V

# Step 6: Rebuild and sign
apktool b decoded/ -o modified.apk
apksigner sign --ks my-key.jks --out signed.apk modified.apk
adb install signed.apk
```

---

## 11. Obfuscation Patterns & Deobfuscation

| Pattern | Indicator | Strategy |
|---------|-----------|----------|
| ProGuard | Short names (a.b.c), no debugging | JADX `--deobfuscation`, mapping files |
| DexGuard | Encrypted strings, reflection-heavy | Dynamic analysis with Frida hooks |
| String encryption | `decrypt("x7f3a...")` calls | Hook decrypt function, dump plaintext |
| Class encryption | Custom ClassLoader | Hook ClassLoader.loadClass, dump DEX |
| Native obfuscation | OLLVM on .so files | D-810 Ghidra plugin for CFF |
| Control flow flattening | Switch/dispatch pattern | D-810 or manual CFG reconstruction |
| Reflection abuse | `Class.forName()`, `Method.invoke()` | Trace actual class/method names at runtime |
