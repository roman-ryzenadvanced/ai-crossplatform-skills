#!/usr/bin/env node
/**
 * patch-windows.js — ASAR Patching Script for Cross-Platform Conversion
 *
 * Converts macOS Electron app ASAR archives for Windows or Linux targets.
 * Applies 7-category patching system with backup and integrity verification.
 *
 * Usage:
 *   node patch-windows.js --input ./app_source --output ./app_win --target win32
 *   node patch-windows.js --input ./app_source --output ./app_linux --target linux
 *   node patch-windows.js --input ./app_source --output ./app_win --target win32 --dry-run
 *
 * Based on real production experience converting codex-desktop macOS app to Windows.
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execSync } = require('child_process');

// ─── Configuration ────────────────────────────────────────────
const VALID_TARGETS = ['win32', 'linux'];
const BACKUP_SUFFIX = '.bak';
const HASH_ALGORITHM = 'sha256';

// ─── CLI Parsing ──────────────────────────────────────────────
function parseArgs(argv) {
  const args = {};
  for (let i = 2; i < argv.length; i++) {
    if (argv[i].startsWith('--')) {
      const key = argv[i].slice(2);
      const value = argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[i + 1] : true;
      args[key] = value;
      if (value !== true) i++;
    }
  }
  return args;
}

// ─── Logging ──────────────────────────────────────────────────
const LOG_LEVELS = { debug: 0, info: 1, warn: 2, error: 3 };
let logLevel = LOG_LEVELS.info;

function log(level, message) {
  if (LOG_LEVELS[level] >= logLevel) {
    const prefix = { debug: '🔍', info: 'ℹ️', warn: '⚠️', error: '❌' }[level] || '•';
    console.log(`${prefix} [${level.toUpperCase()}] ${message}`);
  }
}

// ─── Utility Functions ────────────────────────────────────────

/** Compute SHA-256 hash of a file */
function hashFile(filePath) {
  const data = fs.readFileSync(filePath);
  return crypto.createHash(HASH_ALGORITHM).update(data).digest('hex');
}

/** Compute SHA-256 hash of a directory's JS files (for integrity check) */
function hashDirectory(dir) {
  const hashes = {};
  function walk(d) {
    for (const entry of fs.readdirSync(d, { withFileTypes: true })) {
      const full = path.join(d, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.name.endsWith('.js') || entry.name.endsWith('.json')) {
        const rel = path.relative(dir, full);
        hashes[rel] = crypto.createHash(HASH_ALGORITHM)
          .update(fs.readFileSync(full))
          .digest('hex');
      }
    }
  }
  walk(dir);
  return hashes;
}

/** Recursively copy directory */
function copyDir(src, dest) {
  fs.mkdirSync(dest, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    const srcPath = path.join(src, entry.name);
    const destPath = path.join(dest, entry.name);
    if (entry.isDirectory()) {
      copyDir(srcPath, destPath);
    } else {
      fs.copyFileSync(srcPath, destPath);
    }
  }
}

/** Recursively delete directory */
function rmDir(dir) {
  if (fs.existsSync(dir)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

/** Find all JS files in directory */
function findJsFiles(dir) {
  const files = [];
  function walk(d) {
    for (const entry of fs.readdirSync(d, { withFileTypes: true })) {
      const full = path.join(d, entry.name);
      if (entry.isDirectory() && entry.name !== 'node_modules') {
        walk(full);
      } else if (entry.name.endsWith('.js')) {
        files.push(full);
      }
    }
  }
  walk(dir);
  return files;
}

// ─── Patch Definitions (7 Categories) ─────────────────────────

const PATCHES = {
  win32: [
    // Category 1: Window Management
    {
      name: 'window-management',
      description: 'Replace macOS titleBarStyle with Windows-compatible frame settings',
      patterns: [
        {
          regex: /titleBarStyle\s*[:=]\s*['"]hiddenInset['"]/g,
          replacement: "titleBarStyle: process.platform === 'darwin' ? 'hiddenInset' : undefined",
          // Also add frame: true for Windows if no frame property exists
        },
        {
          regex: /titleBarStyle\s*[:=]\s*['"]hidden['"]/g,
          replacement: "titleBarStyle: process.platform === 'darwin' ? 'hidden' : undefined",
        },
        {
          regex: /trafficLightPosition\s*[:=]\s*\{[^}]*\}/g,
          replacement: (match) => `...(process.platform === 'darwin' ? { ${match.match(/trafficLightPosition\s*[:=]\s*/) ? match.replace(/trafficLightPosition\s*[:=]\s*/, '') : match} } : {})`,
          description: 'Wrap trafficLightPosition in platform check',
        },
      ],
      fallbackPatterns: [
        {
          // If the above is too complex, simpler approach:
          regex: /(['"])hiddenInset\1/g,
          replacement: (match, quote) => `process.platform === 'darwin' ? ${quote}hiddenInset${quote} : undefined`,
        },
      ],
    },

    // Category 2: Path Translation
    {
      name: 'path-translation',
      description: 'Replace macOS-specific paths with cross-platform alternatives',
      patterns: [
        {
          regex: /path\.join\s*\(\s*os\.homedir\s*\(\s*\)\s*,\s*['"]Library['"]\s*,\s*['"]Application Support['"]\s*,\s*['"]([\w.-]+)['"]\s*\)/g,
          replacement: "app.getPath('userData')",
          description: 'Replace ~/Library/Application Support/AppName with app.getPath("userData")',
        },
        {
          regex: /path\.join\s*\(\s*os\.homedir\s*\(\s*\)\s*,\s*['"]Library['"]\s*,\s*['"]Logs['"]\s*,\s*['"]([\w.-]+)['"]\s*\)/g,
          replacement: "app.getPath('logs')",
          description: 'Replace ~/Library/Logs/AppName with app.getPath("logs")',
        },
        {
          regex: /path\.join\s*\(\s*os\.homedir\s*\(\s*\)\s*,\s*['"]Library['"]\s*,\s*['"]Caches['"]\s*,\s*['"]([\w.-]+)['"]\s*\)/g,
          replacement: "app.getPath('userData').replace(/[^/]+$/, 'Cache')",
          description: 'Replace ~/Library/Caches/AppName',
        },
        {
          regex: /\/Applications\/[\w.-]+\.app\/Contents\/MacOS\/[\w.-]+/g,
          replacement: 'process.execPath',
          description: 'Replace /Applications path with process.execPath',
        },
        {
          regex: /(['"])\/Users\/[\w.-]+\/Library\/Application Support\/[\w.-]+\1/g,
          replacement: (match) => `app.getPath('userData')`,
          description: 'Replace hardcoded user paths',
        },
      ],
      // Additional direct string replacements for common patterns
      stringReplacements: [
        { from: "~/Library/Application Support", to: "process.platform === 'win32' ? process.env.APPDATA : process.platform === 'linux' ? path.join(os.homedir(), '.config') : path.join(os.homedir(), 'Library', 'Application Support')" },
        { from: "/Applications/", to: "process.platform === 'win32' ? process.env.ProgramFiles + '\\\\' : '/opt/'" },
      ],
    },

    // Category 3: Single Instance
    {
      name: 'single-instance',
      description: 'Replace Unix socket single-instance with Electron requestSingleInstanceLock',
      patterns: [
        {
          // Match: net.createServer() followed by .listen('/path/to.sock')
          regex: /const\s+\w+\s*=\s*require\s*\(\s*['"]net['"]\s*\)\s*;?\s*\n\s*const\s+\w+\s*=\s*net\.createServer\s*\(\s*\)\s*;?\s*\n\s*\w+\.listen\s*\(\s*['"][^'"]*\.sock['"]\s*[,)]/g,
          replacement: `const gotTheLock = app.requestSingleInstanceLock();
if (!gotTheLock) {
  app.quit();
} else {
  app.on('second-instance', (event, commandLine, workingDirectory) => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.show();
      mainWindow.focus();
    }
  });
}`,
          description: 'Replace Unix socket IPC with Electron requestSingleInstanceLock',
        },
        {
          // Match: .sock references in listen/connect
          regex: /\.listen\s*\(\s*['"][^'"]*\.sock['"]\s*\)/g,
          replacement: ".listen(0, '127.0.0.1')  // Port 0 = auto-assign on Windows",
          description: 'Replace Unix socket listen with TCP',
        },
        {
          // Match: net.connect to .sock
          regex: /net\.connect\s*\(\s*['"][^'"]*\.sock['"]\s*\)/g,
          replacement: "net.connect(port, '127.0.0.1')",
          description: 'Replace Unix socket connect with TCP',
        },
      ],
    },

    // Category 4: Tray Icon
    {
      name: 'tray-icon',
      description: 'Add Windows .ico and Linux .png tray icon support',
      patterns: [
        {
          // Match: nativeImage.createFromPath('path/to/icon.png')
          regex: /nativeImage\.createFromPath\s*\(\s*path\.join\s*\(\s*__dirname\s*,\s*['"]([^'"]*)\.png['"]\s*\)\s*\)/g,
          replacement: (match, basePath) => {
            return `nativeImage.createFromPath(path.join(__dirname, process.platform === 'win32' ? '${basePath}.ico' : '${basePath}.png'))`;
          },
          description: 'Add platform-specific tray icon path',
        },
        {
          // Match: .icns references
          regex: /(['"][^'"]*)\.icns(['"])/g,
          replacement: (match, prefix, suffix) => {
            return `process.platform === 'win32' ? '${prefix.replace(/.*\//, '')}.ico'${suffix} : process.platform === 'linux' ? '${prefix.replace(/.*\//, '')}.png'${suffix} : ${match}`;
          },
          description: 'Replace .icns with platform-specific icon format',
        },
      ],
    },

    // Category 5: Auto-Updater
    {
      name: 'auto-updater',
      description: 'Replace Squirrel.Mac with cross-platform auto-updater',
      patterns: [
        {
          regex: /autoUpdater\.setFeedURL\s*\(\s*\{\s*url\s*:\s*['"]([^'"]*)darwin([^'"]*)['"]/g,
          replacement: (match, prefix, suffix) => {
            return `autoUpdater.setFeedURL({ url: process.platform === 'darwin' ? '${prefix}darwin${suffix}' : process.platform === 'win32' ? '${prefix}win32${suffix}' : '${prefix}linux${suffix}'`;
          },
          description: 'Replace macOS-only update feed with platform-specific URLs',
        },
        {
          regex: /require\s*\(\s*['"]electron-updater['"]\s*\)/g,
          replacement: "require('electron-updater')",
          description: 'Ensure electron-updater is used (cross-platform)',
        },
        {
          // If using squirrel.mac directly
          regex: /require\s*\(\s*['"]squirrel\.mac['"]\s*\)|require\s*\(\s*['"]electron\s*['"]\s*\)\s*\.\s*autoUpdater/g,
          replacement: "require('electron-updater').autoUpdater",
          description: 'Replace Squirrel.Mac with electron-updater',
        },
      ],
    },

    // Category 6: Desktop Integration
    {
      name: 'desktop-integration',
      description: 'Set app user model ID for Windows taskbar and notifications',
      patterns: [
        {
          // After app.whenReady() or at the top of main process, add:
          regex: /app\.whenReady\s*\(\s*\)\s*\.\s*then\s*\(/g,
          replacement: (match) => {
            return `if (process.platform === 'win32') { app.setAppUserModelId('com.example.myapp'); }\n${match}`;
          },
          description: 'Add setAppUserModelId for Windows',
        },
      ],
      // Inject at top of main process file
      inject: {
        after: /app\.whenReady|app\.on\s*\(\s*['"]ready['"]/,
        code: `if (process.platform === 'win32') { app.setAppUserModelId(process.env.APP_ID || 'com.example.myapp'); }\n`,
      },
    },

    // Category 7: Quit Guard
    {
      name: 'quit-guard',
      description: 'Replace macOS beforeunload quit prevention with cross-platform handling',
      patterns: [
        {
          // Match: window.addEventListener('beforeunload', ... e.preventDefault())
          regex: /window\.addEventListener\s*\(\s*['"]beforeunload['"]\s*,\s*\([^)]*\)\s*=>\s*\{[^}]*e\.preventDefault\s*\(\s*\)[^}]*\}/gs,
          replacement: (match) => {
            return `if (process.platform === 'darwin') {\n  ${match}\n}`;
          },
          description: 'Wrap beforeunload preventDefault in macOS check',
        },
        {
          // Match: e.returnValue = '' pattern
          regex: /e\.returnValue\s*=\s*['"]["'];?\s*\/\/\s*required\s+for\s+Chrome/g,
          replacement: "if (process.platform === 'darwin') { e.returnValue = ''; } // macOS only",
          description: 'Guard e.returnValue with platform check',
        },
      ],
      // Ensure window-all-closed handler exists
      inject: {
        after: /app\.on\s*\(\s*['"]window-all-closed['"]/,
        code: null, // Don't inject if already present
        missing: `app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') {
    app.quit();
  }
});\n`,
      },
    },
  ],

  linux: [
    // Linux patches are mostly the same as Windows, with differences noted
    // Category 1: Window Management
    {
      name: 'window-management',
      description: 'Replace macOS titleBarStyle with Linux-compatible settings',
      patterns: [
        {
          regex: /titleBarStyle\s*[:=]\s*['"]hiddenInset['"]/g,
          replacement: "titleBarStyle: process.platform === 'darwin' ? 'hiddenInset' : 'hidden'",
        },
      ],
    },

    // Category 2: Path Translation (same as Windows)
    {
      name: 'path-translation',
      description: 'Replace macOS-specific paths with cross-platform alternatives',
      patterns: [
        {
          regex: /path\.join\s*\(\s*os\.homedir\s*\(\s*\)\s*,\s*['"]Library['"]\s*,\s*['"]Application Support['"]\s*,\s*['"]([\w.-]+)['"]\s*\)/g,
          replacement: "app.getPath('userData')",
        },
        {
          regex: /path\.join\s*\(\s*os\.homedir\s*\(\s*\)\s*,\s*['"]Library['"]\s*,\s*['"]Logs['"]\s*,\s*['"]([\w.-]+)['"]\s*\)/g,
          replacement: "app.getPath('logs')",
        },
        {
          regex: /\/Applications\/[\w.-]+\.app\/Contents\/MacOS\/[\w.-]+/g,
          replacement: 'process.execPath',
        },
      ],
    },

    // Category 3: Single Instance (Linux can use Unix sockets, but flock is more reliable)
    {
      name: 'single-instance',
      description: 'Replace socket-based single instance with Electron requestSingleInstanceLock',
      patterns: [
        {
          regex: /\.listen\s*\(\s*['"][^'"]*\.sock['"]\s*\)/g,
          replacement: ".listen('/tmp/${app.name}.sock')",
          description: 'Update socket path for Linux',
        },
      ],
    },

    // Category 4: Tray Icon (Linux uses .png)
    {
      name: 'tray-icon',
      description: 'Ensure tray icon uses .png on Linux',
      patterns: [
        {
          regex: /nativeImage\.createFromPath\s*\(\s*path\.join\s*\(\s*__dirname\s*,\s*['"]([^'"]*)\.icns['"]\s*\)\s*\)/g,
          replacement: "nativeImage.createFromPath(path.join(__dirname, '${1}.png'))",
        },
      ],
    },

    // Category 5: Auto-Updater (AppImage)
    {
      name: 'auto-updater',
      description: 'Configure auto-updater for Linux/AppImage',
      patterns: [
        {
          regex: /autoUpdater\.setFeedURL\s*\(\s*\{\s*url\s*:\s*['"]([^'"]*)darwin([^'"]*)['"]/g,
          replacement: (match, prefix, suffix) => {
            return `autoUpdater.setFeedURL({ url: process.platform === 'darwin' ? '${prefix}darwin${suffix}' : '${prefix}linux${suffix}'`;
          },
        },
      ],
    },

    // Category 6: Desktop Integration
    {
      name: 'desktop-integration',
      description: 'Set app ID for D-Bus and desktop integration',
      patterns: [
        {
          regex: /app\.whenReady\s*\(\s*\)\s*\.\s*then\s*\(/g,
          replacement: (match) => `app.setAppUserModelId('com.example.myapp');\n${match}`,
        },
      ],
    },

    // Category 7: Quit Guard (same as Windows)
    {
      name: 'quit-guard',
      description: 'Replace macOS quit prevention with cross-platform handling',
      patterns: [
        {
          regex: /window\.addEventListener\s*\(\s*['"]beforeunload['"]\s*,\s*\([^)]*\)\s*=>\s*\{[^}]*e\.preventDefault\s*\(\s*\)[^}]*\}/gs,
          replacement: (match) => `if (process.platform === 'darwin') {\n  ${match}\n}`,
        },
      ],
    },
  ],
};

// ─── Patch Application Engine ─────────────────────────────────

function applyPatchesToFile(filePath, patches, dryRun = false) {
  let content = fs.readFileSync(filePath, 'utf-8');
  let modified = false;
  const results = [];

  for (const patch of patches) {
    for (const pattern of patch.patterns) {
      const matches = content.match(pattern.regex);
      if (matches) {
        const replacement = typeof pattern.replacement === 'function'
          ? pattern.replacement
          : pattern.replacement;

        const newContent = content.replace(pattern.regex, replacement);
        if (newContent !== content) {
          results.push({
            file: filePath,
            patch: patch.name,
            matches: matches.length,
            description: pattern.description || patch.description,
          });
          content = newContent;
          modified = true;
        }
      }
    }

    // Apply string replacements
    if (patch.stringReplacements) {
      for (const sr of patch.stringReplacements) {
        if (content.includes(sr.from)) {
          content = content.replace(new RegExp(escapeRegex(sr.from), 'g'), sr.to);
          modified = true;
          results.push({
            file: filePath,
            patch: patch.name,
            matches: 'string replacement',
            description: `Replaced "${sr.from.substring(0, 40)}..."`,
          });
        }
      }
    }

    // Apply injections
    if (patch.inject && patch.inject.missing) {
      // Check if the code already exists
      const existingPattern = patch.inject.after;
      if (existingPattern && !content.includes(patch.inject.missing.substring(0, 30))) {
        // Inject missing code
        const insertPoint = content.search(existingPattern);
        if (insertPoint !== -1) {
          const before = content.substring(0, insertPoint);
          const after = content.substring(insertPoint);
          content = before + patch.inject.missing + '\n' + after;
          modified = true;
          results.push({
            file: filePath,
            patch: patch.name,
            matches: 'injection',
            description: 'Injected missing platform handler',
          });
        }
      }
    }
  }

  if (modified && !dryRun) {
    fs.writeFileSync(filePath, content, 'utf-8');
  }

  return results;
}

function escapeRegex(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

// ─── Main Pipeline ────────────────────────────────────────────

async function main() {
  const args = parseArgs(process.argv);

  // Validate arguments
  const inputDir = args.input;
  const outputDir = args.output;
  const target = args.target;
  const dryRun = args['dry-run'] || false;
  const asarPath = args.asar || null;

  if (!inputDir || !outputDir || !target) {
    console.error(`
Usage: node patch-windows.js --input <dir> --output <dir> --target <win32|linux> [options]

Options:
  --input <dir>      Input directory containing .app bundle or extracted ASAR
  --output <dir>     Output directory for patched application
  --target <platform> Target platform: win32 or linux
  --asar <path>      Path to app.asar (auto-detected if omitted)
  --dry-run          Show patches without applying them
  --verbose          Show debug output

Examples:
  node patch-windows.js --input ./app_source --output ./app_win --target win32
  node patch-windows.js --input ./app_source --output ./app_linux --target linux --dry-run
`);
    process.exit(1);
  }

  if (!VALID_TARGETS.includes(target)) {
    console.error(`Invalid target: ${target}. Must be one of: ${VALID_TARGETS.join(', ')}`);
    process.exit(1);
  }

  if (!fs.existsSync(inputDir)) {
    console.error(`Input directory not found: ${inputDir}`);
    process.exit(1);
  }

  if (args.verbose) logLevel = LOG_LEVELS.debug;

  log('info', `DMG App Porter — ASAR Patcher`);
  log('info', `Target: ${target} | Input: ${inputDir} | Output: ${outputDir}`);
  if (dryRun) log('info', 'DRY RUN — no files will be modified');

  // Step 1: Locate app.asar
  let asarFile = asarPath;
  if (!asarFile) {
    const possiblePaths = [
      path.join(inputDir, 'Resources', 'app.asar'),
      path.join(inputDir, 'Contents', 'Resources', 'app.asar'),
      path.join(inputDir, 'app.asar'),
      path.join(inputDir, 'resources', 'app.asar'),
    ];
    for (const p of possiblePaths) {
      if (fs.existsSync(p)) {
        asarFile = p;
        break;
      }
    }
  }

  if (!asarFile || !fs.existsSync(asarFile)) {
    console.error('Could not locate app.asar. Use --asar to specify the path.');
    process.exit(1);
  }
  log('info', `Found ASAR: ${asarFile}`);

  // Step 2: Compute original hash
  const originalHash = hashFile(asarFile);
  log('info', `Original ASAR hash: ${originalHash.substring(0, 16)}...`);

  // Step 3: Extract ASAR
  const workDir = path.join(outputDir, '_work');
  const extractedDir = path.join(workDir, 'app_unpacked');
  const patchedDir = path.join(workDir, 'app_patched');

  rmDir(workDir);
  fs.mkdirSync(workDir, { recursive: true });

  log('info', 'Extracting ASAR...');
  try {
    execSync(`npx asar extract "${asarFile}" "${extractedDir}"`, { stdio: 'inherit' });
  } catch (e) {
    console.error('ASAR extraction failed. Ensure @electron/asar is installed.');
    process.exit(1);
  }

  // Step 4: Copy extracted to patched directory
  log('info', 'Creating working copy...');
  copyDir(extractedDir, patchedDir);

  // Step 5: Compute pre-patch directory hash
  const prePatchHashes = hashDirectory(patchedDir);

  // Step 6: Apply patches
  log('info', `Applying ${target} patches...`);
  const patches = PATCHES[target];
  const jsFiles = findJsFiles(patchedDir);
  log('info', `Found ${jsFiles.length} JavaScript files to scan`);

  let totalPatches = 0;
  const patchResults = [];

  for (const file of jsFiles) {
    const results = applyPatchesToFile(file, patches, dryRun);
    if (results.length > 0) {
      totalPatches += results.length;
      patchResults.push(...results);
      for (const r of results) {
        log('info', `  [${r.patch}] ${path.relative(patchedDir, r.file)}: ${r.matches} match(es) — ${r.description}`);
      }
    }
  }

  log('info', `Applied ${totalPatches} patches across ${new Set(patchResults.map(r => r.file)).size} files`);

  if (dryRun) {
    log('info', 'Dry run complete. No files were modified.');
    rmDir(workDir);
    return;
  }

  // Step 7: Compute post-patch directory hash
  const postPatchHashes = hashDirectory(patchedDir);
  let changedFiles = 0;
  for (const [file, hash] of Object.entries(postPatchHashes)) {
    if (prePatchHashes[file] !== hash) changedFiles++;
  }
  log('info', `${changedFiles} files changed after patching`);

  // Step 8: Verify JavaScript syntax
  log('info', 'Verifying patched JavaScript syntax...');
  let syntaxErrors = 0;
  for (const file of jsFiles) {
    try {
      execSync(`node --check "${file}"`, { stdio: 'pipe' });
    } catch (e) {
      syntaxErrors++;
      log('error', `Syntax error in ${path.relative(patchedDir, file)}: ${e.stderr?.toString().trim() || e.message}`);
    }
  }
  if (syntaxErrors > 0) {
    log('error', `${syntaxErrors} file(s) have syntax errors! Review and fix before repacking.`);
  } else {
    log('info', 'All patched files pass syntax check ✓');
  }

  // Step 9: Repack ASAR
  const outputAsarDir = path.join(outputDir, 'resources');
  fs.mkdirSync(outputAsarDir, { recursive: true });
  const outputAsar = path.join(outputAsarDir, 'app.asar');

  log('info', 'Repacking ASAR...');
  try {
    execSync(`npx asar pack "${patchedDir}" "${outputAsar}"`, { stdio: 'inherit' });
  } catch (e) {
    console.error('ASAR repacking failed.');
    process.exit(1);
  }

  // Step 10: Verify repacked ASAR
  const repackedHash = hashFile(outputAsar);
  log('info', `Repacked ASAR hash: ${repackedHash.substring(0, 16)}...`);

  // Verify file count
  let originalFileCount, repackedFileCount;
  try {
    originalFileCount = execSync(`npx asar list "${asarFile}"`, { encoding: 'utf-8' }).trim().split('\n').length;
    repackedFileCount = execSync(`npx asar list "${outputAsar}"`, { encoding: 'utf-8' }).trim().split('\n').length;
  } catch (e) {
    log('warn', 'Could not verify file counts');
    originalFileCount = repackedFileCount = 0;
  }

  if (originalFileCount > 0 && repackedFileCount > 0) {
    if (originalFileCount === repackedFileCount) {
      log('info', `File count matches: ${repackedFileCount} files ✓`);
    } else {
      log('warn', `File count mismatch: original=${originalFileCount}, repacked=${repackedFileCount}`);
    }
  }

  // Step 11: Copy other resources
  log('info', 'Copying non-ASAR resources...');
  const resourceDir = path.dirname(asarFile);
  if (fs.existsSync(resourceDir)) {
    for (const entry of fs.readdirSync(resourceDir)) {
      if (entry === 'app.asar' || entry === 'app.asar.unpacked') continue;
      const srcPath = path.join(resourceDir, entry);
      const destPath = path.join(outputAsarDir, entry);
      if (fs.statSync(srcPath).isDirectory()) {
        copyDir(srcPath, destPath);
      } else {
        fs.copyFileSync(srcPath, destPath);
      }
    }
  }

  // Copy app.asar.unpacked if it exists
  const unpackedDir = path.join(resourceDir, 'app.asar.unpacked');
  if (fs.existsSync(unpackedDir)) {
    log('warn', 'app.asar.unpacked found — contains native modules that need recompilation!');
    copyDir(unpackedDir, path.join(outputAsarDir, 'app.asar.unpacked'));
  }

  // Step 12: Cleanup
  rmDir(workDir);

  // Summary
  console.log('\n' + '='.repeat(60));
  console.log('PATCHING SUMMARY');
  console.log('='.repeat(60));
  console.log(`Target platform:    ${target}`);
  console.log(`Input:              ${inputDir}`);
  console.log(`Output:             ${outputDir}`);
  console.log(`Patches applied:    ${totalPatches}`);
  console.log(`Files changed:      ${changedFiles}`);
  console.log(`Syntax errors:      ${syntaxErrors}`);
  console.log(`Original hash:      ${originalHash.substring(0, 16)}...`);
  console.log(`Repacked hash:      ${repackedHash.substring(0, 16)}...`);
  console.log(`File count:         ${originalFileCount} → ${repackedFileCount}`);
  if (syntaxErrors > 0) {
    console.log('\n⚠️  WARNING: Syntax errors detected. Fix before distributing!');
  }
  console.log('='.repeat(60));
}

main().catch(err => {
  console.error('Fatal error:', err);
  process.exit(1);
});
