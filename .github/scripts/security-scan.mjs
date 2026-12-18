import { execFileSync } from 'node:child_process';
import { readFileSync, statSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const maxTextFileBytes = 16 * 1024 * 1024;
const binaryFileExtension = /\.(?:png|jpe?g|webp|gif|ico|icns|car|zip|xz|gz|woff2?|ttf|otf|pdf|mp4|mov|webm|mp3|wav|wasm|dmg|exe|dll|so|a|o|class|jar)$/i;

const rules = [
  {
    name: 'GitHub credential',
    pattern: /\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9]{20,}\b/g,
  },
  {
    name: 'AWS access key',
    pattern: /\b(?:AKIA(?!IOSFODNN7EXAMPLE)|ASIA)[A-Z0-9]{16}\b/g,
  },
  {
    name: 'Private key',
    pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----\r?\n[A-Za-z0-9+/]{20,}[A-Za-z0-9+/=\r\n]{0,}/g,
  },
  {
    name: 'Stripe live secret',
    pattern: /\bsk_live_[A-Za-z0-9]{16,}\b/g,
  },
  {
    name: 'LD Bluetooth package or identifier',
    pattern: /(?:LD[\s_-]*Bluetooth|ldbluetooth|com\.[A-Za-z0-9_.]*ld[A-Za-z0-9_.]*bluetooth)/gi,
  },
  {
    name: 'Screen capture or mirroring capability',
    pattern: /\b(?:MediaProjectionManager|MediaProjection|createVirtualDisplay|DISPLAY_SERVICE|getDisplayMedia|captureVisibleTab|desktopCapture|CGDisplayStream\w*|SCScreenshotManager|ScreenCaptureKit|RPScreenRecorder|GraphicsCapturePicker|Windows\.Graphics\.Capture|CopyFromScreen|XGetImage|XShmGetImage)\b/gi,
  },
  {
    name: 'Android accessibility or notification interception capability',
    pattern: /\b(?:AccessibilityService|NotificationListenerService|BIND_ACCESSIBILITY_SERVICE|BIND_NOTIFICATION_LISTENER_SERVICE)\b/g,
  },
  {
    name: 'Android high-risk history or message access',
    pattern: /\b(?:READ_HISTORY_BOOKMARKS|READ_SMS|READ_CALL_LOG|READ_CONTACTS|QUERY_ALL_PACKAGES|REQUEST_INSTALL_PACKAGES)\b/g,
  },
  {
    name: 'Browser history or password collection API',
    pattern: /\b(?:chrome\.history\.(?:search|query)|chrome\.passwordsPrivate|browser\.history\.(?:search|query)|passwordsPrivate)\b/gi,
  },
];

const ignoredFiles = new Set([
  '.github/scripts/security-scan.mjs',
  '.github/scripts/security-scan.test.mjs',
]);

export function scanText(file, text) {
  if (ignoredFiles.has(file)) return [];

  const findings = [];
  for (const rule of rules) {
    rule.pattern.lastIndex = 0;
    let match;
    while ((match = rule.pattern.exec(text)) !== null) {
      const value = match[0];
      // This user-invoked capture is limited to scanning a QR code in the active tab.
      if (
        rule.name === 'Screen capture or mirroring capability'
        && file === 'application/packages/extension/entrypoints/popup/AddLoginView.tsx'
        && value === 'captureVisibleTab'
      ) continue;

      const before = text.slice(0, match.index).split('\n').length;
      findings.push(`${file}:${before}: ${rule.name}`);
      break;
    }
  }
  return findings;
}

export function scanArtifactPath(file) {
  if (ignoredFiles.has(file)) return [];
  const findings = [];
  const patterns = [
    {
      name: 'Browser password or history export file',
      pattern: /(?:^|\/)(?:Passwords?\.csv|History\.json|Safari Export(?: [^/]*)?)(?:\/|$)/i,
    },
    {
      name: 'Sensitive recovery export or screen capture file',
      pattern: /(?:^|\/)[^/]*(?:recovery[-_ ]?(?:phrase|code|qr)|phrase[-_ ]?qr|screenshot|screen[-_ ]?recording)[^/]*\.(?:txt|csv|json|png|jpe?g|webp|mov|mp4)$/i,
    },
  ];

  for (const { name, pattern } of patterns) {
    if (pattern.test(file)) findings.push(`${file}: ${name}`);
  }
  return findings;
}

function run() {
  const findings = [];
  const files = execFileSync('git', ['ls-files', '-z'], { encoding: 'utf8' })
    .split('\0')
    .filter(Boolean);
  let textFilesScanned = 0;
  let binaryFilesSkipped = 0;

  for (const file of files) {
    findings.push(...scanArtifactPath(file));

    try {
      const fileInfo = statSync(file);
      if (!fileInfo.isFile()) continue;
      if (binaryFileExtension.test(file)) {
        binaryFilesSkipped += 1;
        continue;
      }
      if (fileInfo.size > maxTextFileBytes) {
        findings.push(`${file}: text file exceeds the ${maxTextFileBytes}-byte scan limit`);
        continue;
      }
      findings.push(...scanText(file, readFileSync(file, 'utf8')));
      textFilesScanned += 1;
    } catch (error) {
      findings.push(`${file}: unable to scan tracked file (${error.message})`);
      continue;
    }
  }

  if (findings.length) {
    console.error('Potential security risks found:');
    for (const finding of findings) console.error(`- ${finding}`);
    process.exitCode = 1;
    return;
  }

  console.log(
    `Security scan passed (${textFilesScanned} tracked text files scanned; ${binaryFilesSkipped} binary files checked by name only, without OCR/QR inspection).`,
  );
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  run();
}
