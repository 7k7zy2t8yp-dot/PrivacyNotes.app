import { execFileSync } from 'node:child_process';
import { readFileSync, statSync } from 'node:fs';

const findings = [];
const files = execFileSync('git', ['ls-files', '-z'], { encoding: 'utf8' })
  .split('\0')
  .filter(Boolean);

const rules = [
  {
    name: 'GitHub credential',
    pattern: /\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9]{20,}\b/g,
  },
  {
    name: 'AWS access key',
    pattern: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g,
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
    name: 'Android screen capture or mirroring capability',
    pattern: /\b(?:MediaProjectionManager|MediaProjection|createVirtualDisplay|DISPLAY_SERVICE)\b/g,
  },
  {
    name: 'Android accessibility or notification interception capability',
    pattern: /\b(?:AccessibilityService|NotificationListenerService|BIND_ACCESSIBILITY_SERVICE|BIND_NOTIFICATION_LISTENER_SERVICE)\b/g,
  },
  {
    name: 'Android high-risk history or message access',
    pattern: /\b(?:READ_HISTORY_BOOKMARKS|READ_SMS|READ_CALL_LOG|READ_CONTACTS|QUERY_ALL_PACKAGES|REQUEST_INSTALL_PACKAGES)\b/g,
  },
];

for (const file of files) {
  if (file === '.github/scripts/security-scan.mjs') continue;

  let text;
  try {
    if (!statSync(file).isFile()) continue;
    if (statSync(file).size > 1024 * 1024) continue;
    text = readFileSync(file, 'utf8');
  } catch {
    continue;
  }

  for (const rule of rules) {
    rule.pattern.lastIndex = 0;
    let match;
    while ((match = rule.pattern.exec(text)) !== null) {
      const value = match[0];
      const context = text.slice(Math.max(0, match.index - 80), match.index + value.length + 80);
      if (/EXAMPLE|placeholder|example|test|dummy/i.test(context)) continue;

      const before = text.slice(0, match.index).split('\n').length;
      findings.push(`${file}:${before}: ${rule.name}`);
      break;
    }
  }
}

if (findings.length) {
  console.error('Potential secrets found:');
  for (const finding of findings) console.error(`- ${finding}`);
  process.exit(1);
}

console.log(`Security scan passed (${files.length} tracked files checked).`);
