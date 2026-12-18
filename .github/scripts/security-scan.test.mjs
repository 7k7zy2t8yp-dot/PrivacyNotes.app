import assert from 'node:assert/strict';
import test from 'node:test';
import { scanArtifactPath, scanText } from './security-scan.mjs';

test('detects screen capture APIs across browser and desktop platforms', () => {
  const browserFinding = scanText(
    'src/capture.ts',
    'const stream = await navigator.mediaDevices.getDisplayMedia({ video: true });',
  );
  const desktopFinding = scanText('src/capture.swift', 'CGDisplayStreamCreate');
  const browserTabFinding = scanText('src/capture.ts', 'browser.tabs.captureVisibleTab()');
  const reviewedQrCapture = scanText(
    'application/packages/extension/entrypoints/popup/AddLoginView.tsx',
    'browser.tabs.captureVisibleTab()',
  );

  assert.match(browserFinding.join('\n'), /Screen capture or mirroring capability/);
  assert.match(desktopFinding.join('\n'), /Screen capture or mirroring capability/);
  assert.match(browserTabFinding.join('\n'), /Screen capture or mirroring capability/);
  assert.deepEqual(reviewedQrCapture, []);
});

test('detects browser history/password collection APIs without flagging import documentation', () => {
  assert.match(
    scanText('src/history.ts', 'chrome.history.search({ text: query });').join('\n'),
    /Browser history or password collection API/,
  );
  assert.deepEqual(scanText('docs/import.md', 'Import your browser passwords from Passwords.csv.'), []);
});

test('suppresses only the published AWS example key, not unrelated nearby findings', () => {
  assert.deepEqual(
    scanText('src/aws.ts', 'AKIAIOSFODNN7EXAMPLE'),
    [],
  );
  assert.match(
    scanText('src/aws.ts', 'AKIA1234567890123456').join('\n'),
    /AWS access key/,
  );
});

test('detects sensitive export and screenshot artifacts by tracked path', () => {
  assert.match(
    scanArtifactPath('Downloads/Safari Export 2026-12-17 5/History.json').join('\n'),
    /Browser password or history export file/,
  );
  assert.match(
    scanArtifactPath('Downloads/privacynotes-recovery-phrase.txt').join('\n'),
    /Sensitive recovery export or screen capture file/,
  );
  assert.match(
    scanArtifactPath('Screenshots/vault-screenshot.png').join('\n'),
    /Sensitive recovery export or screen capture file/,
  );
  assert.deepEqual(scanArtifactPath('assets/app.webp'), []);
});

test('does not suppress real indicators because nearby text says test or example', () => {
  assert.match(
    scanText('src/capture.ts', '// test fixture\ngetDisplayMedia();').join('\n'),
    /Screen capture or mirroring capability/,
  );
  assert.match(
    scanText('docs/security.md', 'Example: use getDisplayMedia here.').join('\n'),
    /Screen capture or mirroring capability/,
  );
});

test('ignores its own scanner test fixtures', () => {
  assert.deepEqual(scanText('.github/scripts/security-scan.test.mjs', 'Passwords.csv'), []);
});
