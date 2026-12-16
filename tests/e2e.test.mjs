import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BIN = path.resolve(__dirname, '../bin/svg-gate.mjs');

function runCli(args, input = undefined) {
  return spawnSync(process.execPath, [BIN, ...args], {
    input,
    encoding: 'utf8',
    timeout: 10000,
  });
}

test('E2E CLI: clean and malicious stdin, formats (text/json/sarif/github/md), and exit codes', () => {
  const clean = '<svg xmlns="http://www.w3.org/2000/svg"><circle r="10"/></svg>';
  const rClean = runCli(['-'], clean);
  assert.equal(rClean.status, 0);
  assert.ok(rClean.stdout.includes('PASS:'));

  const bad = '<svg><script>alert(1)</script></svg>';
  const rBad = runCli(['-', '--format', 'json'], bad);
  assert.equal(rBad.status, 1);
  const parsed = JSON.parse(rBad.stdout);
  assert.equal(parsed.summary.counts.critical, 1);

  const rSarif = runCli(['-', '--format', 'sarif'], bad);
  assert.equal(rSarif.status, 1);
  const sarif = JSON.parse(rSarif.stdout);
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].tool.driver.name, 'svg-gate');
  assert.equal(sarif.runs[0].results[0].ruleId, 'SVG001');

  const rGh = runCli(['-', '--format', 'github'], bad);
  assert.equal(rGh.status, 1);
  assert.ok(rGh.stdout.startsWith('::error '));

  const rMd = runCli(['-', '--format', 'md', '--fail-on', 'none'], bad);
  assert.equal(rMd.status, 0);
  assert.ok(rMd.stdout.includes('| Severity | Rule |'));
});

test('E2E CLI: directory scan, Turkish/Unicode filenames & content, symlink loop protection, and -o output', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'svg-gate-e2e-'));
  try {
    const sub = path.join(tmp, 'ikonlar_şğıöüç');
    fs.mkdirSync(sub);
    fs.writeFileSync(
      path.join(sub, 'Türkçe_güvenli_🚀.svg'),
      '<svg xmlns="http://www.w3.org/2000/svg"><title>Şehir Işıkları ğüşiöç</title><path d="M0 0h10v10z"/></svg>',
      'utf8'
    );
    fs.writeFileSync(
      path.join(sub, 'saldırı_örneği.svg'),
      '<svg><a><animate attributeName="href" values="javascript:alert(1)"/></a></svg>',
      'utf8'
    );
    // Circular symlink to verify loop immunity
    fs.symlinkSync(tmp, path.join(sub, 'loop_dir'), 'dir');

    const outReport = path.join(tmp, 'report.sarif');
    const res = runCli([tmp, '--format', 'sarif', '-o', outReport]);
    assert.equal(res.status, 1);
    const sarif = JSON.parse(fs.readFileSync(outReport, 'utf8'));
    assert.equal(sarif.runs[0].results.length, 2);
    assert.ok(sarif.runs[0].results.every((r) => r.ruleId === 'SVG004'));
    assert.ok(sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri.includes('saldırı_örneği.svg'));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('E2E CLI: malformed/empty inputs, large SVG file, oversize cap, and CLI errors', () => {
  assert.equal(runCli(['-'], '').status, 0);
  assert.equal(runCli(['-'], '<svg <unclosed attr="broken').status, 0);
  assert.equal(runCli(['-'], '<svg onload=alert(1)').status, 1);

  const largeSvg = '<svg xmlns="http://www.w3.org/2000/svg">' + '<rect width="1" height="1"/>'.repeat(3000) + '</svg>';
  const rLarge = runCli(['-'], largeSvg);
  assert.equal(rLarge.status, 0);

  const rCap = runCli(['-', '--max-file-bytes', '100'], largeSvg);
  assert.equal(rCap.status, 1);
  assert.ok(rCap.stdout.includes('SVG010'));

  assert.equal(runCli([]).status, 2);
  assert.equal(runCli(['-x']).status, 2);
  assert.equal(runCli(['-', '--format', 'yaml'], '<svg/>').status, 2);
  assert.equal(runCli(['/nonexistent/path/to/file.svg']).status, 2);
  assert.equal(runCli(['--help']).status, 0);
  assert.equal(runCli(['--version']).status, 0);
});
