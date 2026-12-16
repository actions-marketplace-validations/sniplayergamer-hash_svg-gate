import test from 'node:test';
import assert from 'node:assert/strict';
import { auditSvg, formatGithub, formatMarkdown } from '../src/index.mjs';

test('adversarial: leading-zero numeric entities and control chars cannot bypass javascript: check', () => {
  const svg = `<svg>
    <a href="&#0000000000106;avascript:alert(1)">zero-padded</a>
    <a href="java&#x09;script&#x3a;alert(2)">tab-split</a>
    <a href="&#x6A;a&#x76;a&#x73;c&#x72;i&#x70;t&colon;alert(3)">mixed</a>
  </svg>`;
  const res = auditSvg(svg);
  assert.equal(res.findings.filter((f) => f.ruleId === 'SVG003').length, 3);
});

test('adversarial: CSS hex escapes, inline comments, and CDATA inside <style> are caught', () => {
  const svg = `<svg>
    <style><![CDATA[
      @\\69 mport "https://evil.example/x.css";
      .a { background: url(/*comment*/\\6a avascript:alert(1)); }
    ]]></style>
  </svg>`;
  const res = auditSvg(svg);
  const cssFindings = res.findings.filter((f) => f.ruleId === 'SVG007');
  assert.ok(cssFindings.length >= 2);
});

test('adversarial: SVG presentation attributes (fill, filter, mask, cursor) with external/javascript url() are caught', () => {
  const svg = `<svg xmlns="http://www.w3.org/2000/svg">
    <rect fill="url(#localGrad)" width="10" height="10" />
    <rect filter="url(https://tracker.example/f.svg#blur)" width="10" height="10" />
    <rect mask="url(javascript:alert(1))" width="10" height="10" />
    <rect cursor="url(https://tracker.example/c.cur), auto" width="10" height="10" />
  </svg>`;
  const res = auditSvg(svg);
  assert.equal(res.findings.filter((f) => f.ruleId === 'SVG008').length, 2);
  assert.equal(res.findings.filter((f) => f.ruleId === 'SVG003').length, 1);
});

test('adversarial: prototype pollution IDs (__proto__, constructor, toString) do not crash or pollute', () => {
  const svg = `<svg>
    <g id="__proto__"><rect width="1" height="1"/></g>
    <g id="constructor"><use href="#__proto__"/></g>
    <g id="toString"><use href="#constructor"/></g>
  </svg>`;
  const res = auditSvg(svg);
  assert.equal(res.passed, true);
  assert.equal(({}).polluted, undefined);
});

test('adversarial: self-referencing and mutual <use> cycles are caught by SVG010', () => {
  const selfCycle = `<svg><use id="loop" href="#loop" /></svg>`;
  assert.ok(auditSvg(selfCycle).findings.some((f) => f.ruleId === 'SVG010'));

  const mutualCycle = `<svg>
    <g id="a"><use href="#b"/></g>
    <g id="b"><use href="#a"/></g>
  </svg>`;
  assert.ok(auditSvg(mutualCycle).findings.some((f) => f.ruleId === 'SVG010'));
});

test('adversarial: exponential <use> billion-laughs render bomb is caught quickly', () => {
  const bomb = `<svg><defs>
    <g id="l0"><rect width="1" height="1"/></g>
    <g id="l1"><use href="#l0"/><use href="#l0"/><use href="#l0"/><use href="#l0"/></g>
    <g id="l2"><use href="#l1"/><use href="#l1"/><use href="#l1"/><use href="#l1"/></g>
    <g id="l3"><use href="#l2"/><use href="#l2"/><use href="#l2"/><use href="#l2"/></g>
    <g id="l4"><use href="#l3"/><use href="#l3"/><use href="#l3"/><use href="#l3"/></g>
    <g id="l5"><use href="#l4"/><use href="#l4"/><use href="#l4"/><use href="#l4"/></g>
    <g id="l6"><use href="#l5"/><use href="#l5"/><use href="#l5"/><use href="#l5"/></g>
  </defs><use href="#l6"/></svg>`;
  const t0 = Date.now();
  const res = auditSvg(bomb);
  const elapsed = Date.now() - t0;
  assert.ok(res.findings.some((f) => f.ruleId === 'SVG010'));
  assert.ok(elapsed < 100, `Expected <100ms, got ${elapsed}ms`);
});

test('adversarial: ReDoS stress test on 50KB pathological entities, comments, and CSS finishes under 100ms', () => {
  const payload =
    '<svg><!-- ' +
    'a'.repeat(15000) +
    ' --><style>/* ' +
    'b'.repeat(15000) +
    ' */ .x { fill: ' +
    '&amp;'.repeat(3000) +
    '; }</style><rect data-x="' +
    '&#'.repeat(5000) +
    '" /></svg>';
  const t0 = Date.now();
  const res = auditSvg(payload);
  const elapsed = Date.now() - t0;
  assert.equal(res.passed, true);
  assert.ok(elapsed < 150, `Potential ReDoS: took ${elapsed}ms`);
});

test('adversarial: GitHub workflow command injection and Markdown table injection are escaped', () => {
  const report = {
    summary: { filesScanned: 1, filesWithFindings: 1, totalFindings: 1, counts: { critical: 1, high: 0, medium: 0, low: 0 }, errors: [] },
    results: [],
    findings: [
      {
        ruleId: 'SVG001',
        ruleName: 'active-script-element',
        severity: 'critical',
        cwe: 'CWE-79',
        file: 'evil\n::add-mask::secret|name.svg',
        line: 1,
        column: 1,
        message: 'Bad `code` | pipe\nnewline',
        remediation: 'Fix it',
      },
    ],
  };

  const gh = formatGithub(report);
  assert.ok(!gh.includes('\n::add-mask::'));
  assert.ok(gh.includes('%0A'));

  const md = formatMarkdown(report);
  assert.ok(!md.includes('`code`'));
  assert.ok(md.includes('\\|'));
});
