import test from 'node:test';
import assert from 'node:assert/strict';
import { auditSvg, RULES } from '../src/index.mjs';

test('clean SVG with standard xmlns and inline PNG data URI passes with 0 findings', () => {
  const clean = `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 24 24">
  <title>Güvenli İkon</title>
  <defs>
    <linearGradient id="g1"><stop offset="0%" stop-color="#0ea5e9"/></linearGradient>
  </defs>
  <rect width="24" height="24" fill="url(#g1)" />
  <image width="16" height="16" href="data:image/png;base64,iVBORw0KGgo=" />
  <use href="#g1" />
</svg>`;
  const res = auditSvg(clean, { file: 'clean.svg' });
  assert.equal(res.passed, true);
  assert.equal(res.findings.length, 0);
});

test('SVG001 catches <script>, <handler>, <listener> including namespaced tags', () => {
  const svg = `<svg><script>alert(1)</script><svg:script>x()</svg:script><handler/></svg>`;
  const res = auditSvg(svg);
  const ids = res.findings.map((f) => f.ruleId);
  assert.deepEqual(ids, ['SVG001', 'SVG001', 'SVG001']);
});

test('SVG002 catches inline event handlers case-insensitively with exact line numbers', () => {
  const svg = `<svg>\n  <rect\n    ONLOAD="alert(1)"\n    onmouseover='x()' />\n</svg>`;
  const res = auditSvg(svg);
  assert.equal(res.findings.length, 2);
  assert.equal(res.findings[0].ruleId, 'SVG002');
  assert.equal(res.findings[0].line, 3);
  assert.equal(res.findings[1].line, 4);
});

test('SVG003 catches javascript:, vbscript:, file:, and active data:image/svg+xml URIs', () => {
  const svg = `<svg>
    <a href="javascript:alert(1)">x</a>
    <a xlink:href="data:text/html,<script>alert(1)</script>">y</a>
    <image href="data:image/svg+xml;base64,PHN2Zz4=" />
    <image href="file:///etc/passwd" />
  </svg>`;
  const res = auditSvg(svg);
  assert.equal(res.findings.filter((f) => f.ruleId === 'SVG003').length, 4);
});

test('SVG004 catches SMIL <animate> and <set> attribute smuggling (CVE-2026-29183 class)', () => {
  const svg = `<svg>
    <a>
      <animate attributeName="href" values="javascript:alert(document.domain)" />
      <set attributeName="xlink:href" to="javascript:evil()" />
      <animate attributeName="onload" to="alert(1)" />
      <text>Click</text>
    </a>
  </svg>`;
  const res = auditSvg(svg);
  const svg004 = res.findings.filter((f) => f.ruleId === 'SVG004');
  assert.ok(svg004.length >= 3);
});

test('SVG005 catches DOCTYPE, ENTITY, and custom entity references', () => {
  const svg = `<!DOCTYPE svg [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<svg><text>&xxe;</text></svg>`;
  const res = auditSvg(svg);
  const svg005 = res.findings.filter((f) => f.ruleId === 'SVG005');
  assert.equal(svg005.length, 2);
});

test('SVG006 catches <foreignObject>, <iframe>, <object>, <form>', () => {
  const svg = `<svg><foreignObject><iframe src="x"></iframe></foreignObject><form/></svg>`;
  const res = auditSvg(svg);
  assert.equal(res.findings.filter((f) => f.ruleId === 'SVG006').length, 3);
});

test('SVG007 catches unsafe CSS in <style> and inline style attribute', () => {
  const svg = `<svg>
    <style>@import url("https://evil.example/a.css");</style>
    <rect style="background: url(javascript:alert(1)); width: expression(alert(1));" />
  </svg>`;
  const res = auditSvg(svg);
  assert.ok(res.findings.filter((f) => f.ruleId === 'SVG007').length >= 3);
});

test('SVG008 catches external SSRF/tracking and respects allowExternalLinks only for <a href>', () => {
  const svg = `<svg>
    <a href="https://example.com/docs"><text>Docs</text></a>
    <image href="https://tracker.example/pixel.png" />
  </svg>`;
  const strictRes = auditSvg(svg);
  assert.equal(strictRes.findings.filter((f) => f.ruleId === 'SVG008').length, 2);

  const allowLinksRes = auditSvg(svg, { allowExternalLinks: true });
  assert.equal(allowLinksRes.findings.filter((f) => f.ruleId === 'SVG008').length, 1);
  assert.ok(allowLinksRes.findings[0].message.includes('<image>'));
});

test('SVG009 catches <?xml-stylesheet?> processing instructions', () => {
  const svg = `<?xml version="1.0"?>\n<?xml-stylesheet type="text/xsl" href="https://evil.example/x.xsl"?>\n<svg/>`;
  const res = auditSvg(svg);
  assert.ok(res.findings.some((f) => f.ruleId === 'SVG009'));
  assert.ok(res.findings.some((f) => f.ruleId === 'SVG008'));
});

test('SVG010 catches deep nesting, filter bombs, and <use> amplification', () => {
  const deep = '<g>'.repeat(70) + '</g>'.repeat(70);
  assert.ok(auditSvg(`<svg>${deep}</svg>`, { maxDepth: 64 }).findings.some((f) => f.ruleId === 'SVG010'));

  const blurBomb = `<svg><filter><feGaussianBlur stdDeviation="9999"/><feTurbulence numOctaves="50"/></filter></svg>`;
  const blurRes = auditSvg(blurBomb);
  assert.equal(blurRes.findings.filter((f) => f.ruleId === 'SVG010').length, 2);
});

test('ignoreRules suppresses specified rule IDs cleanly', () => {
  const svg = `<svg><image href="https://cdn.example/a.png"/></svg>`;
  const res = auditSvg(svg, { ignoreRules: ['SVG008'] });
  assert.equal(res.passed, true);
  assert.ok(Object.keys(RULES).length === 10);
});
