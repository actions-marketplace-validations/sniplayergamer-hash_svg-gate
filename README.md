# svg-gate

**Zero-dependency Node.js 18+ CLI, library, and GitHub Action that statically audits SVG files for XSS, SMIL attribute smuggling, XXE, SSRF, and render bombs — with SARIF 2.1.0 and GitHub Actions annotations.**

SVGs are executable XML documents, not passive images. Third-party icon packs, AI-generated graphics, and user-uploaded `.svg` files can smuggle `<script>`, inline `on*` handlers, SMIL `<animate attributeName="href" values="javascript:...">` bypasses ([GHSA-5hc8-qmg8-pw27](https://github.com/advisories/GHSA-5hc8-qmg8-pw27) / CVE-2026-29183 class), XXE `<!ENTITY>` declarations, external SSRF/tracking fetches in `<image>`/`filter="url(...)"`, or exponential `<use>` render bombs. `svg-gate` runs completely offline with a linear-time $O(n)$ tokenizer (zero backtracking regexes) to fail CI before unsafe SVGs ever merge.

## Quickstart

Run directly from GitHub with Node.js 18+ (no npm registry package required):

```bash
# Audit a directory of SVG assets
npx github:sniplayergamer-hash/svg-gate ./public/icons

# Audit from stdin
cat icon.svg | npx github:sniplayergamer-hash/svg-gate -

# Export SARIF 2.1.0 for GitHub Code Scanning
npx github:sniplayergamer-hash/svg-gate ./assets --format sarif -o svg-gate.sarif

# Allow external <a href="https://..."> hyperlinks while still blocking <image>/<use> SSRF
npx github:sniplayergamer-hash/svg-gate ./docs --allow-external-links
```

Or clone and run locally:

```bash
git clone https://github.com/sniplayergamer-hash/svg-gate.git
cd svg-gate
npm test
node bin/svg-gate.mjs ./path/to/svgs
```

## Verified CLI Output

Input (`stdin`):

```xml
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">
  <a><animate attributeName="href" values="javascript:alert(1)" /></a>
  <image href="https://tracker.example/pixel.png" />
</svg>
```

Output (`node bin/svg-gate.mjs -`, exit code `1`):

```text
[CRITICAL] SVG004 (CWE-79) <stdin>:2:6
  SMIL <animate> mutates sensitive attribute "href" (CVE-2026-29183 smuggling vector).
  Fix: Remove SMIL elements that mutate href, xlink:href, style, or event attributes, or disallow SMIL animations in untrusted SVGs.
[CRITICAL] SVG004 (CWE-79) <stdin>:2:36
  SMIL <animate> carries dangerous URI (javascript) in "values".
  Fix: Remove SMIL elements that mutate href, xlink:href, style, or event attributes, or disallow SMIL animations in untrusted SVGs.
[HIGH] SVG008 (CWE-918) <stdin>:3:10
  External subresource fetch (SSRF/tracking) (https) in "href" on <image>.
  Fix: Inline safe raster images or local #id references, or pass --allow-external-links if external <a href> hyperlinks are intentional.

Summary: 1 file(s) scanned, 3 finding(s) (critical: 2, high: 1, medium: 0, low: 0).
```

## Security Rules (`SVG001`–`SVG010`)

| Rule | Severity | CWE | What it detects |
| --- | --- | --- | --- |
| `SVG001` | Critical | CWE-79 | Active script elements (`<script>`, `<handler>`, `<listener>`, including namespaced variants like `<svg:script>`). |
| `SVG002` | Critical | CWE-79 | Inline DOM/SVG event handler attributes (`on*` such as `onload`, `onerror`, `onbegin`, case-insensitive). |
| `SVG003` | Critical | CWE-79 | Dangerous URI schemes (`javascript:`, `vbscript:`, `file:`, `data:text/html`, `data:image/svg+xml`), including leading-zero numeric entities (`&#0000106;`) and control-char splitting (`java\tscript:`). |
| `SVG004` | Critical | CWE-79 | SMIL animation attribute smuggling (`<animate>`, `<set>`, `<animateTransform>`, `<animateMotion>`) mutating `href`/`xlink:href`/`on*`/`style` or carrying dangerous/external URIs in `values`/`to`/`from`/`by`. |
| `SVG005` | Critical | CWE-611 | XML `<!DOCTYPE>`, `<!ENTITY>`, `SYSTEM`/`PUBLIC` declarations and non-standard custom entity references (`&xxe;`). |
| `SVG006` | High | CWE-79 | Embedded HTML/foreign active elements (`<foreignObject>`, `<iframe>`, `<object>`, `<embed>`, `<form>`, `<meta>`, `<base>`, `<canvas>`). |
| `SVG007` | High | CWE-79 | Unsafe CSS in `<style>` (including `<![CDATA[...]]>`) and `style=""`: `@import`, `expression()`, `behavior:`, `-moz-binding`, and dangerous/external `url()` (with CSS comment and hex-escape normalization). |
| `SVG008` | High | CWE-918 | External `http(s)://`, `//`, `ftp://` references in `<image>`, `<use>`, `<feImage>`, `<a>`, `<?xml-stylesheet?>`, and presentation attributes (`fill`, `stroke`, `filter`, `clip-path`, `mask`, `cursor`, `marker-*`). Standard `xmlns` declarations are never flagged. |
| `SVG009` | Medium | CWE-79 | Non-standard XML processing instructions such as `<?xml-stylesheet?>`. |
| `SVG010` | Medium | CWE-400 | Structural DoS & render bombs: excessive XML nesting depth, element count, file size, self-referencing/cyclic `<use>` graphs, exponential `<use>` amplification, and extreme `feGaussianBlur`/`feTurbulence` parameters. |

## Comparison With Existing Tools

| Tool | Runtime / Deps | Static CI Gate & Exit Codes | SARIF 2.1.0 & GH Annotations | SMIL Smuggling (`<animate>`) | `<use>` Render-Bomb Graph |
| --- | --- | --- | --- | --- | --- |
| **svg-gate** | **Node.js 18+ (0 deps)** | **Yes (0 / 1 / 2)** | **Yes** | **Yes (`SVG004`)** | **Yes (`SVG010`)** |
| [msuliq/svg_sentinel](https://github.com/msuliq/svg_sentinel) | Ruby gem | Yes | Yes | Partial | Yes |
| [Borewit/svg-sanitizer](https://github.com/Borewit/svg-sanitizer) | Java library | No (runtime sanitizer) | No | No | No |
| [cure53/DOMPurify](https://github.com/cure53/DOMPurify) | Browser DOM / `jsdom` | No (runtime sanitizer) | No | Yes (DOM strip) | No |
| [svg/svgo](https://github.com/svg/svgo) | Node.js (optimizer) | No (size optimizer) | No | No | No |

## When to Use / When NOT to Use

**Use `svg-gate` when:**
- You want a fast, zero-dependency pre-commit hook or CI security gate for `.svg` files in `public/`, `assets/`, icon packs, or AI-generated graphics.
- You need SARIF 2.1.0 uploads to GitHub Code Scanning or inline PR annotations without installing `jsdom` or a headless browser.
- You want deterministic detection of SMIL attribute smuggling, XXE, presentation-attribute `url()` SSRF, and `<use>` billion-laughs render bombs.

**Do NOT use `svg-gate` alone when:**
- You need to accept and render arbitrary untrusted user-uploaded SVGs at runtime in a browser. `svg-gate` is a static auditor/gate, not a DOM sanitizer—for runtime rendering of untrusted uploads, combine static gating with [DOMPurify](https://github.com/cure53/DOMPurify), strict `Content-Security-Policy` headers, or serve user SVGs from an isolated sandbox origin / `Content-Disposition: attachment`.
- You want to minify or optimize SVG path geometry (use [SVGO](https://github.com/svg/svgo) for compression, then run `svg-gate` as your security gate).

## GitHub Action Usage

```yaml
name: SVG Security Gate
on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  svg-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: sniplayergamer-hash/svg-gate@main
        with:
          path: ./public
          format: sarif
          fail-on: medium
          output: svg-gate.sarif
      - if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: svg-gate.sarif
```

## CLI Options & Exit Codes

| Flag | Default | Description |
| --- | --- | --- |
| `--format <fmt>` | `text` | Output format: `text`, `json`, `sarif`, `github`, `md`. |
| `--fail-on <sev>` | `medium` | Exit `1` at or above severity: `critical`, `high`, `medium`, `low`, `none`. |
| `--ignore-rule <id>` | — | Ignore rule ID(s), repeatable or comma-separated (e.g. `--ignore-rule SVG008`). |
| `--allow-external-links` | `false` | Permit `http(s)://` on `<a href>` while still flagging `<image>`, `<use>`, `<feImage>`, and CSS `url()`. |
| `--max-depth <n>` | `64` | Maximum XML nesting depth before `SVG010`. |
| `--max-elements <n>` | `20000` | Maximum element count per SVG before `SVG010`. |
| `--max-use-expansion <n>` | `1000` | Maximum virtual `<use>` node expansion before `SVG010`. |
| `--max-file-bytes <n>` | `5242880` | Maximum file size in bytes (5 MiB) before `SVG010`. |
| `-o, --output <path>` | stdout | Write formatted report to a file. |

**Exit codes:** `0` = passed, `1` = findings met/exceeded `--fail-on`, `2` = CLI usage or I/O error.

## Programmatic API

```js
import { auditSvg, scanPaths, formatSarif } from './src/index.mjs';

const result = auditSvg('<svg><script>alert(1)</script></svg>', {
  file: 'badge.svg',
  allowExternalLinks: false,
});

console.log(result.passed);   // false
console.log(result.findings); // [{ ruleId: 'SVG001', severity: 'critical', cwe: 'CWE-79', ... }]

const report = scanPaths(['./public/icons']);
const sarifJson = formatSarif(report);
```

## License

[MIT](LICENSE)
