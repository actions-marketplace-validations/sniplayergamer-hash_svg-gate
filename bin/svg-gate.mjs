#!/usr/bin/env node
import fs from 'node:fs';
import {
  auditSvg,
  scanPaths,
  formatText,
  formatJson,
  formatGithub,
  formatMarkdown,
  formatSarif,
  isValidSeverity,
  severityMeetsThreshold,
  DEFAULT_OPTIONS,
  DEFAULT_MAX_FILE_BYTES,
} from '../src/index.mjs';

const VERSION = '1.0.0';
const VALID_FORMATS = new Set(['text', 'json', 'sarif', 'github', 'md']);

function printHelp() {
  process.stdout.write(`svg-gate v${VERSION} — Static SVG security auditor & CI gate

Usage:
  svg-gate <file|dir> [...] [options]
  cat icon.svg | svg-gate - [options]

Options:
  --format <fmt>              Output format: text (default), json, sarif, github, md
  --fail-on <sev>             Exit 1 at or above severity: critical, high, medium (default), low, none
  --ignore-rule <id>          Ignore a rule ID (repeatable or comma-separated, e.g. SVG008)
  --allow-external-links      Allow external http(s):// links on <a href> (still blocks <image>/<use> SSRF)
  --max-depth <n>             Max XML nesting depth (default: ${DEFAULT_OPTIONS.maxDepth})
  --max-elements <n>          Max element count per SVG (default: ${DEFAULT_OPTIONS.maxElements})
  --max-use-expansion <n>     Max <use> virtual node expansion (default: ${DEFAULT_OPTIONS.maxUseExpansion})
  --max-file-bytes <n>        Max SVG file size in bytes (default: ${DEFAULT_MAX_FILE_BYTES})
  -o, --output <path>         Write formatted report to a file instead of stdout
  -v, --version               Print version
  -h, --help                  Show this help message

Exit codes:
  0  Passed (no findings at or above --fail-on threshold)
  1  Failed (findings detected at or above --fail-on threshold)
  2  CLI usage or I/O error
`);
}

function parsePositiveInt(flag, raw) {
  if (raw === undefined || !/^\d+$/.test(raw)) {
    throw new Error(`Invalid integer value for ${flag}: ${raw ?? '(missing)'}`);
  }
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n <= 0) {
    throw new Error(`Value for ${flag} must be a positive integer: ${raw}`);
  }
  return n;
}

function parseArgs(argv) {
  const opts = {
    targets: [],
    format: 'text',
    failOn: 'medium',
    ignoreRules: [],
    allowExternalLinks: false,
    maxDepth: DEFAULT_OPTIONS.maxDepth,
    maxElements: DEFAULT_OPTIONS.maxElements,
    maxUseExpansion: DEFAULT_OPTIONS.maxUseExpansion,
    maxFileBytes: DEFAULT_MAX_FILE_BYTES,
    output: null,
    help: false,
    version: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '-v' || arg === '--version') {
      opts.version = true;
    } else if (arg === '--allow-external-links') {
      opts.allowExternalLinks = true;
    } else if (arg === '--format') {
      const val = argv[++i];
      if (!val || !VALID_FORMATS.has(val)) {
        throw new Error(`Invalid --format "${val ?? ''}". Expected one of: text, json, sarif, github, md.`);
      }
      opts.format = val;
    } else if (arg === '--fail-on') {
      const val = argv[++i];
      if (!val || !isValidSeverity(val)) {
        throw new Error(`Invalid --fail-on "${val ?? ''}". Expected one of: critical, high, medium, low, none.`);
      }
      opts.failOn = val;
    } else if (arg === '--ignore-rule') {
      const val = argv[++i];
      if (!val) throw new Error('Missing value for --ignore-rule.');
      for (const part of val.split(',')) {
        const trimmed = part.trim().toUpperCase();
        if (trimmed) opts.ignoreRules.push(trimmed);
      }
    } else if (arg === '--max-depth') {
      opts.maxDepth = parsePositiveInt('--max-depth', argv[++i]);
    } else if (arg === '--max-elements') {
      opts.maxElements = parsePositiveInt('--max-elements', argv[++i]);
    } else if (arg === '--max-use-expansion') {
      opts.maxUseExpansion = parsePositiveInt('--max-use-expansion', argv[++i]);
    } else if (arg === '--max-file-bytes') {
      opts.maxFileBytes = parsePositiveInt('--max-file-bytes', argv[++i]);
    } else if (arg === '-o' || arg === '--output') {
      const val = argv[++i];
      if (!val) throw new Error(`Missing value for ${arg}.`);
      opts.output = val;
    } else if (arg === '-') {
      opts.targets.push('-');
    } else if (arg.startsWith('-') && arg.length > 1) {
      throw new Error(`Unknown option: ${arg}`);
    } else {
      opts.targets.push(arg);
    }
  }

  return opts;
}

function readStdinSync(maxBytes) {
  const chunks = [];
  let total = 0;
  const buf = Buffer.alloc(65536);
  while (true) {
    let bytesRead = 0;
    try {
      bytesRead = fs.readSync(0, buf, 0, buf.length, null);
    } catch (err) {
      if (err.code === 'EAGAIN') continue;
      throw err;
    }
    if (bytesRead === 0) break;
    total += bytesRead;
    if (total > maxBytes) {
      return { oversized: true, size: total, content: '' };
    }
    chunks.push(Buffer.from(buf.subarray(0, bytesRead)));
  }
  return { oversized: false, size: total, content: Buffer.concat(chunks).toString('utf8') };
}

function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exit(2);
  }

  if (opts.help) {
    printHelp();
    process.exit(0);
  }
  if (opts.version) {
    process.stdout.write(`${VERSION}\n`);
    process.exit(0);
  }

  if (opts.targets.length === 0) {
    process.stderr.write('Error: No target files or directories specified. Pass a path or "-" for stdin (see --help).\n');
    process.exit(2);
  }

  let report;
  if (opts.targets.length === 1 && opts.targets[0] === '-') {
    const stdinData = readStdinSync(opts.maxFileBytes);
    if (stdinData.oversized) {
      const finding = {
        ruleId: 'SVG010',
        ruleName: 'render-bomb-dos',
        severity: 'medium',
        cwe: 'CWE-400',
        file: '<stdin>',
        line: 1,
        column: 1,
        message: `Stdin input exceeds maxFileBytes limit (${opts.maxFileBytes} bytes).`,
        remediation: 'Reduce SVG size or raise --max-file-bytes.',
      };
      report = {
        summary: {
          filesScanned: 1,
          filesWithFindings: 1,
          totalFindings: 1,
          counts: { critical: 0, high: 0, medium: 1, low: 0 },
          errors: [],
        },
        results: [{ file: '<stdin>', elementCount: 0, findings: [finding], counts: { critical: 0, high: 0, medium: 1, low: 0 }, passed: false }],
        findings: [finding],
      };
    } else {
      const res = auditSvg(stdinData.content, {
        file: '<stdin>',
        allowExternalLinks: opts.allowExternalLinks,
        ignoreRules: opts.ignoreRules,
        maxDepth: opts.maxDepth,
        maxElements: opts.maxElements,
        maxUseExpansion: opts.maxUseExpansion,
      });
      report = {
        summary: {
          filesScanned: 1,
          filesWithFindings: res.findings.length > 0 ? 1 : 0,
          totalFindings: res.findings.length,
          counts: res.counts,
          errors: [],
        },
        results: [res],
        findings: res.findings,
      };
    }
  } else {
    report = scanPaths(opts.targets, {
      allowExternalLinks: opts.allowExternalLinks,
      ignoreRules: opts.ignoreRules,
      maxDepth: opts.maxDepth,
      maxElements: opts.maxElements,
      maxUseExpansion: opts.maxUseExpansion,
      maxFileBytes: opts.maxFileBytes,
    });
  }

  let rendered;
  if (opts.format === 'json') rendered = formatJson(report);
  else if (opts.format === 'sarif') rendered = formatSarif(report, VERSION);
  else if (opts.format === 'github') rendered = formatGithub(report);
  else if (opts.format === 'md') rendered = formatMarkdown(report);
  else rendered = formatText(report);

  if (opts.output) {
    try {
      fs.writeFileSync(opts.output, rendered, 'utf8');
    } catch (err) {
      process.stderr.write(`Error writing output file "${opts.output}": ${err.message}\n`);
      process.exit(2);
    }
  } else {
    process.stdout.write(rendered);
  }

  if (report.summary.errors && report.summary.errors.length > 0) {
    process.exit(2);
  }

  const failed = report.findings.some((f) => severityMeetsThreshold(f.severity, opts.failOn));
  process.exit(failed ? 1 : 0);
}

main();
