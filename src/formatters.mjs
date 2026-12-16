import { RULES } from './rules.mjs';

function escapeGithubCommandValue(str) {
  return String(str ?? '')
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A');
}

function escapeGithubProperty(str) {
  return escapeGithubCommandValue(str)
    .replace(/:/g, '%3A')
    .replace(/,/g, '%2C');
}

function escapeMarkdownCell(str) {
  return String(str ?? '')
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|')
    .replace(/\r?\n/g, ' ')
    .replace(/`/g, "'");
}

function sarifLevel(severity) {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

export function formatText(report) {
  const lines = [];
  if (report.findings.length === 0) {
    lines.push(`PASS: ${report.summary.filesScanned} SVG file(s) scanned — 0 security findings.`);
  } else {
    for (const f of report.findings) {
      lines.push(
        `[${f.severity.toUpperCase()}] ${f.ruleId} (${f.cwe}) ${f.file}:${f.line}:${f.column}`
      );
      lines.push(`  ${f.message}`);
      lines.push(`  Fix: ${f.remediation}`);
    }
    const c = report.summary.counts;
    lines.push('');
    lines.push(
      `Summary: ${report.summary.filesScanned} file(s) scanned, ${report.summary.totalFindings} finding(s) ` +
        `(critical: ${c.critical}, high: ${c.high}, medium: ${c.medium}, low: ${c.low}).`
    );
  }

  if (report.summary.errors && report.summary.errors.length > 0) {
    lines.push('');
    for (const err of report.summary.errors) {
      lines.push(`[ERROR] ${err.file}: ${err.error}`);
    }
  }

  return lines.join('\n') + '\n';
}

export function formatJson(report) {
  return JSON.stringify(report, null, 2) + '\n';
}

export function formatGithub(report) {
  const lines = [];
  for (const f of report.findings) {
    const level = f.severity === 'critical' || f.severity === 'high' ? 'error' : 'warning';
    const file = escapeGithubProperty(f.file);
    const title = escapeGithubProperty(`${f.ruleId} (${f.cwe})`);
    const msg = escapeGithubCommandValue(`${f.message} Fix: ${f.remediation}`);
    lines.push(`::${level} file=${file},line=${f.line},col=${f.column},title=${title}::${msg}`);
  }
  if (lines.length === 0) {
    lines.push(`::notice::svg-gate passed: ${report.summary.filesScanned} SVG file(s) clean.`);
  }
  return lines.join('\n') + '\n';
}

export function formatMarkdown(report) {
  const c = report.summary.counts;
  const lines = [];
  if (report.findings.length === 0) {
    lines.push(`### svg-gate: PASS`);
    lines.push('');
    lines.push(`Scanned **${report.summary.filesScanned}** SVG file(s) with **0** security findings.`);
    return lines.join('\n') + '\n';
  }

  lines.push(`### svg-gate: ${report.summary.totalFindings} security finding(s)`);
  lines.push('');
  lines.push(
    `Scanned **${report.summary.filesScanned}** file(s) — Critical: **${c.critical}** | High: **${c.high}** | Medium: **${c.medium}** | Low: **${c.low}**`
  );
  lines.push('');
  lines.push('| Severity | Rule | Location | Message |');
  lines.push('| --- | --- | --- | --- |');
  for (const f of report.findings) {
    const loc = `${f.file}:${f.line}:${f.column}`;
    lines.push(
      `| ${escapeMarkdownCell(f.severity.toUpperCase())} | ${escapeMarkdownCell(f.ruleId)} (${escapeMarkdownCell(f.cwe)}) | \`${escapeMarkdownCell(loc)}\` | ${escapeMarkdownCell(f.message)} |`
    );
  }
  return lines.join('\n') + '\n';
}

export function formatSarif(report, toolVersion = '1.0.0') {
  const rulesArray = Object.values(RULES).map((r) => ({
    id: r.id,
    name: r.name,
    shortDescription: { text: r.title },
    fullDescription: { text: r.description },
    help: { text: r.remediation },
    defaultConfiguration: { level: sarifLevel(r.severity) },
    properties: {
      tags: ['security', 'svg', r.cwe],
      'security-severity':
        r.severity === 'critical' ? '9.0' : r.severity === 'high' ? '7.5' : '5.0',
    },
  }));

  const results = report.findings.map((f) => ({
    ruleId: f.ruleId,
    level: sarifLevel(f.severity),
    message: { text: `${f.message} ${f.remediation}` },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: f.file.replace(/\\/g, '/') },
          region: {
            startLine: f.line,
            startColumn: f.column,
          },
        },
      },
    ],
  }));

  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'svg-gate',
            version: toolVersion,
            informationUri: 'https://github.com/sniplayergamer-hash/svg-gate',
            rules: rulesArray,
          },
        },
        results,
      },
    ],
  };

  return JSON.stringify(sarif, null, 2) + '\n';
}
