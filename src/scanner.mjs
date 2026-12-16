import fs from 'node:fs';
import path from 'node:path';
import { auditSvg } from './analyzer.mjs';

const SKIP_DIRS = new Set(['node_modules', '.git', '.hg', '.svn', '.next', 'dist_cache']);
export const DEFAULT_MAX_FILE_BYTES = 5 * 1024 * 1024; // 5 MiB

function collectSvgFiles(targetPath, visitedDirs, outFiles, errors, explicitTarget = false) {
  let stat;
  try {
    stat = fs.lstatSync(targetPath);
  } catch (err) {
    errors.push({ file: targetPath, error: `Cannot access path: ${err.message}` });
    return;
  }

  let realTarget = targetPath;
  if (stat.isSymbolicLink()) {
    try {
      realTarget = fs.realpathSync(targetPath);
      stat = fs.statSync(realTarget);
    } catch (err) {
      if (explicitTarget) {
        errors.push({ file: targetPath, error: `Broken symlink: ${err.message}` });
      }
      return;
    }
  }

  if (stat.isFile()) {
    if (explicitTarget || targetPath.toLowerCase().endsWith('.svg')) {
      outFiles.push(targetPath);
    }
    return;
  }

  if (stat.isDirectory()) {
    let realDir;
    try {
      realDir = fs.realpathSync(realTarget);
    } catch (err) {
      errors.push({ file: targetPath, error: `Cannot resolve directory: ${err.message}` });
      return;
    }
    if (visitedDirs.has(realDir)) return; // Prevent symlink loops
    visitedDirs.add(realDir);

    let entries;
    try {
      entries = fs.readdirSync(targetPath, { withFileTypes: true });
    } catch (err) {
      errors.push({ file: targetPath, error: `Cannot read directory: ${err.message}` });
      return;
    }

    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (SKIP_DIRS.has(entry.name)) continue;
      const fullPath = path.join(targetPath, entry.name);
      if (entry.isDirectory() || entry.isSymbolicLink()) {
        collectSvgFiles(fullPath, visitedDirs, outFiles, errors, false);
      } else if (entry.isFile() && entry.name.toLowerCase().endsWith('.svg')) {
        outFiles.push(fullPath);
      }
    }
  }
}

export function scanPaths(inputPaths, options = {}) {
  const maxFileBytes = options.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
  const visitedDirs = new Set();
  const files = [];
  const errors = [];

  for (const p of inputPaths) {
    collectSvgFiles(p, visitedDirs, files, errors, true);
  }

  const results = [];
  const allFindings = [];
  const summary = {
    filesScanned: 0,
    filesWithFindings: 0,
    totalFindings: 0,
    counts: { critical: 0, high: 0, medium: 0, low: 0 },
    errors,
  };

  for (const filePath of files) {
    let stat;
    try {
      stat = fs.statSync(filePath);
    } catch (err) {
      errors.push({ file: filePath, error: `Cannot stat file: ${err.message}` });
      continue;
    }

    if (stat.size > maxFileBytes) {
      const oversizeFinding = {
        ruleId: 'SVG010',
        ruleName: 'render-bomb-dos',
        severity: 'medium',
        cwe: 'CWE-400',
        file: filePath,
        line: 1,
        column: 1,
        message: `File size (${stat.size} bytes) exceeds maxFileBytes limit (${maxFileBytes} bytes).`,
        remediation: 'Reduce SVG size or raise --max-file-bytes if large assets are intentional.',
      };
      results.push({
        file: filePath,
        elementCount: 0,
        findings: [oversizeFinding],
        counts: { critical: 0, high: 0, medium: 1, low: 0 },
        passed: false,
      });
      allFindings.push(oversizeFinding);
      summary.filesScanned++;
      summary.filesWithFindings++;
      summary.totalFindings++;
      summary.counts.medium++;
      continue;
    }

    let buf;
    try {
      buf = fs.readFileSync(filePath);
    } catch (err) {
      errors.push({ file: filePath, error: `Cannot read file: ${err.message}` });
      continue;
    }

    const content = buf.toString('utf8');
    const res = auditSvg(content, { ...options, file: filePath });
    results.push(res);
    summary.filesScanned++;
    if (res.findings.length > 0) {
      summary.filesWithFindings++;
      summary.totalFindings += res.findings.length;
      for (const f of res.findings) {
        allFindings.push(f);
        summary.counts[f.severity]++;
      }
    }
  }

  return { summary, results, findings: allFindings };
}
