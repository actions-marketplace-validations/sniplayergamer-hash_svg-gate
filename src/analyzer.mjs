import { RULES } from './rules.mjs';
import { decodeEntities, classifyUri } from './entities.mjs';
import { tokenizeSvg } from './tokenizer.mjs';

const SCRIPT_ELEMENTS = new Set(['script', 'handler', 'listener']);

const FOREIGN_ELEMENTS = new Set([
  'foreignobject',
  'iframe',
  'object',
  'embed',
  'applet',
  'base',
  'form',
  'meta',
  'link',
  'audio',
  'video',
  'canvas',
  'portal',
  'frame',
  'frameset',
]);

const SMIL_ELEMENTS = new Set([
  'animate',
  'set',
  'animatetransform',
  'animatemotion',
  'animatecolor',
]);

const URI_ATTRIBUTES = new Set([
  'href',
  'src',
  'action',
  'formaction',
  'poster',
  'data',
  'codebase',
  'cite',
  'background',
  'ping',
]);

const URL_FUNC_ATTRIBUTES = new Set([
  'fill',
  'stroke',
  'filter',
  'clip-path',
  'mask',
  'marker-start',
  'marker-mid',
  'marker-end',
  'cursor',
]);

const EXTERNAL_SUBRESOURCE_ELEMENTS = new Set([
  'image',
  'use',
  'feimage',
  'script',
  'iframe',
  'object',
  'embed',
  'audio',
  'video',
  'source',
  'link',
]);

export const DEFAULT_OPTIONS = Object.freeze({
  file: '<stdin>',
  allowExternalLinks: false,
  ignoreRules: [],
  maxDepth: 64,
  maxElements: 20000,
  maxUseExpansion: 1000,
  maxBlurStdDev: 100,
  maxTurbulenceOctaves: 10,
});

function localName(rawName) {
  const lower = String(rawName || '').toLowerCase();
  const idx = lower.lastIndexOf(':');
  return idx === -1 ? lower : lower.slice(idx + 1);
}

function isXmlnsAttr(rawName) {
  const lower = String(rawName || '').toLowerCase();
  return lower === 'xmlns' || lower.startsWith('xmlns:');
}

function normalizeCss(rawCss) {
  const { decoded } = decodeEntities(rawCss, 2);
  let out = '';
  let i = 0;
  const len = decoded.length;

  while (i < len) {
    if (decoded.charCodeAt(i) === 47 /* / */ && i + 1 < len && decoded.charCodeAt(i + 1) === 42 /* * */) {
      const end = decoded.indexOf('*/', i + 2);
      if (end === -1) break;
      i = end + 2;
      continue;
    }

    if (decoded.charCodeAt(i) === 92 /* \ */ && i + 1 < len) {
      let j = i + 1;
      let hex = '';
      while (j < len && hex.length < 6) {
        const ch = decoded[j];
        if ((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')) {
          hex += ch;
          j++;
        } else {
          break;
        }
      }
      if (hex.length > 0) {
        const cp = parseInt(hex, 16);
        if (cp > 0 && cp <= 0x10FFFF && !(cp >= 0xD800 && cp <= 0xDFFF)) {
          out += String.fromCodePoint(cp);
        }
        if (j < len && (decoded[j] === ' ' || decoded[j] === '\t' || decoded[j] === '\n' || decoded[j] === '\r')) {
          j++;
        }
        i = j;
        continue;
      }
      out += decoded[i + 1];
      i += 2;
      continue;
    }

    out += decoded[i++];
  }

  return out;
}

function extractCssUrls(css) {
  const urls = [];
  const lower = css.toLowerCase();
  let pos = 0;
  while (pos < lower.length) {
    const idx = lower.indexOf('url(', pos);
    if (idx === -1) break;
    let start = idx + 4;
    while (start < css.length && /\s/.test(css[start])) start++;
    if (start >= css.length) break;

    let end = start;
    const first = css[start];
    if (first === '"' || first === "'") {
      const q = first;
      start++;
      end = css.indexOf(q, start);
      if (end === -1) end = css.length;
      urls.push(css.slice(start, end));
      pos = end + 1;
    } else {
      end = css.indexOf(')', start);
      if (end === -1) end = css.length;
      urls.push(css.slice(start, end).trim());
      pos = end + 1;
    }
  }
  return urls;
}

function inspectCss(rawCss, line, col, emit) {
  if (!rawCss || !rawCss.trim()) return;
  const normalized = normalizeCss(rawCss);
  const compact = normalized.replace(/[\x00-\x20]+/g, ' ').toLowerCase();

  if (compact.includes('@import')) {
    emit('SVG007', line, col, 'CSS @import directive can load external stylesheets or trigger SSRF.');
  }
  if (compact.includes('expression(')) {
    emit('SVG007', line, col, 'Legacy CSS expression() directive can execute script.');
  }
  if (compact.includes('behavior:') || compact.includes('-moz-binding')) {
    emit('SVG007', line, col, 'Legacy CSS behavior/-moz-binding directive can execute external bindings.');
  }

  const urls = extractCssUrls(normalized);
  for (const u of urls) {
    const cls = classifyUri(u);
    if (cls.kind === 'dangerous') {
      emit('SVG007', line, col, `Dangerous URI scheme (${cls.scheme}) inside CSS url().`);
    } else if (cls.kind === 'external') {
      emit('SVG007', line, col, `External network URL (${cls.scheme}) inside CSS url().`);
    }
  }
}

function checkUseGraph(useGraph, maxExpansion) {
  const memo = new Map();
  const visiting = new Set();
  let cycleDetected = false;
  let maxObserved = 0;

  function weight(id) {
    if (visiting.has(id)) {
      cycleDetected = true;
      return maxExpansion + 1;
    }
    if (memo.has(id)) return memo.get(id);

    visiting.add(id);
    const refs = useGraph.get(id) || [];
    let total = 1;
    for (const target of refs) {
      const childWeight = weight(target);
      total += childWeight;
      if (total > maxExpansion) {
        total = maxExpansion + 1;
        break;
      }
    }
    visiting.delete(id);
    memo.set(id, total);
    return total;
  }

  for (const id of useGraph.keys()) {
    const w = weight(id);
    if (w > maxObserved) maxObserved = w;
    if (cycleDetected || maxObserved > maxExpansion) break;
  }

  return { cycleDetected, maxObserved };
}

export function auditSvg(source, userOptions = {}) {
  const opts = { ...DEFAULT_OPTIONS, ...userOptions };
  const ignored = new Set((opts.ignoreRules || []).map((r) => String(r).toUpperCase()));
  const findings = [];

  function emit(ruleId, line, column, message, snippet = '') {
    if (ignored.has(ruleId)) return;
    const rule = RULES[ruleId];
    if (!rule) return;
    findings.push({
      ruleId: rule.id,
      ruleName: rule.name,
      severity: rule.severity,
      cwe: rule.cwe,
      file: opts.file,
      line: line || 1,
      column: column || 1,
      message,
      remediation: rule.remediation,
      ...(snippet ? { snippet: snippet.slice(0, 160) } : {}),
    });
  }

  if (typeof source !== 'string') {
    throw new TypeError('auditSvg expects SVG source to be a string.');
  }

  const tokens = tokenizeSvg(source);

  let elementCount = 0;
  let depth = 0;
  let depthFlagged = false;
  let elementCountFlagged = false;
  let inStyleTag = false;
  let styleStartLine = 1;
  let styleStartCol = 1;
  let styleBuffer = '';

  const openStack = [];
  const useGraph = new Map();
  let useGraphTriggerPos = { line: 1, col: 1 };

  for (const tok of tokens) {
    if (tok.type === 'declaration') {
      const upper = tok.value.toUpperCase();
      if (
        upper.startsWith('<!DOCTYPE') ||
        upper.startsWith('<!ENTITY') ||
        upper.includes('<!ENTITY') ||
        upper.includes('SYSTEM') ||
        upper.includes('PUBLIC') ||
        tok.value.includes('[')
      ) {
        emit(
          'SVG005',
          tok.line,
          tok.col,
          'XML DOCTYPE/ENTITY declaration detected (XXE / Billion Laughs risk).',
          tok.value
        );
      }
      continue;
    }

    if (tok.type === 'pi') {
      const targetLower = tok.target.toLowerCase();
      if (targetLower !== 'xml') {
        emit(
          'SVG009',
          tok.line,
          tok.col,
          `Non-standard XML processing instruction <?${tok.target}?> detected.`,
          `<?${tok.target} ${tok.data}?>`
        );
        const hrefMatch = /href\s*=\s*(?:"([^"]*)"|'([^']*)')/i.exec(tok.data);
        if (hrefMatch) {
          const hrefVal = hrefMatch[1] ?? hrefMatch[2] ?? '';
          const cls = classifyUri(hrefVal);
          if (cls.kind === 'dangerous') {
            emit('SVG003', tok.line, tok.col, `Dangerous URI (${cls.scheme}) in <?${tok.target}?>.`);
          } else if (cls.kind === 'external') {
            emit('SVG008', tok.line, tok.col, `External stylesheet URL (${cls.scheme}) in <?${tok.target}?>.`);
          }
        }
      }
      continue;
    }

    if (tok.type === 'text' || tok.type === 'cdata') {
      if (inStyleTag) {
        styleBuffer += tok.value;
      }
      const { customEntities } = decodeEntities(tok.value, 1);
      if (customEntities.length > 0) {
        emit(
          'SVG005',
          tok.line,
          tok.col,
          `Custom XML entity reference (&${customEntities[0]};) detected outside standard XML entities.`
        );
      }
      continue;
    }

    if (tok.type === 'closeTag') {
      const tag = localName(tok.name);
      if (tag === 'style' && inStyleTag) {
        inspectCss(styleBuffer, styleStartLine, styleStartCol, emit);
        inStyleTag = false;
        styleBuffer = '';
      }
      if (depth > 0) depth--;
      for (let i = openStack.length - 1; i >= 0; i--) {
        if (openStack[i].tag === tag) {
          openStack.length = i;
          break;
        }
      }
      continue;
    }

    if (tok.type === 'openTag') {
      elementCount++;
      if (elementCount > opts.maxElements && !elementCountFlagged) {
        elementCountFlagged = true;
        emit(
          'SVG010',
          tok.line,
          tok.col,
          `Element count exceeds limit (${opts.maxElements}) — potential render bomb.`
        );
      }

      if (!tok.selfClosing) {
        depth++;
        if (depth > opts.maxDepth && !depthFlagged) {
          depthFlagged = true;
          emit(
            'SVG010',
            tok.line,
            tok.col,
            `XML nesting depth exceeds limit (${opts.maxDepth}) — potential stack/render DoS.`
          );
        }
      }

      const tag = localName(tok.name);

      if (SCRIPT_ELEMENTS.has(tag)) {
        emit('SVG001', tok.line, tok.col, `Active script element <${tok.name}> is forbidden in safe SVGs.`);
      }

      if (FOREIGN_ELEMENTS.has(tag)) {
        emit('SVG006', tok.line, tok.col, `Embedded foreign/HTML element <${tok.name}> detected.`);
      }

      if (tag === 'style' && !tok.selfClosing) {
        inStyleTag = true;
        styleStartLine = tok.line;
        styleStartCol = tok.col;
        styleBuffer = '';
      }

      let currentId = '';
      let smilAttrName = '';
      const smilValueAttrs = [];
      const localUseTargets = [];

      for (const attr of tok.attrs) {
        const attrLocal = localName(attr.name);
        const { decoded: decodedVal, customEntities } = decodeEntities(attr.value, 2);

        if (customEntities.length > 0) {
          emit(
            'SVG005',
            attr.line,
            attr.col,
            `Custom XML entity reference (&${customEntities[0]};) in attribute "${attr.name}".`
          );
        }

        if (attrLocal === 'id' && decodedVal.trim()) {
          currentId = decodedVal.trim();
        }

        if (attrLocal.startsWith('on') && attrLocal.length > 2) {
          emit('SVG002', attr.line, attr.col, `Inline event handler attribute "${attr.name}" detected.`);
          continue;
        }

        if (isXmlnsAttr(attr.name)) {
          continue;
        }

        if (attrLocal === 'style') {
          inspectCss(attr.value, attr.line, attr.col, emit);
          continue;
        }

        // Presentation attributes supporting url(...) (fill, filter, clip-path, mask, cursor, etc.)
        if (URL_FUNC_ATTRIBUTES.has(attrLocal) && decodedVal.toLowerCase().includes('url(')) {
          const urls = extractCssUrls(decodedVal);
          for (const u of urls) {
            const cls = classifyUri(u);
            if (cls.kind === 'dangerous') {
              emit(
                'SVG003',
                attr.line,
                attr.col,
                `Dangerous URI scheme (${cls.scheme}) inside "${attr.name}" url() on <${tok.name}>.`
              );
            } else if (cls.kind === 'external') {
              emit(
                'SVG008',
                attr.line,
                attr.col,
                `External resource URL (${cls.scheme}) inside "${attr.name}" url() on <${tok.name}>.`
              );
            }
          }
        }

        if (URI_ATTRIBUTES.has(attrLocal)) {
          const cls = classifyUri(attr.value);
          if (cls.kind === 'dangerous') {
            emit(
              'SVG003',
              attr.line,
              attr.col,
              `Dangerous URI scheme (${cls.scheme}) in "${attr.name}" on <${tok.name}>.`
            );
          } else if (cls.kind === 'external') {
            const isAnchorLink = tag === 'a' && attrLocal === 'href';
            if (!(isAnchorLink && opts.allowExternalLinks)) {
              const kindLabel = EXTERNAL_SUBRESOURCE_ELEMENTS.has(tag)
                ? 'External subresource fetch (SSRF/tracking)'
                : 'External network reference';
              emit(
                'SVG008',
                attr.line,
                attr.col,
                `${kindLabel} (${cls.scheme}) in "${attr.name}" on <${tok.name}>.`
              );
            }
          } else if (tag === 'use' && attrLocal === 'href' && cls.normalized.startsWith('#')) {
            const targetId = decodedVal.trim().slice(1);
            if (targetId) {
              localUseTargets.push({ targetId, line: attr.line, col: attr.col });
            }
          }
        }

        if (SMIL_ELEMENTS.has(tag)) {
          if (attrLocal === 'attributename') {
            smilAttrName = decodedVal.trim();
          } else if (attrLocal === 'values' || attrLocal === 'to' || attrLocal === 'from' || attrLocal === 'by') {
            smilValueAttrs.push({ name: attr.name, value: attr.value, line: attr.line, col: attr.col });
          }
        }

        if (tag === 'fegaussianblur' && attrLocal === 'stddeviation') {
          const nums = decodedVal.trim().split(/[\s,]+/).map(Number);
          if (nums.some((n) => !Number.isNaN(n) && n > opts.maxBlurStdDev)) {
            emit(
              'SVG010',
              attr.line,
              attr.col,
              `feGaussianBlur stdDeviation="${decodedVal.trim()}" exceeds safe threshold (${opts.maxBlurStdDev}).`
            );
          }
        }
        if (tag === 'feturbulence' && attrLocal === 'numoctaves') {
          const octaves = Number(decodedVal.trim());
          if (!Number.isNaN(octaves) && octaves > opts.maxTurbulenceOctaves) {
            emit(
              'SVG010',
              attr.line,
              attr.col,
              `feTurbulence numOctaves="${decodedVal.trim()}" exceeds safe threshold (${opts.maxTurbulenceOctaves}).`
            );
          }
        }
      }

      if (localUseTargets.length > 0) {
        let ownerId = currentId;
        if (!ownerId) {
          for (let i = openStack.length - 1; i >= 0; i--) {
            if (openStack[i].id) {
              ownerId = openStack[i].id;
              break;
            }
          }
        }
        if (!ownerId) ownerId = '__root__';
        if (!useGraph.has(ownerId)) useGraph.set(ownerId, []);
        for (const t of localUseTargets) {
          useGraph.get(ownerId).push(t.targetId);
          useGraphTriggerPos = { line: t.line, col: t.col };
        }
      }

      if (SMIL_ELEMENTS.has(tag)) {
        const targetAttr = localName(smilAttrName.replace(/[\x00-\x20]+/g, ''));
        if (
          targetAttr === 'href' ||
          targetAttr === 'src' ||
          targetAttr === 'action' ||
          targetAttr === 'formaction' ||
          targetAttr === 'style' ||
          targetAttr.startsWith('on')
        ) {
          emit(
            'SVG004',
            tok.line,
            tok.col,
            `SMIL <${tok.name}> mutates sensitive attribute "${smilAttrName}" (CVE-2026-29183 smuggling vector).`
          );
        }

        for (const sv of smilValueAttrs) {
          const parts = sv.name.toLowerCase() === 'values' ? sv.value.split(';') : [sv.value];
          for (const part of parts) {
            const cls = classifyUri(part);
            if (cls.kind === 'dangerous') {
              emit(
                'SVG004',
                sv.line,
                sv.col,
                `SMIL <${tok.name}> carries dangerous URI (${cls.scheme}) in "${sv.name}".`
              );
              break;
            }
            if (cls.kind === 'external') {
              emit(
                'SVG004',
                sv.line,
                sv.col,
                `SMIL <${tok.name}> carries external URL (${cls.scheme}) in "${sv.name}".`
              );
              break;
            }
          }
        }
      }

      if (!tok.selfClosing) {
        openStack.push({ tag, id: currentId });
      }
    }
  }

  if (inStyleTag && styleBuffer.trim()) {
    inspectCss(styleBuffer, styleStartLine, styleStartCol, emit);
  }

  if (useGraph.size > 0) {
    const { cycleDetected, maxObserved } = checkUseGraph(useGraph, opts.maxUseExpansion);
    if (cycleDetected) {
      emit(
        'SVG010',
        useGraphTriggerPos.line,
        useGraphTriggerPos.col,
        'Cyclic <use href="#..."> reference graph detected (infinite render loop risk).'
      );
    } else if (maxObserved > opts.maxUseExpansion) {
      emit(
        'SVG010',
        useGraphTriggerPos.line,
        useGraphTriggerPos.col,
        `Exponential <use> reference amplification exceeds limit (${opts.maxUseExpansion} virtual nodes).`
      );
    }
  }

  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) {
    if (Object.prototype.hasOwnProperty.call(counts, f.severity)) {
      counts[f.severity]++;
    }
  }

  return {
    file: opts.file,
    elementCount,
    findings,
    counts,
    passed: findings.length === 0,
  };
}
