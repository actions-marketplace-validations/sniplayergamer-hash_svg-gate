const NAMED_ENTITIES = Object.freeze({
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  colon: ':',
  tab: '\t',
  newline: '\n',
  nbsp: '\u00A0',
  sol: '/',
  semi: ';',
});

export const STANDARD_XML_ENTITIES = new Set(['amp', 'lt', 'gt', 'quot', 'apos']);

/**
 * Linear-time XML/HTML character reference decoder.
 * Decodes numeric (decimal/hex, including leading-zero padded) and common named references
 * without regex backtracking. Reports non-standard named entity references.
 */
export function decodeEntities(input, maxPasses = 2) {
  if (typeof input !== 'string' || !input.includes('&')) {
    return { decoded: String(input ?? ''), customEntities: [] };
  }

  const customEntities = [];
  let current = input;

  for (let pass = 0; pass < maxPasses; pass++) {
    let out = '';
    let i = 0;
    let changed = false;
    const len = current.length;

    while (i < len) {
      if (current.charCodeAt(i) !== 38 /* & */) {
        out += current[i++];
        continue;
      }

      // Scan ahead up to 40 chars for ';' (handles leading-zero obfuscated numeric entities)
      let semi = -1;
      const limit = Math.min(len, i + 42);
      for (let j = i + 1; j < limit; j++) {
        const ch = current.charCodeAt(j);
        if (ch === 59 /* ; */) {
          semi = j;
          break;
        }
        if (ch === 38 /* & */ || ch === 60 /* < */ || ch === 32 || ch === 10 || ch === 13) {
          break;
        }
      }

      if (semi === -1) {
        out += current[i++];
        continue;
      }

      const body = current.slice(i + 1, semi);
      if (body.length === 0) {
        out += current[i++];
        continue;
      }

      if (body.charCodeAt(0) === 35 /* # */) {
        let codePoint = NaN;
        if (body.length > 2 && (body[1] === 'x' || body[1] === 'X')) {
          const hex = body.slice(2);
          if (/^[0-9a-fA-F]{1,36}$/.test(hex)) {
            const trimmed = hex.replace(/^0+/, '') || '0';
            if (trimmed.length <= 6) {
              codePoint = parseInt(trimmed, 16);
            }
          }
        } else if (body.length > 1) {
          const dec = body.slice(1);
          if (/^[0-9]{1,36}$/.test(dec)) {
            const trimmed = dec.replace(/^0+/, '') || '0';
            if (trimmed.length <= 7) {
              codePoint = parseInt(trimmed, 10);
            }
          }
        }

        if (!Number.isNaN(codePoint) && codePoint >= 0 && codePoint <= 0x10FFFF) {
          if (codePoint >= 0xD800 && codePoint <= 0xDFFF) {
            out += '\uFFFD';
          } else {
            out += String.fromCodePoint(codePoint);
          }
          i = semi + 1;
          changed = true;
          continue;
        }
      } else {
        const lower = body.toLowerCase();
        if (Object.prototype.hasOwnProperty.call(NAMED_ENTITIES, lower)) {
          out += NAMED_ENTITIES[lower];
          i = semi + 1;
          changed = true;
          continue;
        } else if (pass === 0 && /^[a-zA-Z_][a-zA-Z0-9._-]{0,31}$/.test(body)) {
          customEntities.push(body);
        }
      }

      out += current[i++];
    }

    current = out;
    if (!changed) break;
  }

  return { decoded: current, customEntities };
}

/**
 * Strips ASCII control characters (0x00-0x20, 0x7F) and normalizes a URI for scheme inspection.
 */
export function normalizeUriForSchemeCheck(raw) {
  const { decoded } = decodeEntities(raw, 2);
  let cleaned = '';
  for (let i = 0; i < decoded.length; i++) {
    const code = decoded.charCodeAt(i);
    if (code <= 0x20 || code === 0x7F) continue;
    cleaned += decoded[i];
  }
  return cleaned.toLowerCase();
}

export function extractUriScheme(normalizedUri) {
  if (!normalizedUri) return '';
  if (normalizedUri.startsWith('//')) return '//';
  for (let i = 0; i < normalizedUri.length; i++) {
    const ch = normalizedUri[i];
    if (ch === ':') {
      return normalizedUri.slice(0, i);
    }
    if (ch === '/' || ch === '?' || ch === '#') {
      return '';
    }
  }
  return '';
}

export function classifyUri(raw) {
  if (typeof raw !== 'string') return { kind: 'safe', scheme: '', normalized: '' };
  const normalized = normalizeUriForSchemeCheck(raw);
  if (!normalized || normalized.startsWith('#')) {
    return { kind: 'safe', scheme: '', normalized };
  }

  const scheme = extractUriScheme(normalized);
  if (!scheme) {
    return { kind: 'safe', scheme: '', normalized };
  }

  if (
    scheme === 'javascript' ||
    scheme === 'vbscript' ||
    scheme === 'livescript' ||
    scheme === 'mocha' ||
    scheme === 'file' ||
    scheme === 'blob' ||
    scheme === 'filesystem' ||
    scheme === 'jar'
  ) {
    return { kind: 'dangerous', scheme, normalized };
  }

  if (scheme === 'data') {
    const afterData = normalized.slice(5);
    const commaIdx = afterData.indexOf(',');
    const meta = (commaIdx === -1 ? afterData : afterData.slice(0, commaIdx)).trim();
    const mime = meta.split(';')[0].trim();
    const safeRasterMimes = new Set([
      'image/png',
      'image/jpeg',
      'image/jpg',
      'image/gif',
      'image/webp',
      'image/avif',
      'image/bmp',
      'image/x-icon',
    ]);
    if (safeRasterMimes.has(mime)) {
      return { kind: 'safe', scheme: 'data', normalized };
    }
    if (
      mime === '' ||
      mime.includes('html') ||
      mime.includes('svg') ||
      mime.includes('xml') ||
      mime.includes('javascript') ||
      mime.includes('ecmascript') ||
      mime.includes('script')
    ) {
      return { kind: 'dangerous', scheme: `data:${mime || 'unknown'}`, normalized };
    }
    return { kind: 'safe', scheme: `data:${mime}`, normalized };
  }

  if (scheme === 'http' || scheme === 'https' || scheme === '//' || scheme === 'ftp' || scheme === 'ftps' || scheme === 'ws' || scheme === 'wss') {
    return { kind: 'external', scheme, normalized };
  }

  return { kind: 'safe', scheme, normalized };
}
