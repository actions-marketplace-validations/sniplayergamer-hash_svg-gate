/**
 * Linear-time O(n) XML/SVG tokenizer with exact 1-indexed line & column tracking.
 * Uses zero backtracking regexes to guarantee immunity to ReDoS on adversarial inputs.
 */

export function tokenizeSvg(source) {
  const tokens = [];
  const len = source.length;
  let pos = 0;
  let line = 1;
  let col = 1;

  function advance(count = 1) {
    for (let k = 0; k < count && pos < len; k++) {
      const ch = source.charCodeAt(pos++);
      if (ch === 10 /* \n */) {
        line++;
        col = 1;
      } else {
        col++;
      }
    }
  }

  function advanceTo(targetIndex) {
    while (pos < targetIndex && pos < len) {
      const ch = source.charCodeAt(pos++);
      if (ch === 10 /* \n */) {
        line++;
        col = 1;
      } else {
        col++;
      }
    }
  }

  function skipWhitespace() {
    while (pos < len) {
      const ch = source.charCodeAt(pos);
      if (ch === 32 || ch === 9 || ch === 10 || ch === 13 || ch === 12) {
        advance(1);
      } else {
        break;
      }
    }
  }

  function isNameChar(code) {
    return (
      (code >= 65 && code <= 90) || // A-Z
      (code >= 97 && code <= 122) || // a-z
      (code >= 48 && code <= 57) || // 0-9
      code === 45 || // -
      code === 95 || // _
      code === 58 || // :
      code === 46 || // .
      code >= 128 // Unicode
    );
  }

  function readName() {
    const start = pos;
    while (pos < len && isNameChar(source.charCodeAt(pos))) {
      advance(1);
    }
    return source.slice(start, pos);
  }

  while (pos < len) {
    const lt = source.indexOf('<', pos);
    if (lt === -1) {
      if (pos < len) {
        tokens.push({ type: 'text', value: source.slice(pos), line, col });
      }
      break;
    }

    if (lt > pos) {
      tokens.push({ type: 'text', value: source.slice(pos, lt), line, col });
      advanceTo(lt);
    }

    const startLine = line;
    const startCol = col;

    // Comment: <!-- ... -->
    if (source.startsWith('<!--', pos)) {
      const end = source.indexOf('-->', pos + 4);
      if (end === -1) {
        tokens.push({ type: 'comment', value: source.slice(pos + 4), line: startLine, col: startCol });
        break;
      }
      tokens.push({ type: 'comment', value: source.slice(pos + 4, end), line: startLine, col: startCol });
      advanceTo(end + 3);
      continue;
    }

    // CDATA: <![CDATA[ ... ]]>
    if (source.startsWith('<![CDATA[', pos)) {
      const end = source.indexOf(']]>', pos + 9);
      if (end === -1) {
        tokens.push({ type: 'cdata', value: source.slice(pos + 9), line: startLine, col: startCol });
        break;
      }
      tokens.push({ type: 'cdata', value: source.slice(pos + 9, end), line: startLine, col: startCol });
      advanceTo(end + 3);
      continue;
    }

    // Declaration: <!DOCTYPE ...> or <!ENTITY ...> or <!ELEMENT ...>
    if (source.startsWith('<!', pos)) {
      const start = pos;
      advance(2);
      let bracketDepth = 0;
      let quote = 0;
      while (pos < len) {
        const ch = source.charCodeAt(pos);
        if (quote !== 0) {
          if (ch === quote) quote = 0;
          advance(1);
          continue;
        }
        if (ch === 34 /* " */ || ch === 39 /* ' */) {
          quote = ch;
          advance(1);
          continue;
        }
        if (ch === 91 /* [ */) {
          bracketDepth++;
          advance(1);
          continue;
        }
        if (ch === 93 /* ] */) {
          if (bracketDepth > 0) bracketDepth--;
          advance(1);
          continue;
        }
        if (ch === 62 /* > */ && bracketDepth === 0) {
          advance(1);
          break;
        }
        advance(1);
      }
      tokens.push({
        type: 'declaration',
        value: source.slice(start, pos),
        line: startLine,
        col: startCol,
      });
      continue;
    }

    // Processing Instruction: <?target ... ?>
    if (source.startsWith('<?', pos)) {
      const end = source.indexOf('?>', pos + 2);
      const raw = end === -1 ? source.slice(pos + 2) : source.slice(pos + 2, end);
      const firstWs = raw.search(/[\s]/);
      const target = firstWs === -1 ? raw : raw.slice(0, firstWs);
      const data = firstWs === -1 ? '' : raw.slice(firstWs).trim();
      tokens.push({
        type: 'pi',
        target,
        data,
        line: startLine,
        col: startCol,
      });
      if (end === -1) break;
      advanceTo(end + 2);
      continue;
    }

    // Closing tag: </name>
    if (source.startsWith('</', pos)) {
      advance(2);
      skipWhitespace();
      const name = readName();
      const gt = source.indexOf('>', pos);
      tokens.push({
        type: 'closeTag',
        name,
        line: startLine,
        col: startCol,
      });
      if (gt === -1) break;
      advanceTo(gt + 1);
      continue;
    }

    // Opening or self-closing tag: <name attr="val" ... /?>
    advance(1); // skip '<'
    const tagName = readName();
    if (!tagName) {
      // Stray '<' in text
      tokens.push({ type: 'text', value: '<', line: startLine, col: startCol });
      continue;
    }

    const attrs = [];
    let selfClosing = false;

    while (pos < len) {
      skipWhitespace();
      if (pos >= len) break;

      const ch = source.charCodeAt(pos);
      if (ch === 62 /* > */) {
        advance(1);
        break;
      }
      if (ch === 47 /* / */) {
        if (pos + 1 < len && source.charCodeAt(pos + 1) === 62 /* > */) {
          selfClosing = true;
          advance(2);
          break;
        }
        advance(1);
        continue;
      }

      const attrLine = line;
      const attrCol = col;
      const attrName = readName();
      if (!attrName) {
        // Unexpected char inside tag; advance 1 to prevent infinite loop
        advance(1);
        continue;
      }

      skipWhitespace();
      let attrValue = '';
      if (pos < len && source.charCodeAt(pos) === 61 /* = */) {
        advance(1);
        skipWhitespace();
        if (pos < len) {
          const q = source.charCodeAt(pos);
          if (q === 34 /* " */ || q === 39 /* ' */) {
            advance(1);
            const valStart = pos;
            while (pos < len && source.charCodeAt(pos) !== q) {
              advance(1);
            }
            attrValue = source.slice(valStart, pos);
            if (pos < len && source.charCodeAt(pos) === q) {
              advance(1);
            }
          } else {
            const valStart = pos;
            while (pos < len) {
              const vc = source.charCodeAt(pos);
              if (vc === 32 || vc === 9 || vc === 10 || vc === 13 || vc === 62) {
                break;
              }
              if (vc === 47 && pos + 1 < len && source.charCodeAt(pos + 1) === 62) {
                break;
              }
              advance(1);
            }
            attrValue = source.slice(valStart, pos);
          }
        }
      }

      attrs.push({
        name: attrName,
        value: attrValue,
        line: attrLine,
        col: attrCol,
      });
    }

    tokens.push({
      type: 'openTag',
      name: tagName,
      attrs,
      selfClosing,
      line: startLine,
      col: startCol,
    });
  }

  return tokens;
}
