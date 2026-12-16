export const SEVERITY_RANK = Object.freeze({
  none: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
});

export const RULES = Object.freeze({
  SVG001: Object.freeze({
    id: 'SVG001',
    name: 'active-script-element',
    severity: 'critical',
    cwe: 'CWE-79',
    title: 'Active script element in SVG',
    description: 'Executable script or event handler element (<script>, <handler>, <listener>) can run arbitrary JavaScript when rendered.',
    remediation: 'Remove the <script>, <handler>, or <listener> element completely.',
  }),
  SVG002: Object.freeze({
    id: 'SVG002',
    name: 'inline-event-handler',
    severity: 'critical',
    cwe: 'CWE-79',
    title: 'Inline DOM/SVG event handler attribute',
    description: 'Inline event handler attributes (on*) execute JavaScript on load, error, animation, or user interaction.',
    remediation: 'Remove all on* event handler attributes from SVG elements.',
  }),
  SVG003: Object.freeze({
    id: 'SVG003',
    name: 'dangerous-uri-scheme',
    severity: 'critical',
    cwe: 'CWE-79',
    title: 'Dangerous URI scheme in attribute',
    description: 'Attributes using javascript:, vbscript:, file:, or active data: URIs (HTML/SVG/JS) enable XSS or local file disclosure.',
    remediation: 'Replace with a safe fragment (#id) or remove the attribute.',
  }),
  SVG004: Object.freeze({
    id: 'SVG004',
    name: 'smil-attribute-smuggling',
    severity: 'critical',
    cwe: 'CWE-79',
    title: 'SMIL animation attribute smuggling',
    description: 'SMIL elements (<animate>, <set>, <animateTransform>, <animateMotion>) targeting href/xlink:href/on*/style or carrying dangerous URIs can bypass static attribute sanitizers (CVE-2026-29183 / GHSA-5hc8-qmg8-pw27 class).',
    remediation: 'Remove SMIL elements that mutate href, xlink:href, style, or event attributes, or disallow SMIL animations in untrusted SVGs.',
  }),
  SVG005: Object.freeze({
    id: 'SVG005',
    name: 'xxe-doctype-entity',
    severity: 'critical',
    cwe: 'CWE-611',
    title: 'XML DOCTYPE/ENTITY declaration or custom entity reference',
    description: 'DTD internal subsets, <!ENTITY> declarations, SYSTEM/PUBLIC identifiers, or custom entity references can trigger XXE or Billion Laughs DoS.',
    remediation: 'Strip <!DOCTYPE> and <!ENTITY> declarations and use only standard XML character references.',
  }),
  SVG006: Object.freeze({
    id: 'SVG006',
    name: 'embedded-foreign-content',
    severity: 'high',
    cwe: 'CWE-79',
    title: 'Embedded HTML or foreign active content',
    description: 'Elements such as <foreignObject>, <iframe>, <object>, <embed>, <form>, <meta>, or <base> embed HTML or active browser primitives inside SVG.',
    remediation: 'Remove embedded HTML/foreign elements and express visuals with pure SVG primitives.',
  }),
  SVG007: Object.freeze({
    id: 'SVG007',
    name: 'unsafe-css-directive',
    severity: 'high',
    cwe: 'CWE-79',
    title: 'Unsafe CSS directive or URL in style',
    description: 'CSS @import, expression(), behavior:, -moz-binding, or url() pointing to javascript:, active data:, or external origins can execute code or exfiltrate data.',
    remediation: 'Remove @import, legacy script CSS properties, and external/active url() references from <style> blocks and style attributes.',
  }),
  SVG008: Object.freeze({
    id: 'SVG008',
    name: 'external-resource-reference',
    severity: 'high',
    cwe: 'CWE-918',
    title: 'External network resource reference (SSRF / tracking)',
    description: 'External http(s)://, protocol-relative //, or ftp:// references in SVG subresources (<image>, <use>, <feImage>, <a>) trigger outbound requests, IP tracking, or server-side SSRF during rasterization.',
    remediation: 'Inline safe raster images or local #id references, or pass --allow-external-links if external <a href> hyperlinks are intentional.',
  }),
  SVG009: Object.freeze({
    id: 'SVG009',
    name: 'unsafe-processing-instruction',
    severity: 'medium',
    cwe: 'CWE-79',
    title: 'Non-standard XML processing instruction',
    description: 'Processing instructions such as <?xml-stylesheet?> can load external XSLT/CSS stylesheets and execute script or trigger SSRF.',
    remediation: 'Keep only the standard <?xml version="1.0"?> declaration and remove all other processing instructions.',
  }),
  SVG010: Object.freeze({
    id: 'SVG010',
    name: 'render-bomb-dos',
    severity: 'medium',
    cwe: 'CWE-400',
    title: 'Structural DoS or SVG render bomb detected',
    description: 'Excessive XML nesting depth, element count, recursive/exponential <use> reference chains, or extreme filter parameters can exhaust CPU/memory.',
    remediation: 'Flatten deeply nested groups, break <use> cycles/amplification chains, and keep filter parameters within safe bounds.',
  }),
});

export const RULE_IDS = Object.freeze(Object.keys(RULES));

export function isValidSeverity(sev) {
  return Object.prototype.hasOwnProperty.call(SEVERITY_RANK, sev);
}

export function severityMeetsThreshold(severity, threshold) {
  if (threshold === 'none') return false;
  return (SEVERITY_RANK[severity] || 0) >= (SEVERITY_RANK[threshold] || 0);
}
