'use strict';
/** Minimal JSON parser that keeps source offsets for every node (tolerates comments and trailing commas). */
function parseWithPos(text, base = 0) {
  let i = 0;
  const err = (m) => { const e = new Error(`${m} at offset ${base + i}`); e.offset = base + i; throw e; };
  function ws() {
    for (;;) {
      while (i < text.length && /\s/.test(text[i])) i++;
      if (text[i] === '/' && text[i + 1] === '/') { while (i < text.length && text[i] !== '\n') i++; continue; }
      if (text[i] === '/' && text[i + 1] === '*') { const e = text.indexOf('*/', i + 2); i = e < 0 ? text.length : e + 2; continue; }
      break;
    }
  }
  function str() {
    const s = i; i++; let out = '';
    while (i < text.length && text[i] !== '"') {
      if (text[i] === '\\') { const c = text[i + 1]; if (c === 'u') { out += String.fromCharCode(parseInt(text.substr(i + 2, 4), 16)); i += 6; continue; } out += ({ n: '\n', t: '\t', r: '\r', b: '\b', f: '\f' })[c] || c; i += 2; continue; }
      out += text[i++];
    }
    if (text[i] !== '"') err('Unterminated string');
    i++; return { type: 'string', value: out, start: base + s, end: base + i };
  }
  function val() {
    ws(); const s = i; const c = text[i];
    if (c === '{') {
      i++; const props = []; ws();
      while (text[i] !== '}') {
        ws(); if (text[i] !== '"') err('Expected property name');
        const k = str(); ws(); if (text[i] !== ':') err('Expected ":"'); i++;
        const v = val(); props.push({ key: k.value, keyNode: k, node: v }); ws();
        if (text[i] === ',') { i++; ws(); continue; }
        if (text[i] !== '}') err('Expected "," or "}"');
      }
      i++; return { type: 'object', props, start: base + s, end: base + i, get(k) { const p = props.find((x) => x.key === k); return p ? p.node : undefined; }, keyNode(k) { const p = props.find((x) => x.key === k); return p ? p.keyNode : undefined; } };
    }
    if (c === '[') {
      i++; const items = []; ws();
      while (text[i] !== ']') { items.push(val()); ws(); if (text[i] === ',') { i++; ws(); continue; } if (text[i] !== ']') err('Expected "," or "]"'); }
      i++; return { type: 'array', items, start: base + s, end: base + i };
    }
    if (c === '"') return str();
    const m = text.slice(i).match(/^(-?\d+(\.\d+)?([eE][+-]?\d+)?|true|false|null)/);
    if (!m) err('Unexpected token');
    i += m[0].length;
    return { type: 'literal', value: JSON.parse(m[0]), start: base + s, end: base + i };
  }
  const v = val(); ws();
  return v;
}
/** Convert a positioned node to plain JS. */
function plain(n) {
  if (!n) return undefined;
  if (n.type === 'object') { const o = {}; n.props.forEach((p) => { o[p.key] = plain(p.node); }); return o; }
  if (n.type === 'array') return n.items.map(plain);
  return n.value;
}
module.exports = { parseWithPos, plain };
