// Log secret redactor: mask API keys, emails and card numbers, in that
// order, leaving every other byte untouched.
//
// The three patterns name only ASCII characters, so the log is treated as
// raw bytes: non-ASCII UTF-8 bytes pass through unchanged and can never
// be part of a match. Keys and emails are found by anchoring on a rare
// byte ('_' / '@') with Buffer.indexOf and checking only the
// neighbourhood, which is far cheaper than a regex scan that tries every
// word. Cards keep the brief's exact regex, run on a binary view of
// the bytes (one byte = one char, so match offsets are byte offsets).
import { readFileSync, writeFileSync, readdirSync } from 'node:fs';

// Character classes as bit flags in one table: 1 = key body
// [A-Za-z0-9_-], 2 = email local [A-Za-z0-9._%+-], 4 = email domain
// [A-Za-z0-9.-], 8 = letter [A-Za-z]. A table lookup per byte beats a
// chain of range checks in the scanning loops.
const T = new Uint8Array(256);
for (let c = 65; c <= 90; c++) T[c] = 15;   // A-Z: key+local+domain+letter
for (let c = 97; c <= 122; c++) T[c] = 15;  // a-z
for (let c = 48; c <= 57; c++) T[c] = 7;    // 0-9: key+local+domain
T[95] = 3;  // '_' key+local
T[45] = 7;  // '-' key+local+domain
T[46] = 6;  // '.' local+domain
T[37] = 2;  // '%' local
T[43] = 2;  // '+' local

function redact(buf) {
  const len = buf.length, t = T;
  // Pass 1+2, merged. First find every key match span
  // /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g without copying: every match holds
  // 'k_' one or two bytes in, so anchor on the '_' byte and check the
  // 'k' before it. Then email-scan the original bytes for
  // /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g with each key span
  // acting as the [KEY] token it becomes in the brief's order: it bounds
  // the local part on the left (the ']' is no local character) and caps
  // the domain run on the right (the '[' is no domain character). An
  // email match can therefore never cross a key span, and both
  // replacements are emitted in a single copy pass. '[EMAIL]' can be one
  // byte longer than the shortest match, so the output buffer starts
  // with a sixteenth of slack (allocating the full worst case costs
  // measurable page touches) and grows only if a log of nothing but
  // shortest emails ever fills it.
  const ks = []; // key spans interleaved: start, end, start, end, ...
  let pos = 0;
  while (true) {
    const u = buf.indexOf(95, pos); // '_'
    if (u < 0 || u >= len) break;
    const a = u - 1;
    if (a < 0 || buf[a] !== 107) { pos = u + 1; continue; } // need 'k_'
    let start = -1;
    const p = a > 0 ? buf[a - 1] : 0;
    if (p === 115 || p === 112) start = a - 1;            // sk_ / pk_
    else if (p === 102 && a > 1 && buf[a - 2] === 109) start = a - 2; // mfk_
    if (start < 0) { pos = u + 1; continue; }
    // Need 12+ key characters after '_': check the first twelve
    // outright, then scan the rest of the run.
    let end = u + 13;
    if (end > len ||
        !(t[buf[u + 1]] & 1) || !(t[buf[u + 2]] & 1) ||
        !(t[buf[u + 3]] & 1) || !(t[buf[u + 4]] & 1) ||
        !(t[buf[u + 5]] & 1) || !(t[buf[u + 6]] & 1) ||
        !(t[buf[u + 7]] & 1) || !(t[buf[u + 8]] & 1) ||
        !(t[buf[u + 9]] & 1) || !(t[buf[u + 10]] & 1) ||
        !(t[buf[u + 11]] & 1) || !(t[buf[u + 12]] & 1)) {
      pos = u + 1; continue;
    }
    while (end < len && (t[buf[end]] & 1)) end++;
    ks.push(start, end);
    pos = end;
  }
  let out = Buffer.allocUnsafe(len + (len >> 4) + 64);
  let last = 0, w = 0, ki = 0, kb = 0, boundKey = 0, bound = 0;
  // Grow the output buffer if the next segment plus token would fill it.
  const ensure = (need) => {
    if (w + need > out.length) {
      const bigger = Buffer.allocUnsafe(out.length * 2 + need + 64);
      out.copy(bigger, 0, 0, w);
      out = bigger;
    }
  };
  pos = 0;
  while (true) {
    const at = buf.indexOf(64, pos); // '@'
    if (at < 0 || at >= len) break;
    while (kb < ks.length && ks[kb + 1] <= at) { boundKey = ks[kb + 1]; kb += 2; }
    const cap = kb < ks.length ? ks[kb] : len;
    let ls = at;
    const lo = bound > boundKey ? bound : boundKey;
    while (ls > lo && (t[buf[ls - 1]] & 2)) ls--;
    if (ls === at) { pos = at + 1; continue; }
    // Domain: the rightmost dot in the domain run that is followed by
    // two letters, then the whole letter run after it -- exactly what
    // the greedy regex with backtracking settles on.
    let i = at + 1, lastDot = -1;
    while (i < cap && (t[buf[i]] & 4)) {
      if (buf[i] === 46 && i > at + 1 && i + 2 < cap &&
          (t[buf[i + 1]] & 8) && (t[buf[i + 2]] & 8)) lastDot = i;
      i++;
    }
    if (lastDot < 0) { pos = at + 1; continue; }
    let end = lastDot + 1;
    while (end < cap && (t[buf[end]] & 8)) end++;
    while (ki < ks.length && ks[ki] < ls) {
      ensure(ks[ki] - last + 5);
      if (ks[ki] > last) { buf.copy(out, w, last, ks[ki]); w += ks[ki] - last; }
      out[w++] = 91; out[w++] = 75; out[w++] = 69; out[w++] = 89; out[w++] = 93;
      last = ks[ki + 1]; ki += 2;
    }
    ensure(ls - last + 7);
    if (ls > last) { buf.copy(out, w, last, ls); w += ls - last; }
    out[w++] = 91; out[w++] = 69; out[w++] = 77; out[w++] = 65;
    out[w++] = 73; out[w++] = 76; out[w++] = 93;
    last = end; pos = end; bound = end;
  }
  while (ki < ks.length) {
    ensure(ks[ki] - last + 5);
    if (ks[ki] > last) { buf.copy(out, w, last, ks[ki]); w += ks[ki] - last; }
    out[w++] = 91; out[w++] = 75; out[w++] = 69; out[w++] = 89; out[w++] = 93;
    last = ks[ki + 1]; ki += 2;
  }
  ensure(len - last);
  if (len > last) { buf.copy(out, w, last, len); w += len - last; }

  // Pass 3: /\b\d{4}(?:[- ]?\d{4}){3}\b/g -> [CARD], compacted in place
  // in the merged pass's buffer. The binary view keeps offsets
  // byte-exact. Spelling each \d{4} out as [0-9][0-9][0-9][0-9] runs
  // measurably faster in V8's regex engine than the counted repetition,
  // for the same matches.
  const s = out.toString('binary', 0, w);
  const re = /\b[0-9][0-9][0-9][0-9][- ]?[0-9][0-9][0-9][0-9][- ]?[0-9][0-9][0-9][0-9][- ]?[0-9][0-9][0-9][0-9]\b/g;
  last = 0;
  let cw = 0, m;
  while ((m = re.exec(s)) !== null) {
    const start = m.index, end = re.lastIndex;
    if (start > last) { out.copy(out, cw, last, start); cw += start - last; }
    out[cw++] = 91; out[cw++] = 67; out[cw++] = 65; out[cw++] = 82; out[cw++] = 68; out[cw++] = 93;
    last = end;
  }
  if (last < w) { out.copy(out, cw, last, w); cw += w - last; }
  return out.subarray(0, cw);
}

const env = process.env;
const inDir = env.MAKEFUN_INPUT_DIR || '/input';
const outDir = env.MAKEFUN_OUTPUT_DIR || '/output';
const name = readdirSync(inDir)[0];
writeFileSync(outDir + '/' + name.slice(0, -3) + '.out',
  redact(readFileSync(inDir + '/' + name)));
