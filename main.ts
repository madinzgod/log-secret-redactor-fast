// Log secret redactor: mask API keys, emails and card numbers, in that
// order, leaving every other byte untouched.
//
// The three patterns name only ASCII characters, so the log is treated as
// raw bytes: non-ASCII UTF-8 bytes pass through unchanged and can never
// be part of a match. Keys and emails are found by anchoring on a rare
// byte ('k_' / '@') with Buffer.indexOf and checking only the
// neighbourhood, which is far cheaper than a regex scan that tries every
// word. Cards keep the brief's exact regex, run on a latin1 view of the
// bytes (one byte = one char, so match offsets are byte offsets).
import { readFileSync, writeFileSync, readdirSync } from 'node:fs';

const inDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';
const name = readdirSync(inDir)[0];
const buf = readFileSync(inDir + '/' + name);

// Character classes as bit flags in one table: 1 = key body
// [A-Za-z0-9_-], 2 = email local [A-Za-z0-9._%+-], 4 = email domain
// [A-Za-z0-9.-], 8 = letter [A-Za-z]. A table lookup per byte beats a
// chain of range checks in the scanning loops.
const T = new Uint8Array(256);
for (let c = 0; c < 256; c++) {
  const letter = (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
  const digit = c >= 48 && c <= 57;
  if (letter || digit || c === 95 || c === 45) T[c] |= 1;
  if (letter || digit || c === 46 || c === 95 || c === 37 || c === 43 || c === 45) T[c] |= 2;
  if (letter || digit || c === 46 || c === 45) T[c] |= 4;
  if (letter) T[c] |= 8;
}

// Pass 1: /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g -> [KEY], compacted in place.
// Every match holds 'k_' one or two bytes in; anchoring on the '_' byte
// and checking the 'k' before it is cheaper than a two-byte needle
// search. A match is shorter than the text it replaces, and bytes past
// the match end are never touched, so later anchors still see the
// original text.
let len = buf.length;
{
  let pos = 0, last = 0, w = 0;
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
    let end = u + 1;
    while (end < len && (T[buf[end]] & 1)) end++;
    if (end - u < 13) { pos = u + 1; continue; } // need 12+ after '_'
    if (start > last) { buf.copy(buf, w, last, start); w += start - last; }
    buf[w++] = 91; buf[w++] = 75; buf[w++] = 69; buf[w++] = 89; buf[w++] = 93;
    last = end; pos = end;
  }
  if (last < len) { buf.copy(buf, w, last, len); w += len - last; }
  len = w;
}

// Pass 2: /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g -> [EMAIL].
// Anchor on '@'. The local part is the maximal run of local characters
// before it (not crossing the previous match); the domain part takes the
// rightmost dot in the domain run that is followed by two letters, then
// the whole letter run after it -- exactly what the greedy regex with
// backtracking settles on. '[EMAIL]' can be one byte longer than the
// shortest match, so this pass writes to a fresh buffer with slack.
const out = Buffer.allocUnsafe(len + (len >> 3) + 64);
let outLen = 0;
{
  let pos = 0, last = 0, w = 0, bound = 0;
  while (true) {
    const at = buf.indexOf(64, pos);
    if (at < 0 || at >= len) break;
    let ls = at;
    while (ls > bound && (T[buf[ls - 1]] & 2)) ls--;
    if (ls === at) { pos = at + 1; continue; }
    let i = at + 1, lastDot = -1;
    while (i < len && (T[buf[i]] & 4)) {
      if (buf[i] === 46 && i > at + 1 && i + 2 < len &&
          (T[buf[i + 1]] & 8) && (T[buf[i + 2]] & 8)) lastDot = i;
      i++;
    }
    if (lastDot < 0) { pos = at + 1; continue; }
    let end = lastDot + 1;
    while (end < len && (T[buf[end]] & 8)) end++;
    if (ls > last) { buf.copy(out, w, last, ls); w += ls - last; }
    out[w++] = 91; out[w++] = 69; out[w++] = 77; out[w++] = 65;
    out[w++] = 73; out[w++] = 76; out[w++] = 93;
    last = end; pos = end; bound = end;
  }
  if (last < len) { buf.copy(out, w, last, len); w += len - last; }
  outLen = w;
}

// Pass 3: /\b\d{4}(?:[- ]?\d{4}){3}\b/g -> [CARD], compacted in place in
// the email pass's buffer. The latin1 view keeps offsets byte-exact.
// Spelling each \d{4} out as \d\d\d\d runs measurably faster in V8's
// regex engine than the counted repetition, for the same matches.
{
  const s = out.toString('latin1', 0, outLen);
  const re = /\b\d\d\d\d[- ]?\d\d\d\d[- ]?\d\d\d\d[- ]?\d\d\d\d\b/g;
  let last = 0, w = 0, m;
  while ((m = re.exec(s)) !== null) {
    const start = m.index, end = re.lastIndex;
    if (start > last) { out.copy(out, w, last, start); w += start - last; }
    out[w++] = 91; out[w++] = 67; out[w++] = 65; out[w++] = 82; out[w++] = 68; out[w++] = 93;
    last = end;
  }
  if (last < outLen) { out.copy(out, w, last, outLen); w += outLen - last; }
  outLen = w;
}

writeFileSync(outDir + '/' + name.slice(0, -3) + '.out', out.subarray(0, outLen));
