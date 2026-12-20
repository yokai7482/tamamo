'use strict';
// Parity of lib/multipart.js with tamamo/multipart.py: byte-identical bodies for the same
// input and boundary.

const test = require('node:test');
const assert = require('node:assert');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const {
  encodeMultipart, encodeMultipartAsync, resolveFiles, chooseBoundary, FieldError, isForm, guessMimetype,
} = require('../lib/multipart');

const ROOT = path.resolve(__dirname, '..', '..');

function python(script, input = null) {
  const result = spawnSync('python', ['-c', script], {
    cwd: ROOT, input: input === null ? '' : JSON.stringify(input), encoding: 'utf8', maxBuffer: 64 << 20,
    env: { ...process.env, PYTHONIOENCODING: 'utf-8' },
  });
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error(`python failed: ${result.stderr}`);
  return JSON.parse(result.stdout);
}

const probe = spawnSync('python', ['-c', 'import tamamo.multipart'], { cwd: ROOT, encoding: 'utf8' });
const SKIP = probe.error || probe.status !== 0
  ? `python with tamamo is not available: ${probe.error ? probe.error.message : probe.stderr.trim().split('\n').pop()}`
  : false;

// JSON carries the inputs: {"$b": base64} is bytes; {"$pairs": [...]} a list of pairs;
// {"$file": [name, base64]} a file object with a name (an object with read() in JS)
const PRELUDE = `
import json, sys, base64, io
from tamamo.multipart import encode_multipart, FieldError
inp = json.loads(sys.stdin.buffer.read().decode("utf-8") or "null")
def out(value): sys.stdout.buffer.write(json.dumps(value, ensure_ascii=True).encode())
class Named(io.BytesIO):
    def __init__(self, name, data):
        super().__init__(data)
        self.name = name
def dec(v):
    if isinstance(v, dict):
        if "$b" in v: return base64.b64decode(v["$b"])
        if "$pairs" in v: return [tuple(dec(x) for x in p) for p in v["$pairs"]]
        if "$file" in v: return Named(dec(v["$file"][0]), base64.b64decode(v["$file"][1]))
        return {k: dec(x) for k, x in v.items()}
    if isinstance(v, list): return [dec(x) for x in v]
    return v
res = []
for case in inp:
    try:
        body, ctype = encode_multipart(dec(case["data"]), dec(case["files"]), case["boundary"])
        res.append([base64.b64encode(body).decode(), ctype])
    except FieldError as exc: res.append({"error": "FieldError", "argument": exc.argument})
    except (TypeError, ValueError) as exc: res.append({"error": type(exc).__name__})
out(res)
`;

const b = (text) => ({ $b: Buffer.from(text, 'latin1').toString('base64') });

function dec(v) {
  if (Array.isArray(v)) return v.map(dec);
  if (v && typeof v === 'object') {
    if ('$b' in v) return Buffer.from(v.$b, 'base64');
    if ('$pairs' in v) return v.$pairs.map((p) => p.map(dec));
    if ('$file' in v) {
      const [name, data] = v.$file;
      return { name: dec(name), read: () => Buffer.from(data, 'base64') };
    }
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, dec(x)]));
  }
  return v;
}

const CASES = [
  { data: { a: '1', b: 'two' }, files: { f: b('raw bytes') } },
  { data: { $pairs: [['x', 'a'], ['x', 'b'], ['y', ['l1', null, 'l3']], ['z', 5], ['f', 1.5], ['t', true], ['n', null]] },
    files: { $pairs: [['up', ['a.txt', 'text \u00e9']], ['up', ['b.png', b('\x89PNG'), 'image/x-custom']]] } },
  { data: { 'na"me\r\n': 'v' }, files: { 'fi"le': ['we"ird\nname.json', '{}', null, { 'X-Extra': 'yes', 'Content-Type': 'over/ride' }] } },
  { data: null, files: { a: [null, 'no filename'], b: [null, 'typed', 'text/x-typed'], c: ['', 'empty name'] } },
  { data: { bytes: b('\x00\xff') }, files: { none: [null, null], skipped: null, num: 42 } },
  { data: {}, files: { u: ['ünï.tar.gz', b('gz')], v: ['photo.JPG', 'j'], w: ['noext', 'n'], x: ['.hidden', 'h'] } },
  { data: {}, files: { y: ['a.svgz', 's'], z: ['dir.d/file', 'd'], q: ['C:\\path\\to\\doc.pdf', 'p'], r: ['x.tgz', 't'] } },
  { data: {}, files: { obj: { $file: ['C:\\tmp\\report.csv', Buffer.from('1,2').toString('base64')] },
    std: { $file: ['<stdin>', Buffer.from('in').toString('base64')] }, nm: { $file: [b('bytes-name.txt'), ''] } } },
  { data: { list: ['a', b('b')], tuple: { $pairs: [] } }, files: { $pairs: [[b('bname'), [b('fn.txt'), 'c']]] } },
  { data: { ok: 'x' }, files: { bad: ['a', 'b', 'c', 'd', 'e'] } },
  { data: { ok: 'x' }, files: { bad: ['a', 1.5] } },
  { data: { [`lone\ud800`]: 'x' }, files: { f: 'x' } },
  { data: { f: 'lone\ud800' }, files: { f: 'x' } },
  { data: {}, files: { f: [b('\xff.txt'), 'x'] } },
  { data: { $pairs: [[b('\xff'), 'x']] }, files: { f: 'x' } },
  { data: {}, files: { f: ['data:image/gif;base64,R0', 'x'], g: ['http://h/a.txt;p?q#f', 'y'] } },
];

test('bodies are byte-identical to Python for the same boundary', { skip: SKIP }, () => {
  const cases = CASES.map((c, i) => ({ ...c, boundary: `----WebKitFormBoundaryTEST${String(i).padStart(4, '0')}` }));
  const expected = python(PRELUDE, cases);
  cases.forEach((c, i) => {
    let actual;
    try {
      const [body, type] = encodeMultipart(dec(c.data), dec(c.files), c.boundary);
      actual = [body.toString('base64'), type];
    } catch (error) {
      if (error instanceof FieldError) actual = { error: 'FieldError', argument: error.argument };
      else if (error instanceof RangeError) actual = { error: 'ValueError' };
      else if (error instanceof TypeError) actual = { error: 'TypeError' };
      else throw error;
    }
    if (Array.isArray(actual) && Array.isArray(expected[i])) {
      assert.strictEqual(Buffer.from(actual[0], 'base64').toString('latin1'),
        Buffer.from(expected[i][0], 'base64').toString('latin1'), `case ${i}`);
    }
    assert.deepStrictEqual(actual, expected[i], `case ${i}`);
  });
});

test('mimetypes of filenames as Python guesses them', { skip: SKIP }, () => {
  // types that the Windows registry overrides in Python (.zip, .gz) are left out
  const names = ['a.txt', 'A.TXT', 'a.png', 'a.json', 'a.tar.gz', 'a.tar.Z', 'a.tgz', 'a.svgz', 'a.unknownext', 'noext',
    '.hidden', '..double', 'a.', 'dir.d/file', 'dir.d\\file', 'C:x.pdf', 'a.html', 'a.js', 'a.mp4', 'a.woff2',
    'http://h/x.css', 'data:text/csv,1', 'data:,x', 'data:a=b,x', 'ab:c.png', '\\\\server\\share\\x.md'];
  const expected = python(`
import json, sys, mimetypes
from tamamo.multipart import _guessMimetype
names = json.loads(sys.stdin.read())
sys.stdout.write(json.dumps([_guessMimetype(n) for n in names]))`, names);
  names.forEach((n, i) => assert.strictEqual(guessMimetype(n), expected[i], n));
});

test('JS shapes: objects, Blob, File, streams (async)', async () => {
  const boundary = 'BOUNDARY';
  const [reference] = encodeMultipart({ a: '1' }, [['f', ['r.txt', 'hello', 'text/x']], ['g', ['g.bin', Buffer.from([1, 2])]]], boundary);
  const viaObject = encodeMultipart({ a: '1' }, [['f', { filename: 'r.txt', content: 'hello', contentType: 'text/x' }],
    ['g', { filename: 'g.bin', content: new Uint8Array([1, 2]) }]], boundary);
  assert.deepStrictEqual(viaObject.body, reference);
  assert.strictEqual(viaObject.contentType, 'multipart/form-data; boundary=BOUNDARY');
  const blob = new Blob(['hello']);
  const file = new File([Uint8Array.from([1, 2])], 'g.bin', { type: 'image/png' });
  assert.throws(() => encodeMultipart(null, { f: blob }, boundary), FieldError);
  const stream = new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode('hel')); c.enqueue(new TextEncoder().encode('lo')); c.close(); } });
  const viaAsync = await encodeMultipartAsync(new Map([['a', '1']]), [['f', ['r.txt', stream, 'text/x']], ['g', file]], boundary);
  assert.deepStrictEqual(viaAsync.body, reference);
  const resolved = await resolveFiles({ f: { content: blob, contentType: 'text/x' } });
  assert.deepStrictEqual(resolved[0][1].filename, 'f');
  assert.ok(Buffer.isBuffer(resolved[0][1].content));
  assert.match(chooseBoundary(), /^----WebKitFormBoundary[0-9a-f]{12}4[0-9a-f]{3}$/);
  assert.ok(isForm({}) && isForm([]) && isForm(new Map()) && !isForm('a=b') && !isForm(Buffer.from('x')));
  const error = (() => { try { encodeMultipart(new Map([[{}, 'v']]), { f: 'x' }); } catch (e) { return e; } return null; })();
  assert.ok(error instanceof FieldError && error instanceof TypeError);
  assert.strictEqual(error.argument, 'data');
});
