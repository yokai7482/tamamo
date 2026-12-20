'use strict';
// Where the native library comes from (TAMAMO_LIBRARY, the package's copy, the checkout),
// and the two entry points (require and import).

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFile } = require('node:child_process');
const native = require('../lib/native');
const tamamo = require('..');

const NODE_DIR = path.join(__dirname, '..');
const CHECKOUT_LIBRARY = path.join(NODE_DIR, '..', 'tamamo', native.libraryFileName());

/** Runs a script in a fresh node process; resolves with { code, stdout, stderr }. */
function node(args, env = {}) {
  const childEnv = { ...process.env, ...env };
  for (const [name, value] of Object.entries(env)) if (value === undefined) delete childEnv[name];
  return new Promise((resolve) => {
    execFile(process.execPath, args, { cwd: NODE_DIR, env: childEnv, windowsHide: true, timeout: 60000 },
      (error, stdout, stderr) => resolve({ code: error ? error.code ?? 1 : 0, stdout, stderr }));
  });
}

test('file names follow the Python package', () => {
  assert.equal(native.libraryFileName('win32'), 'tamamo.dll');
  assert.equal(native.libraryFileName('darwin'), 'tamamo.dylib');
  assert.equal(native.libraryFileName('linux'), 'tamamo.so');
});

test('the search order: TAMAMO_LIBRARY, the package copy, the checkout', () => {
  const list = native.libraryCandidates({ TAMAMO_LIBRARY: 'custom/tamamo.so' }, 'linux', 'arm64');
  assert.deepEqual(list.map((c) => c.source), ['TAMAMO_LIBRARY', 'package', 'checkout']);
  assert.equal(list[0].path, path.resolve('custom/tamamo.so'));
  assert.equal(list[1].path, path.join(NODE_DIR, 'lib', 'linux-arm64', 'tamamo.so'));
  assert.equal(list[2].path, path.join(NODE_DIR, '..', 'tamamo', 'tamamo.so'));
  assert.deepEqual(native.libraryCandidates({}, 'linux', 'arm64').map((c) => c.source), ['package', 'checkout']);
  assert.deepEqual(tamamo.libraryCandidates().map((c) => c.source).slice(-2), ['package', 'checkout']);
});

test('the package copy comes before the checkout', () => {
  const dir = path.join(NODE_DIR, 'lib', 'win32-testarch');
  fs.mkdirSync(dir, { recursive: true });
  try {
    const copy = path.join(dir, 'tamamo.dll');
    fs.writeFileSync(copy, 'not really a library');
    assert.equal(native.findLibrary({}, 'win32', 'testarch'), copy);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('the checkout copy is used when nothing else is there', () => {
  if (!fs.existsSync(CHECKOUT_LIBRARY)) return;
  assert.equal(native.findLibrary({}, process.platform, 'testarch'), CHECKOUT_LIBRARY);
  assert.equal(tamamo.libraryPath(), process.env.TAMAMO_LIBRARY ? path.resolve(process.env.TAMAMO_LIBRARY) : native.findLibrary());
});

test('no library: the error lists every path tried', () => {
  assert.throws(() => native.findLibrary({}, 'linux', 'testarch'), (error) => {
    assert.ok(error instanceof tamamo.TLSClientError);
    assert.match(error.message, /native library tamamo\.so not found; tried:/);
    assert.ok(error.message.includes(`${path.join(NODE_DIR, 'lib', 'linux-testarch', 'tamamo.so')} (package)`));
    assert.ok(error.message.includes(`${path.join(NODE_DIR, '..', 'tamamo', 'tamamo.so')} (checkout)`));
    assert.match(error.message, /set TAMAMO_LIBRARY/);
    return true;
  });
});

test('TAMAMO_LIBRARY is used in a fresh process', async (t) => {
  if (!fs.existsSync(CHECKOUT_LIBRARY)) return t.skip('no library in the checkout');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tamamo-node-'));
  const copy = path.join(dir, native.libraryFileName());
  fs.copyFileSync(CHECKOUT_LIBRARY, copy);
  try {
    const script = "const t = require('.'); console.log(JSON.stringify([t.libraryPath(), require('./lib/native').debugStats().inflight]));";
    const result = await node(['-e', script], { TAMAMO_LIBRARY: copy });
    assert.equal(result.code, 0, result.stderr);
    assert.deepEqual(JSON.parse(result.stdout), [copy, 0]);
  } finally {
    // the child has exited, so Windows lets the DLL go
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('a TAMAMO_LIBRARY that is not there is an error, not a fallback', async () => {
  const missing = path.join(os.tmpdir(), 'no-such-dir', 'tamamo.dll');
  const script = "const t = require('.'); t.get('http://127.0.0.1:1/').then(() => process.exit(3), (e) => { console.log(e.name + ': ' + e.message); });";
  const result = await node(['-e', script], { TAMAMO_LIBRARY: missing });
  assert.equal(result.code, 0, result.stderr);
  assert.match(result.stdout, /TLSClientError: native library not found: TAMAMO_LIBRARY=.*no-such-dir.*is not a file/);
});

test('require() and import give the same API', async () => {
  const script = [
    "import tamamo, * as named from './index.mjs';",
    "import { createRequire } from 'node:module';",
    "const cjs = createRequire(import.meta.url)('./index.js');",
    "const missing = Object.keys(cjs).filter((k) => named[k] !== cjs[k]);",
    "console.log(JSON.stringify({ same: tamamo === cjs, missing, session: typeof named.Session, del: named.delete === cjs.delete }));",
  ].join('\n');
  const result = await node(['--input-type=module', '-e', script]);
  assert.equal(result.code, 0, result.stderr);
  assert.deepEqual(JSON.parse(result.stdout), { same: true, missing: [], session: 'function', del: true });
});

test('package.json exports both entries and the types', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(NODE_DIR, 'package.json'), 'utf8'));
  assert.equal(pkg.name, 'tamamo');
  assert.deepEqual(pkg.exports['.'], { types: './index.d.ts', import: './index.mjs', require: './index.js' });
  for (const file of ['index.js', 'index.mjs', 'index.d.ts']) assert.ok(fs.existsSync(path.join(NODE_DIR, file)), file);
  assert.deepEqual(Object.keys(pkg.dependencies), ['koffi']);
});

test('64-bit platforms only: other architectures are refused with a clear error', () => {
  assert.doesNotThrow(() => native.checkArch('x64'));
  assert.doesNotThrow(() => native.checkArch('arm64'));
  assert.throws(() => native.checkArch('ia32'), (error) => error instanceof tamamo.TLSClientError && /64-bit/.test(error.message));
  assert.deepEqual(require('../package.json').cpu, ['x64', 'arm64']);
});

test('the loaded library is pinned', () => {
  assert.equal(native.native().pinned, true);
});

test('session.proxy shows the proxy without its credentials', () => {
  const session = new tamamo.Session({ proxy: 'http://user:s3cr3t@127.0.0.1:8080' });
  try {
    assert.equal(session.proxy, 'http://127.0.0.1:8080');
    assert.ok(!JSON.stringify(session).includes('s3cr3t'));
    assert.ok(!require('node:util').inspect(session, { showHidden: false }).includes('s3cr3t'));
    assert.equal(new tamamo.Session({ proxy: 'socks5h://u:p@[::1]:1080' }).proxy, 'socks5h://[::1]:1080');
    assert.equal(new tamamo.Session({ proxy: '' }).proxy, null);
  } finally {
    session.close();
  }
});
