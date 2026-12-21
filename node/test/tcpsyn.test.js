'use strict';
// tcpSyn: the option and its refusals (tamamo _tcpSyn), the routes through a proxy, and
// the error without the driver. The driver itself is tested in Go
// (native/tcpsyn_windows_test.go); it needs TAMAMO_WINDIVERT and an elevated process.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const tamamo = require('..');

const { Session, SessionConfigurationError, InvalidRequestError } = tamamo;
const WINDOWS = process.platform === 'win32';

test('refused off Windows', { skip: WINDOWS && 'the refusal off Windows' }, () => {
  assert.throws(() => new Session({ tcpSyn: 'windows' }), (e) => e instanceof SessionConfigurationError
    && /Windows only/.test(e.message));
  assert.equal(new Session({ tcpSyn: null }).tcpSyn, null);
});

test('values', { skip: !WINDOWS && 'tcpSyn is Windows only' }, async () => {
  const cases = [
    [{ profile: 'chrome_160', tcpSyn: 'profile' }, 'windows'],
    [{ profile: 'safari_ios_26_0', tcpSyn: ' Profile ' }, 'ios'],
    [{ profile: 'okhttp4_android_13', tcpSyn: 'profile' }, 'android'],
    [{ profile: 'chrome_160', tcpSyn: 'LINUX' }, 'linux'],
    [{ profile: 'chrome_160', tcpSyn: '\tMacOS\r\n' }, 'macos'],
    [{ ja3String: '771,4865,0,29,0', tcpSyn: 'macos' }, 'macos'],
    [{ profile: 'chrome_160' }, null],
  ];
  for (const [options, want] of cases) {
    const session = new Session(options);
    assert.equal(session.tcpSyn, want, JSON.stringify(options));
    await session.close();
  }
  for (const [options, message] of [
    [{ tcpSyn: 'bsd' }, /tcpSyn must be 'profile', one of android, ios, linux, macos, windows, or null; got 'bsd'/],
    [{ tcpSyn: 1 }, /tcpSyn must be/],
    // as Go and Python read it: only space, tab, CR and LF trimmed, only A-Z lowered
    [{ tcpSyn: 'W\u0130NDOWS' }, /tcpSyn must be 'profile', one of/],
    [{ tcpSyn: '\ufeffprofile' }, /tcpSyn must be 'profile', one of/],
    [{ tcpSyn: '\x1cprofile' }, /tcpSyn must be 'profile', one of/],
    [{ tcpSyn: '\u00a0linux' }, /tcpSyn must be 'profile', one of/],
    [{ tcpSyn: 'windows', proxy: 'socks5://127.0.0.1:1080' }, /needs a direct connection/],
    [{ ja3String: '771,4865,0,29,0', tcpSyn: 'profile' }, /'profile' needs a profile/],
  ]) {
    assert.throws(() => new Session(options), (e) => e instanceof SessionConfigurationError && message.test(e.message));
  }
  const direct = new Session({ tcpSyn: 'windows', proxy: '' }); // proxy: '' = direct
  assert.equal(direct.tcpSyn, 'windows');
  // read-only: the native session keeps the SYN it was built with
  assert.throws(() => { direct.tcpSyn = 'linux'; }, TypeError);
  assert.equal(direct.tcpSyn, 'windows');
  assert.ok(!Object.keys(direct).includes('_tcpSyn'));
  await direct.close();
});

test('environment proxy', { skip: !WINDOWS && 'tcpSyn is Windows only' }, async () => {
  const saved = { ...process.env };
  try {
    for (const name of Object.keys(process.env)) if (name.toLowerCase().endsWith('_proxy')) delete process.env[name];
    process.env.HTTPS_PROXY = 'http://127.0.0.1:9';
    process.env.NO_PROXY = 'direct.test';
    const session = new Session({ tcpSyn: 'windows' });
    await assert.rejects(session.get('https://tamamo.test/'), (e) => e instanceof SessionConfigurationError
      && /needs a direct connection/.test(e.message) && /the proxy comes from HTTPS_PROXY/.test(e.message));
    // the redirect table: the hops the proxy carries are refused, direct ones are not
    const { routes } = session._redirectRoutes(null);
    assert.match(routes['http://127.0.0.1:9'].error, /needs a direct connection/);
    assert.equal(routes[''].error, undefined);
    await session.close();
  } finally {
    for (const name of Object.keys(process.env)) if (!(name in saved)) delete process.env[name];
    Object.assign(process.env, saved);
  }
});

test('without the driver', { skip: (!WINDOWS && 'tcpSyn is Windows only')
  || (process.env.TAMAMO_WINDIVERT && 'TAMAMO_WINDIVERT is set: the driver may be loaded') }, async () => {
  const session = new Session({ tcpSyn: 'windows', trustEnv: false, retries: 3, timeout: 5000 });
  await assert.rejects(session.get('http://127.0.0.1:9/'), (e) => e instanceof InvalidRequestError
    && /set TAMAMO_WINDIVERT/.test(e.message) && /docs\/tcp-syn\.md/.test(e.message));
  await session.close();
});
