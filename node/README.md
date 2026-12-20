# tamamo for Node.js

HTTP requests from JavaScript and TypeScript that look like a real browser or app on the wire: the TLS ClientHello, HTTP/2 and HTTP/3 settings, and the header order of 131 browser and app profiles. The package uses the native library and the JSON interface of the Python package, so both send the same bytes for the same profile.

```javascript
const { Session } = require('tamamo');

const s = new Session({ profile: 'chrome_160' });
try {
  const r = await s.get('https://httpbin.org/get', { params: { q: 'tamamo' } });
  console.log(r.status, r.httpVersion, await r.json());
} finally {
  await s.close();
}
```

## Install

The package is not on npm. In a checkout of the repository:

```shell
cd node
npm install
npm test
```

Then add it to a project with `npm install /path/to/tamamo/node`. The package needs Node.js 18 or later and the native library: set `TAMAMO_LIBRARY` to its path, copy it to `lib/<platform>-<arch>/`, or build it into `tamamo/` of the checkout.

## Documentation

See [tamamo for Node.js](../docs/node.md) for the library lookup, the API with examples, and the differences from the Python package.
