'use strict';
// Port of tamamo/multipart.py: multipart/form-data, laid out as requests and urllib3 lay it
// out: fields first, then files, CRLF-terminated parts, CR / LF / quote in names
// percent-escaped, a Chrome-style boundary. The bytes equal Python's for the same input and
// boundary.
//
// JS shapes of Python's inputs: data and files are a plain object, a Map or an array of
// [name, value] pairs. A file is a Buffer / Uint8Array / string, an object with read()
// (a Python file object), a [filename, content, contentType, headers] array (the tuple,
// 2 to 4 items), or { filename, content, contentType, headers } (filename undefined: the
// field name; null: no filename, as the tuple's None). Blob / File / streams are read by
// resolveFiles() (encodeMultipartAsync does it); a File's name is its filename, and the
// content type is guessed from the filename as for any file (Blob.type is not used).

const crypto = require('node:crypto');
const nodePath = require('node:path');
const { py } = require('./proxies');

const { repr, pyStr, typeName, isPlainObject, truthy } = py;

/** Python's UnicodeError (a ValueError): text that UTF-8 cannot carry. */
class UnicodeError extends RangeError {}

/**
 * A field of data or a file that cannot be encoded, with its name in the message:
 * argument is 'data' or 'files', so that the caller can say which one.
 */
class FieldError extends TypeError {
  constructor(message, argument) {
    super(message);
    this.name = 'FieldError';
    this.argument = argument;
  }
}

/** Chrome-style boundary: ----WebKitFormBoundary + 16 hex characters (of a UUID 4). */
function chooseBoundary() {
  return `----WebKitFormBoundary${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
}

// mimetypes' built-in table of Python 3.14 (strict types). On Windows Python also reads the
// registry, which can change some types (.zip is application/x-zip-compressed there): not here.
const TYPES = {
  'text/javascript': '.js .mjs',
  'application/epub+zip': '.epub',
  'application/gzip': '.gz',
  'application/json': '.json',
  'application/manifest+json': '.webmanifest',
  'application/msword': '.doc .dot .wiz',
  'application/n-quads': '.nq',
  'application/n-triples': '.nt',
  'application/octet-stream': '.bin .a .dll .exe .o .obj .so',
  'application/oda': '.oda',
  'application/ogg': '.ogx',
  'application/pdf': '.pdf',
  'application/pkcs7-mime': '.p7c',
  'application/postscript': '.ps .ai .eps',
  'application/trig': '.trig',
  'application/vnd.apple.mpegurl': '.m3u .m3u8',
  'application/vnd.ms-excel': '.xls .xlb',
  'application/vnd.ms-fontobject': '.eot',
  'application/vnd.ms-powerpoint': '.ppt .pot .ppa .pps .pwz',
  'application/vnd.oasis.opendocument.graphics': '.odg',
  'application/vnd.oasis.opendocument.presentation': '.odp',
  'application/vnd.oasis.opendocument.spreadsheet': '.ods',
  'application/vnd.oasis.opendocument.text': '.odt',
  'application/vnd.openxmlformats-officedocument.presentationml.presentation': '.pptx',
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet': '.xlsx',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document': '.docx',
  'application/vnd.rar': '.rar',
  'application/wasm': '.wasm',
  'application/x-7z-compressed': '.7z',
  'application/x-bcpio': '.bcpio',
  'application/x-cpio': '.cpio',
  'application/x-csh': '.csh',
  'application/x-debian-package': '.deb',
  'application/x-dvi': '.dvi',
  'application/x-gtar': '.gtar',
  'application/x-hdf': '.hdf',
  'application/x-hdf5': '.h5',
  'application/x-latex': '.latex',
  'application/x-mif': '.mif',
  'application/x-netcdf': '.cdf .nc',
  'application/x-pkcs12': '.p12 .pfx',
  'application/x-httpd-php': '.php',
  'application/x-pn-realaudio': '.ram',
  'application/x-python-code': '.pyc .pyo',
  'application/x-rpm': '.rpm',
  'application/x-sh': '.sh',
  'application/x-shar': '.shar',
  'application/x-shockwave-flash': '.swf',
  'application/x-sv4cpio': '.sv4cpio',
  'application/x-sv4crc': '.sv4crc',
  'application/x-tar': '.tar',
  'application/x-tcl': '.tcl',
  'application/x-tex': '.tex',
  'application/x-texinfo': '.texi .texinfo',
  'application/x-troff': '.roff .t .tr',
  'application/x-troff-man': '.man',
  'application/x-troff-me': '.me',
  'application/x-troff-ms': '.ms',
  'application/x-ustar': '.ustar',
  'application/x-wais-source': '.src',
  'application/xml': '.xsl .rdf .wsdl .xpdl',
  'application/yaml': '.yaml .yml',
  'application/zip': '.zip',
  'audio/3gpp': '.3gp .3gpp',
  'audio/3gpp2': '.3g2 .3gpp2',
  'audio/aac': '.aac .adts .loas .ass',
  'audio/basic': '.au .snd',
  'audio/flac': '.flac',
  'audio/matroska': '.mka',
  'audio/mp4': '.m4a',
  'audio/mpeg': '.mp3 .mp2',
  'audio/ogg': '.ogg',
  'audio/opus': '.opus',
  'audio/x-aiff': '.aif .aifc .aiff',
  'audio/x-pn-realaudio': '.ra',
  'audio/vnd.wave': '.wav',
  'font/otf': '.otf',
  'font/ttf': '.ttf',
  'audio/webm': '.weba',
  'font/woff': '.woff',
  'font/woff2': '.woff2',
  'image/avif': '.avif',
  'image/bmp': '.bmp',
  'image/emf': '.emf',
  'image/fits': '.fits',
  'image/g3fax': '.g3',
  'image/gif': '.gif',
  'image/ief': '.ief',
  'image/jp2': '.jp2',
  'image/jpeg': '.jpg .jpe .jpeg',
  'image/jpm': '.jpm',
  'image/jpx': '.jpx',
  'image/heic': '.heic',
  'image/heif': '.heif',
  'image/png': '.png',
  'image/svg+xml': '.svg',
  'image/t38': '.t38',
  'image/tiff': '.tiff .tif',
  'image/tiff-fx': '.tfx',
  'image/vnd.microsoft.icon': '.ico',
  'image/webp': '.webp',
  'image/wmf': '.wmf',
  'image/x-cmu-raster': '.ras',
  'image/x-portable-anymap': '.pnm',
  'image/x-portable-bitmap': '.pbm',
  'image/x-portable-graymap': '.pgm',
  'image/x-portable-pixmap': '.ppm',
  'image/x-rgb': '.rgb',
  'image/x-xbitmap': '.xbm',
  'image/x-xpixmap': '.xpm',
  'image/x-xwindowdump': '.xwd',
  'message/rfc822': '.eml .mht .mhtml .nws',
  'model/gltf+json': '.gltf',
  'model/gltf-binary': '.glb',
  'model/stl': '.stl',
  'text/css': '.css',
  'text/csv': '.csv',
  'text/html': '.html .htm',
  'text/markdown': '.md .markdown',
  'text/n3': '.n3',
  'text/plain': '.txt .bat .c .h .ksh .pl .srt',
  'text/richtext': '.rtx',
  'text/rtf': '.rtf',
  'text/tab-separated-values': '.tsv',
  'text/vtt': '.vtt',
  'text/x-python': '.py',
  'text/x-rst': '.rst',
  'text/x-setext': '.etx',
  'text/x-sgml': '.sgm .sgml',
  'text/x-vcard': '.vcf',
  'text/xml': '.xml',
  'video/matroska': '.mkv',
  'video/matroska-3d': '.mk3d',
  'video/mp4': '.mp4',
  'video/mpeg': '.mpeg .m1v .mpa .mpe .mpg',
  'video/ogg': '.ogv',
  'video/quicktime': '.mov .qt',
  'video/webm': '.webm',
  'video/vnd.avi': '.avi',
  'video/x-m4v': '.m4v',
  'video/x-ms-wmv': '.wmv',
  'video/x-sgi-movie': '.movie',
};
const TYPES_MAP = new Map();
for (const [type, exts] of Object.entries(TYPES)) for (const ext of exts.split(' ')) TYPES_MAP.set(ext, type);
const SUFFIX_MAP = new Map([['.svgz', '.svg.gz'], ['.tgz', '.tar.gz'], ['.taz', '.tar.gz'], ['.tz', '.tar.gz'],
  ['.tbz2', '.tar.bz2'], ['.txz', '.tar.xz']]);
const ENCODINGS = new Set(['.gz', '.Z', '.bz2', '.xz', '.br']);
const USES_PARAMS = new Set(['', 'ftp', 'hdl', 'prospero', 'http', 'imap', 'https', 'shttp', 'rtsp', 'rtsps', 'rtspu',
  'sip', 'sips', 'mms', 'sftp', 'tel']);

/** genericpath._splitext. */
function splitext(p, seps) {
  let sepIndex = Math.max(...seps.map((s) => p.lastIndexOf(s)));
  const dotIndex = p.lastIndexOf('.');
  if (dotIndex > sepIndex) {
    for (sepIndex += 1; sepIndex < dotIndex; sepIndex++) {
      if (p[sepIndex] !== '.') return [p.slice(0, dotIndex), p.slice(dotIndex)];
    }
  }
  return [p, ''];
}

/** ntpath.splitdrive: "C:" or a UNC share ("\\server\share"). */
function splitdriveWindows(p) {
  const norm = p.replace(/\//g, '\\');
  if (norm.startsWith('\\\\')) {
    const start = norm.startsWith('\\\\?\\UNC\\') ? 8 : 2;
    const share = norm.indexOf('\\', start);
    if (share < 0) return [p, ''];
    const end = norm.indexOf('\\', share + 1);
    return end < 0 ? [p, ''] : [p.slice(0, end), p.slice(end)];
  }
  if (p.length >= 2 && p[1] === ':') return [p.slice(0, 2), p.slice(2)];
  return ['', p];
}

/** mimetypes.guess_type(filename)[0] (built-in table), or application/octet-stream. */
function guessMimetype(filename) {
  if (!filename) return 'application/octet-stream';
  let path = filename;
  let seps = ['/'];
  const scheme = /^([A-Za-z][A-Za-z0-9+.-]*):/.exec(filename);
  if (scheme && scheme[1].length > 1) { // a URL: urlparse(url).path, read with posixpath
    const name = scheme[1].toLowerCase();
    let rest = filename.slice(scheme[0].length);
    if (name === 'data') {
      const comma = rest.indexOf(',');
      if (comma < 0) return 'application/octet-stream';
      const semi = rest.slice(0, comma).indexOf(';');
      let type = semi >= 0 ? rest.slice(0, semi) : rest.slice(0, comma);
      if (type.includes('=') || !type.includes('/')) type = 'text/plain';
      return type || 'application/octet-stream';
    }
    if (rest.startsWith('//')) {
      const end = rest.slice(2).search(/[/?#]/);
      rest = end < 0 ? '' : rest.slice(2 + end);
    }
    rest = rest.split('#')[0].split('?')[0];
    if (USES_PARAMS.has(name) && rest.includes(';')) {
      const i = rest.includes('/') ? rest.indexOf(';', rest.lastIndexOf('/')) : rest.indexOf(';');
      if (i >= 0) rest = rest.slice(0, i);
    }
    path = rest;
  } else if (process.platform === 'win32') { // os.path is ntpath
    path = splitdriveWindows(filename)[1];
    seps = ['\\', '/'];
  }
  let [base, ext] = splitext(path, seps);
  while (SUFFIX_MAP.has(ext.toLowerCase())) [base, ext] = splitext(base + SUFFIX_MAP.get(ext.toLowerCase()), seps);
  if (ENCODINGS.has(ext)) [base, ext] = splitext(base, seps); // encodings are case sensitive
  return TYPES_MAP.get(ext.toLowerCase()) || 'application/octet-stream';
}

function quotePartValue(key, value) {
  // percent-escape ", CR and LF exactly like requests/urllib3 and browsers do
  return `${key}="${value.replace(/[\n\r"]/g, (c) => ({ '\n': '%0A', '\r': '%0D', '"': '%22' })[c])}"`;
}

/** str.encode() (UTF-8, strict: a lone surrogate is a UnicodeError). */
function encodeText(text) {
  const lone = /[\ud800-\udfff]/u.exec(text);
  if (lone) {
    const position = Array.from(text.slice(0, lone.index)).length;
    throw new UnicodeError(`'utf-8' codec can't encode character '\\u${lone[0].charCodeAt(0).toString(16)}' in `
      + `position ${position}: surrogates not allowed`);
  }
  return Buffer.from(text, 'utf8');
}

function asBytes(value) {
  if (value instanceof ArrayBuffer) return Buffer.from(value);
  if (ArrayBuffer.isView(value)) return Buffer.from(value.buffer, value.byteOffset, value.byteLength);
  return null;
}

/** A name or filename as text: bytes in UTF-8, a number as its text. */
function text(what, value) {
  if (typeof value === 'string') return value;
  const bytes = asBytes(value);
  if (bytes !== null) {
    try { return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes); } catch {
      throw new TypeError(`the ${what} is not UTF-8: 'utf-8' codec can't decode ${repr(bytes)}`);
    }
  }
  if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') return pyStr(value);
  throw new TypeError(`the ${what} must be a str, bytes, or a number; got ${typeName(value)}`);
}

function isBlob(value) {
  return typeof Blob !== 'undefined' && value instanceof Blob;
}

function content(value) {
  // as urllib3: an integer (a bool too) is its text
  if (typeof value === 'boolean' || typeof value === 'bigint' || (typeof value === 'number' && Number.isInteger(value))) {
    value = pyStr(value);
  }
  if (typeof value === 'string') return encodeText(value);
  const bytes = asBytes(value);
  if (bytes !== null) return bytes;
  if (isBlob(value) || isStream(value)) {
    throw new TypeError(`a ${typeName(value)} is read asynchronously: use encodeMultipartAsync (or resolveFiles first)`);
  }
  throw new TypeError(`the content of a file must be bytes, a str, or a file object; got ${typeName(value)}`);
}

/**
 * As requests (guess_filename): the basename of the name of an open file (a File's name),
 * but not one that starts with "<" or ends with ">", such as "<stdin>".
 */
function guessFilename(fileobj) {
  if (fileobj === null || typeof fileobj !== 'object') return null;
  const { name } = fileobj;
  if (typeof name === 'string' && name && !(name.startsWith('<') || name.endsWith('>'))) return nodePath.basename(name);
  const bytes = asBytes(name);
  if (bytes !== null && bytes.length && bytes[0] !== 0x3c && bytes[bytes.length - 1] !== 0x3e) {
    return Buffer.from(nodePath.basename(bytes.toString('latin1')), 'latin1');
  }
  return null;
}

/** The [name, value] pairs of a plain object, a Map or an iterable of pairs. */
function entries(value) {
  if (value === null || value === undefined) return [];
  if (value instanceof Map) return [...value];
  if (isPlainObject(value)) return Object.entries(value);
  if (typeof value === 'string' || typeof value[Symbol.iterator] !== 'function') {
    throw new TypeError(`'${typeName(value)}' object is not iterable`);
  }
  return [...value].map((pair) => {
    if (pair === null || pair === undefined || typeof pair[Symbol.iterator] !== 'function') {
      throw new TypeError(`cannot unpack non-iterable ${typeName(pair)} object`);
    }
    const items = typeof pair === 'string' ? Array.from(pair) : [...pair];
    if (items.length !== 2) {
      throw new RangeError(items.length < 2 ? `not enough values to unpack (expected 2, got ${items.length})`
        : 'too many values to unpack (expected 2)');
    }
    return items;
  });
}

/** A form for data= with files=: a plain object or Map (Python's mapping) or an array. */
function isForm(value) {
  return value instanceof Map || isPlainObject(value) || Array.isArray(value);
}

function fieldItems(value) {
  if (Array.isArray(value)) return value;
  if (typeof value === 'string' || asBytes(value) !== null) return [value];
  if (value instanceof Map) return [...value.keys()]; // a dict iterates its keys
  if (isPlainObject(value)) return Object.keys(value);
  if (value !== null && value !== undefined && typeof value[Symbol.iterator] === 'function') return [...value];
  return [value];
}

function headerEntries(headers) {
  if (headers instanceof Map) return [...headers];
  if (isPlainObject(headers)) return Object.entries(headers);
  return entries(headers);
}

/** The tuple (filename, content, contentType, headers) of a file spec, or null for a bare file. */
function specTuple(spec, fieldName) {
  if (Array.isArray(spec)) {
    if (spec.length < 2 || spec.length > 4) {
      throw new RangeError(`file spec must be (filename, content[, content type[, headers]]), got ${spec.length} items`);
    }
    return [spec[0] ?? null, spec[1], spec[2] ?? null, spec[3] ?? null];
  }
  if (isPlainObject(spec) && 'content' in spec) {
    const filename = spec.filename === undefined ? guessFilename(spec.content) || fieldName : spec.filename;
    return [filename, spec.content, spec.contentType ?? null, spec.headers ?? null];
  }
  return null;
}

/**
 * multipart/form-data of data (fields) and files, as requests + urllib3 encode it. Returns
 * [body Buffer, content type] (also as .body and .contentType). A field or a file that
 * cannot be encoded throws FieldError.
 */
function encodeMultipart(data, files, boundary = null) {
  boundary = boundary || chooseBoundary();
  const parts = [];

  const part = (name, filename, body, contentType = null, extraHeaders = null) => {
    const bytes = content(body);
    let disposition = `form-data; ${quotePartValue('name', name)}`;
    if (filename !== null) disposition += `; ${quotePartValue('filename', filename)}`;
    const headers = new Map([['Content-Disposition', disposition]]);
    if (filename !== null) headers.set('Content-Type', contentType !== null ? contentType : guessMimetype(filename));
    else if (contentType !== null) headers.set('Content-Type', contentType);
    if (truthy(extraHeaders)) for (const [key, value] of headerEntries(extraHeaders)) headers.set(key, value);
    const head = `--${boundary}\r\n${[...headers].map(([key, value]) => `${pyStr(key)}: ${pyStr(value)}\r\n`).join('')}\r\n`;
    parts.push(encodeText(head), bytes, Buffer.from('\r\n'));
  };

  // fields: scalar / list values, null items skipped, bytes sent raw
  for (const [name, value] of entries(data)) {
    for (const item of fieldItems(value)) {
      if (item === null || item === undefined) continue;
      try { part(text('name', name), null, asBytes(item) !== null ? item : pyStr(item)); } catch (error) {
        if (error instanceof TypeError || error instanceof UnicodeError) {
          throw new FieldError(`the field ${repr(name)}: ${error.message}`, 'data');
        }
        throw error;
      }
    }
  }

  // files: bare files / bytes / str or (filename, content[, content type[, headers]])
  for (const [name, spec] of entries(files)) {
    try { filePart(part, name, spec); } catch (error) {
      if (error instanceof TypeError || error instanceof RangeError) {
        throw new FieldError(`the file ${repr(name)}: ${error.message}`, 'files');
      }
      throw error;
    }
  }

  parts.push(Buffer.from(`--${boundary}--\r\n`, 'utf8'));
  const result = [Buffer.concat(parts), `multipart/form-data; boundary=${boundary}`];
  result.body = result[0];
  result.contentType = result[1];
  return result;
}

function filePart(part, name, spec) {
  const fieldName = text('name', name); // before it is the filename too: an error names it
  const tuple = specTuple(spec, fieldName);
  let filename;
  let body;
  let contentType = null;
  let extraHeaders = null;
  if (tuple) [filename, body, contentType, extraHeaders] = tuple;
  else {
    body = spec;
    filename = guessFilename(spec) || fieldName;
  }
  if (body === null || body === undefined) return;
  if (typeof body === 'object' && typeof body.read === 'function' && !isStream(body)) body = body.read();
  if (filename !== null) filename = text(`filename ${repr(filename)}`, filename);
  if (filename !== null && contentType === null) contentType = guessMimetype(filename);
  part(fieldName, filename, body, contentType, extraHeaders);
}

function isStream(value) {
  if (value === null || typeof value !== 'object') return false;
  return typeof value.getReader === 'function' || typeof value[Symbol.asyncIterator] === 'function';
}

async function readAll(value) {
  if (isBlob(value)) return Buffer.from(await value.arrayBuffer());
  const chunks = [];
  if (typeof value.getReader === 'function') {
    const reader = value.getReader();
    for (;;) {
      const { done, value: chunk } = await reader.read();
      if (done) break;
      chunks.push(chunk);
    }
  } else for await (const chunk of value) chunks.push(chunk);
  if (chunks.length && chunks.every((c) => typeof c === 'string')) return chunks.join('');
  return Buffer.concat(chunks.map((c) => (typeof c === 'string' ? Buffer.from(c, 'utf8') : asBytes(c) || Buffer.from(c))));
}

const needsRead = (value) => isBlob(value) || isStream(value);

/**
 * files with every Blob / File / stream (and object with read()) read into bytes once, so
 * that a retry sends the same content (Python's _rewindableFiles). Returns [name, spec] pairs.
 */
async function resolveFiles(files) {
  if (files === null || files === undefined) return files;
  const out = [];
  for (const [name, spec] of entries(files)) {
    try {
      if (Array.isArray(spec)) {
        const copy = [...spec];
        if (copy.length > 1 && needsRead(copy[1])) copy[1] = await readAll(copy[1]);
        else if (copy.length > 1 && copy[1] && typeof copy[1].read === 'function') copy[1] = copy[1].read();
        out.push([name, copy]);
      } else if (isPlainObject(spec) && 'content' in spec) {
        const copy = { ...spec };
        if (copy.filename === undefined) copy.filename = guessFilename(spec.content) || text('name', name);
        if (needsRead(copy.content)) copy.content = await readAll(copy.content);
        else if (copy.content && typeof copy.content.read === 'function') copy.content = copy.content.read();
        out.push([name, copy]);
      } else if (needsRead(spec)) out.push([name, [guessFilename(spec) || name, await readAll(spec)]]);
      else if (spec && typeof spec === 'object' && typeof spec.read === 'function') {
        out.push([name, [guessFilename(spec) || name, spec.read()]]);
      } else out.push([name, spec]);
    } catch (error) {
      if (error instanceof FieldError) throw error;
      throw new FieldError(`the file ${repr(name)}: ${error.message}`, 'files');
    }
  }
  return out;
}

/** encodeMultipart after resolveFiles(files): Blob, File and stream contents too. */
async function encodeMultipartAsync(data, files, boundary = null) {
  return encodeMultipart(data, await resolveFiles(files), boundary);
}

module.exports = {
  encodeMultipart, encodeMultipartAsync, resolveFiles, chooseBoundary, FieldError, UnicodeError, isForm,
  guessMimetype, guessFilename,
};
