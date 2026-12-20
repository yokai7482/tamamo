'use strict';
// Custom ClientHello options (a ja3String session): checked and turned into the native
// customTlsClient object, as tamamo/__init__.py does (_checkJa3, _mapperName, _h2Settings,
// _trustAnchorsHex, _pseudoOrder, _sigAlg).

const { SessionConfigurationError } = require('./errors');
const { repr, typeName } = require('./options');

// IANA ids -> upstream mapper names (tls-client mapper.go; utls u_common.go for the Kyber drafts)
const CURVE_NAMES = new Map([[23, 'P256'], [24, 'P384'], [25, 'P521'], [29, 'X25519'], [4588, 'X25519MLKEM768'],
  [0x6399, 'X25519Kyber768'], [0xFE30, 'X25519Kyber512D'], [0xFE31, 'X25519Kyber768Old'], [0xFE32, 'P256Kyber768']]);
const VERSION_NAMES = new Map([[772, '1.3'], [771, '1.2'], [770, '1.1'], [769, '1.0']]);
const CERT_COMPRESSION_NAMES = new Map([[1, 'zlib'], [2, 'brotli'], [3, 'zstd']]); // RFC 8879

const H2_SETTING_IDS = {
  HEADER_TABLE_SIZE: 1, ENABLE_PUSH: 2, MAX_CONCURRENT_STREAMS: 3, INITIAL_WINDOW_SIZE: 4, MAX_FRAME_SIZE: 5,
  MAX_HEADER_LIST_SIZE: 6, ENABLE_CONNECT_PROTOCOL: 8, NO_RFC7540_PRIORITIES: 9,
};

// native key -> the JavaScript option name (messages)
const CUSTOM_OPTION_NAMES = {
  supportedSignatureAlgorithms: 'supportedSignatureAlgorithms', keyShareCurves: 'keyShareCurves',
  supportedVersions: 'supportedVersions', alpnProtocols: 'alpnProtocols', alpsProtocols: 'alpsProtocols',
  certCompressionAlgos: 'certCompressionAlgos', trustAnchorsPayload: 'trustAnchorsPayload', h2Settings: 'h2Settings',
  h2SettingsOrder: 'h2SettingsOrder', connectionFlow: 'connectionFlow', pseudoHeaderOrder: 'pseudoHeaderOrder',
  priorityFrames: 'priorityFrames', headerPriority: 'headerPriority',
};

const SIGALG_NAMES = new Set(['PKCS1WithSHA256', 'PKCS1WithSHA384', 'PKCS1WithSHA512', 'PSSWithSHA256', 'PSSWithSHA384',
  'PSSWithSHA512', 'ECDSAWithP256AndSHA256', 'ECDSAWithP384AndSHA384', 'ECDSAWithP521AndSHA512', 'PKCS1WithSHA1',
  'ECDSAWithSHA1', 'Ed25519', 'SHA224_RSA', 'SHA224_ECDSA']);

function isGrease(value) {
  return (value & 0x0F0F) === 0x0A0A && value >> 8 === (value & 0xFF); // RFC 8701
}

/** One value of a custom-JA3 list option as the upstream mapper name. */
function mapperName(option, value, names) {
  const known = new Set(names.values());
  if (option !== 'certCompressionAlgos') known.add('GREASE');
  let number = null;
  if (Number.isInteger(value)) number = value;
  else if (typeof value === 'string') {
    if (known.has(value)) return value;
    const text = value.trim();
    if (/^0x[0-9a-f]+$/i.test(text)) number = parseInt(text.slice(2), 16);
    else if (/^[0-9]+$/.test(text)) number = Number(text);
  }
  if (number !== null) {
    if (option !== 'certCompressionAlgos' && number >= 0 && number <= 0xFFFF && isGrease(number)) return 'GREASE';
    if (names.has(number)) return names.get(number);
  }
  throw new SessionConfigurationError(`${option}: unsupported value ${repr(value)}; use one of ${[...known].sort().join(', ')} or its numeric id`);
}

function h2SettingName(value) {
  if (typeof value === 'boolean') throw new SessionConfigurationError(`h2 setting ${repr(value)}: expected a name or an id`);
  let number;
  if (Number.isInteger(value)) number = value;
  else {
    const text = String(value).trim();
    if (Object.prototype.hasOwnProperty.call(H2_SETTING_IDS, text.toUpperCase())) return text.toUpperCase();
    let digits = text.toUpperCase();
    if (digits.startsWith('UNKNOWN_SETTING_')) digits = digits.slice('UNKNOWN_SETTING_'.length);
    if (/^0X[0-9A-F]+$/.test(digits)) number = parseInt(digits.slice(2), 16);
    else if (/^0O[0-7]+$/.test(digits)) number = parseInt(digits.slice(2), 8);
    else if (/^0B[01]+$/.test(digits)) number = parseInt(digits.slice(2), 2);
    else if (/^(0|[1-9][0-9]*)$/.test(digits)) number = Number(digits);
    else {
      throw new SessionConfigurationError(`unknown HTTP/2 setting ${repr(value)}; use one of ${Object.keys(H2_SETTING_IDS).join(', ')} or a numeric id`);
    }
  }
  if (!(number > 0 && number <= 0xFFFF)) throw new SessionConfigurationError(`HTTP/2 setting id ${repr(value)} out of range 1..65535`);
  return String(number);
}

/** h2Settings (object or Map) and h2SettingsOrder -> [settings, order] for the native side. */
function h2Settings(settings, order) {
  let resolved = null;
  if (settings !== null && settings !== undefined) {
    resolved = {};
    const entries = settings instanceof Map ? [...settings.entries()] : Object.entries(settings);
    for (const [key, value] of entries) {
      if (!Number.isInteger(value) || value < 0 || value > 0xFFFFFFFF) {
        throw new SessionConfigurationError(`HTTP/2 setting ${repr(key)}: value must be an integer 0..2**32-1`);
      }
      resolved[h2SettingName(key)] = value;
    }
  }
  if (order === null || order === undefined) {
    // the native side keeps settings in a map: without an explicit order the frame order
    // would be random; the object's order is what the caller wrote
    return [resolved, resolved && Object.keys(resolved).length ? Object.keys(resolved) : null];
  }
  return [resolved, [...order].map(h2SettingName)];
}

/** trustAnchorsPayload (bytes or hex) -> hex of the trust_anchors extension (0xca34) data. */
function trustAnchorsHex(value, ja3) {
  if (value === null || value === undefined) return null;
  let data;
  if (value instanceof Uint8Array) data = Buffer.from(value);
  else if (typeof value === 'string') {
    const text = value.replace(/[: ]/g, '');
    if (text.length % 2 || !/^[0-9a-fA-F]*$/.test(text)) throw new SessionConfigurationError('trustAnchorsPayload must be bytes or a hex string');
    data = Buffer.from(text, 'hex');
  } else throw new SessionConfigurationError('trustAnchorsPayload must be bytes or a hex string');
  if (data.length < 2 || data.readUInt16BE(0) !== data.length - 2) {
    throw new SessionConfigurationError('trustAnchorsPayload must be a TrustAnchorIdentifier list: a 2-byte length followed by that many bytes');
  }
  const extensions = ja3 && ja3.split(',').length >= 3 ? ja3.split(',')[2].split('-') : [];
  if (ja3 && !extensions.includes('51764')) throw new SessionConfigurationError('trustAnchorsPayload needs extension 51764 (trust_anchors) in ja3String');
  return data.toString('hex');
}

// JA3 = TLSVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats
const JA3_FIELDS = [['TLSVersion', 0xFFFF, false], ['Ciphers', 0xFFFF, false], ['Extensions', 0xFFFF, false],
  ['EllipticCurves', 0xFFFF, true], ['EllipticCurvePointFormats', 0xFF, true]];

/** ja3String in the form upstream's parser takes; else SessionConfigurationError. */
function checkJa3(value) {
  if (typeof value !== 'string') throw new SessionConfigurationError(`ja3String must be a string, not ${typeName(value)}`);
  if (!value) throw new SessionConfigurationError('ja3String must not be empty (omit it for a profile session)');
  const fields = value.split(',');
  if (fields.length !== JA3_FIELDS.length) {
    throw new SessionConfigurationError(`ja3String must have ${JA3_FIELDS.length} comma-separated fields `
      + `(${JA3_FIELDS.map(([name]) => name).join(',')}), got ${fields.length}`);
  }
  fields.forEach((field, index) => {
    const [name, limit, optional] = JA3_FIELDS[index];
    const where = `ja3String field ${index + 1} (${name})`;
    if (!field) {
      if (optional) return;
      throw new SessionConfigurationError(`${where} must not be empty`);
    }
    for (const item of index > 0 ? field.split('-') : [field]) {
      if (!item) throw new SessionConfigurationError(`${where}: empty value in ${repr(field)}`);
      if (!/^[0-9]+$/.test(item)) throw new SessionConfigurationError(`${where}: ${repr(item)} is not a decimal number`);
      if (Number(item) > limit) throw new SessionConfigurationError(`${where}: ${Number(item)} out of range 0..${limit}`);
    }
  });
  return value;
}

function normalizeHexU16(value) {
  if (Number.isInteger(value)) return value.toString(16);
  if (typeof value !== 'string') return String(value);
  if (value.toLowerCase().startsWith('0x')) return value.slice(2);
  if (/^[0-9]+$/.test(value) && value.length < 5 && value[0] !== '0') return Number(value).toString(16);
  return value;
}

const PSEUDO = {};
for (const name of [':method', ':authority', ':scheme', ':path']) {
  PSEUDO[name] = name; PSEUDO[name.slice(1)] = name; PSEUDO[name[1]] = name;
}

/** The four request pseudo-headers in wire order (":method", "method" or "m"). */
function pseudoOrder(order) {
  if (order === null || order === undefined) return null;
  const list = [...order];
  const resolved = list.map((name) => PSEUDO[String(name).trim().toLowerCase()] || '');
  if (resolved.includes('') || new Set(resolved).size !== 4 || resolved.length !== 4) {
    throw new SessionConfigurationError(`pseudoHeaderOrder ${JSON.stringify(list)}: list all four of :method, :authority, :scheme, :path once`);
  }
  return resolved;
}

/** A signature scheme: upstream name, integer id, hex string ("0403", "0x0403") or decimal. */
function sigAlg(value) {
  const normalized = normalizeHexU16(value);
  if (SIGALG_NAMES.has(normalized)) return normalized;
  const number = /^[0-9a-fA-F]+$/.test(normalized) ? parseInt(normalized, 16) : -1;
  if (!(number >= 0 && number <= 0xFFFF)) {
    throw new SessionConfigurationError(`unknown signature algorithm ${repr(value)}; use a name (${[...SIGALG_NAMES].sort().join(', ')}) or the IANA id`);
  }
  return normalized;
}

module.exports = {
  CURVE_NAMES, VERSION_NAMES, CERT_COMPRESSION_NAMES, CUSTOM_OPTION_NAMES, isGrease, mapperName, h2SettingName,
  h2Settings, trustAnchorsHex, checkJa3, normalizeHexU16, pseudoOrder, sigAlg,
  normalizeCurveName: (value) => mapperName('keyShareCurves', value, CURVE_NAMES),
  normalizeVersionName: (value) => mapperName('supportedVersions', value, VERSION_NAMES),
};
