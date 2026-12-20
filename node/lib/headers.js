'use strict';

// Case-insensitive header mapping (shared by the session and the profile baselines);
// a port of tamamo/_headers.py.
//
// set() replaces in place, keeping the wire order and the first spelling of the name.
// get/has/delete/pop/setdefault ignore case. Values are stored as given (no string
// coercion): the session stores null to mean "remove" and wrapper objects for
// profile-provided values.

const { inspect } = require('node:util');

function pairsOf(source) {
  if (source === null || source === undefined) return [];
  if (source instanceof Headers || source instanceof Map) return source.entries();
  if (typeof source === 'string') {
    throw new TypeError('Headers: cannot update from a string; pass a mapping or [name, value] pairs');
  }
  if (typeof source[Symbol.iterator] === 'function') {
    const out = [];
    for (const item of source) {
      if (item === null || typeof item !== 'object' || typeof item[Symbol.iterator] !== 'function') {
        throw new TypeError('Headers: each update item must be a [name, value] pair');
      }
      const pair = Array.from(item);
      if (pair.length !== 2) {
        throw new TypeError(`Headers: update sequence element has length ${pair.length}; 2 is required`);
      }
      out.push(pair);
    }
    return out;
  }
  if (typeof source === 'object') return Object.entries(source);
  throw new TypeError(`Headers: cannot update from ${typeof source}`);
}

class Headers {
  // name as first spelled -> value, in insertion (wire) order
  #map = new Map();
  // lowercased name -> name as first spelled (string names only, as in Python)
  #lower = new Map();

  constructor(...sources) {
    this.update(...sources);
  }

  // the stored spelling of ``name``, or undefined
  _resolve(name) {
    if (typeof name !== 'string') return this.#map.has(name) ? name : undefined;
    if (this.#map.has(name)) return name;
    return this.#lower.get(name.toLowerCase());
  }

  get size() { return this.#map.size; }

  get(name, defaultValue = undefined) {
    const existing = this._resolve(name);
    return existing === undefined ? defaultValue : this.#map.get(existing);
  }

  has(name) { return this._resolve(name) !== undefined; }

  set(name, value) {
    const existing = this._resolve(name);
    if (existing !== undefined) {
      this.#map.set(existing, value);
    } else {
      this.#map.set(name, value);
      if (typeof name === 'string') this.#lower.set(name.toLowerCase(), name);
    }
    return this;
  }

  // true when a header was removed (Map semantics; Python's del raises KeyError instead)
  delete(name) {
    const existing = this._resolve(name);
    if (existing === undefined) return false;
    this.#map.delete(existing);
    if (typeof existing === 'string') this.#lower.delete(existing.toLowerCase());
    return true;
  }

  // pop(name) throws when missing (Python's KeyError); pop(name, default) returns default
  pop(name, ...defaultValue) {
    const existing = this._resolve(name);
    if (existing === undefined) {
      if (defaultValue.length) return defaultValue[0];
      const err = new Error(`header not found: ${String(name)}`);
      err.name = 'KeyError';
      throw err;
    }
    const value = this.#map.get(existing);
    this.delete(existing);
    return value;
  }

  setdefault(name, defaultValue = null) {
    const existing = this._resolve(name);
    if (existing !== undefined) return this.#map.get(existing);
    this.set(name, defaultValue);
    return defaultValue;
  }

  // update(mapping | Headers | Map | plain object | iterable of [name, value], ...)
  update(...sources) {
    for (const source of sources) {
      for (const [name, value] of pairsOf(source)) this.set(name, value);
    }
    return this;
  }

  clear() {
    this.#map.clear();
    this.#lower.clear();
  }

  copy() { return new Headers(this); }

  keys() { return this.#map.keys(); }

  values() { return this.#map.values(); }

  entries() { return this.#map.entries(); }

  [Symbol.iterator]() { return this.#map.entries(); }

  forEach(callback, thisArg) {
    for (const [name, value] of this.#map) callback.call(thisArg, value, name, this);
  }

  toJSON() {
    const out = {};
    for (const [name, value] of this.#map) out[name] = value;
    return out;
  }

  get [Symbol.toStringTag]() { return 'Headers'; }

  [inspect.custom](depth, options, inspectFn = inspect) {
    return `Headers ${inspectFn(this.toJSON(), options)}`;
  }
}

module.exports = { Headers };
