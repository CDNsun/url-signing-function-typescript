import { createHash } from 'node:crypto';
import { isIPv4 } from 'node:net';

export type SignOptions = {
  expires?: number;
  ip?: string;
  encodePath?: boolean;
};

function checkOptions(options: SignOptions) {
  if (!options || typeof options !== 'object' || Array.isArray(options) ||
      ![Object.prototype, null].includes(Object.getPrototypeOf(options))) {
    throw new TypeError('invalid URL signing options');
  }

  let expires = '';
  let ip = '';
  let encodePath = false;
  for (const name of Reflect.ownKeys(options)) {
    if (name === 'expires') {
      const value = options.expires;
      if (typeof value !== 'number' || !Number.isSafeInteger(value) || value <= 0) {
        throw new TypeError('expiration must be a positive UNIX timestamp');
      }
      expires = String(value);
    } else if (name === 'ip') {
      const value = options.ip;
      if (typeof value !== 'string' || !isIPv4(value)) {
        throw new TypeError('invalid IPv4 address');
      }
      ip = value;
    } else if (name === 'encodePath') {
      const value = options.encodePath;
      if (typeof value !== 'boolean') {
        throw new TypeError('encodePath must be a boolean');
      }
      encodePath = value;
    } else {
      throw new TypeError('unknown URL signing option');
    }
  }
  return { expires, ip, encodePath };
}

function checkQuery(query: string) {
  for (const pair of query.split('&')) {
    // Decode the name once for comparison only, preserving the original query.
    const name = pair.split('=', 1)[0].replace(/%([0-9a-fA-F]{2})/g,
      (_, hex: string) => String.fromCharCode(parseInt(hex, 16)));
    if (/^(secure|expires|ip)$/i.test(name)) {
      throw new TypeError('reserved URL signing parameter');
    }
  }
}

function preparePath(path: string, encodePath: boolean): string {
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(path)) {
    throw new TypeError('expected a file path, not a URL');
  }

  const segments = (path.startsWith('/') ? path.slice(1) : path).split('/');
  for (const [index, segment] of segments.entries()) {
    if (!segment || segment === '.' || segment === '..') {
      throw new TypeError('invalid file path segment');
    }
    if (encodePath) {
      segments[index] = encodeURIComponent(segment).replace(/[!'()*]/g,
        char => '%' + char.charCodeAt(0).toString(16).toUpperCase());
    } else if (/[^a-zA-Z0-9._~!$&'()*+,;=:@%-]|%(?![0-9a-fA-F]{2})/.test(segment) ||
               /^(?:\.|%2[eE]){1,2}$/.test(segment)) {
      throw new TypeError('invalid encoded file path');
    }
  }
  return '/' + segments.join('/');
}

export class UrlSigner {
  readonly #origin: string;
  readonly #urlSigningKey: string;

  constructor(cdnDomain: string, urlSigningKey: string, scheme: 'http' | 'HTTP' | 'https' | 'HTTPS' = 'https') {
    if (typeof cdnDomain !== 'string' || !/^[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*\.?$/.test(cdnDomain)) {
      throw new TypeError('invalid CDN domain');
    }
    if (typeof urlSigningKey !== 'string' || !urlSigningKey || !urlSigningKey.isWellFormed()) {
      throw new TypeError('invalid URL Signing Key');
    }
    if (!['http', 'HTTP', 'https', 'HTTPS'].includes(scheme)) {
      throw new TypeError('invalid URL scheme');
    }
    this.#origin = `${scheme.toLowerCase()}://${cdnDomain}`;
    this.#urlSigningKey = urlSigningKey;
  }

  signUrl(path: string, options: SignOptions = {}): string {
    return this.#origin + this.#sign(path, options, false);
  }

  signPath(path: string, options: SignOptions = {}): string {
    return this.#sign(path, options, false);
  }

  signHlsUrl(path: string, options: SignOptions = {}): string {
    return this.#origin + this.#sign(path, options, true);
  }

  signHlsPath(path: string, options: SignOptions = {}): string {
    return this.#sign(path, options, true);
  }

  #sign(path: string, options: SignOptions, hls: boolean): string {
    if (typeof path !== 'string' || !path.isWellFormed()) {
      throw new TypeError('expected a file path');
    }
    const { expires, ip, encodePath } = checkOptions(options);
    let query = '';
    let fragment = '';
    if (!encodePath) {
      const hash = path.indexOf('#');
      if (hash !== -1) {
        fragment = path.slice(hash);
        path = path.slice(0, hash);
      }
      const question = path.indexOf('?');
      if (question !== -1) {
        query = path.slice(question);
        path = path.slice(0, question);
        checkQuery(query.slice(1));
      }
    }

    path = preparePath(path, encodePath);
    // HLS signs the parent directory without its trailing slash, except for root.
    const signedPath = hls ? path.slice(0, Math.max(1, path.lastIndexOf('/'))) : path;
    const token = createHash('md5').update(expires + signedPath + this.#urlSigningKey + ip).digest('base64url');
    let auth = `secure=${token}`;
    if (expires !== '') auth += `&expires=${expires}`;
    if (ip !== '') auth += `&ip=${ip}`;

    if (hls) return `/${auth}${path}${query}${fragment}`;
    if (!query) query = '?';
    else if (query !== '?' && !query.endsWith('&')) query += '&';
    return path + query + auth + fragment;
  }
}
