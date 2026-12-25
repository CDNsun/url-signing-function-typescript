# CDNsun URL Signing for TypeScript

A TypeScript library for signing CDNsun URLs and paths.

## Requirements

TypeScript 6.0 or later and Node.js 22 or later with npm. The examples use `@types/node`.

## Installation

Clone this repository next to your application and run these commands from your application's directory:

```bash
npm --prefix ../url-signing-function-typescript install
npm --prefix ../url-signing-function-typescript run build
npm install ../url-signing-function-typescript
```

## Configuration

Pass your CDN domain without a scheme or path and your URL Signing Key to `cdnsun.UrlSigner`. The examples read the key from `CDNSUN_URL_SIGNING_KEY`. The scheme defaults to `https`. Pass `'http'` as the third argument to use HTTP.

## Usage

Call `signUrl` or `signHlsUrl` for a full URL, or `signPath` or `signHlsPath` for a path. Pass a file path and an optional object with `expires` (a positive UNIX timestamp in seconds), `ip` (an IPv4 address) or `encodePath` (set to `true` for a raw UTF-8 path instead of an already encoded path).

### Sign a URL

Save this example as `sign.mts`:

```typescript
import * as cdnsun from 'cdnsun-url-signing-typescript';

const signer = new cdnsun.UrlSigner('cdn.mycompany.com', process.env.CDNSUN_URL_SIGNING_KEY!);
console.log(signer.signUrl('/images/photo.jpg'));
```

Compile and run the example:

```bash
npx tsc --ignoreConfig --strict --module nodenext --types node sign.mts
node sign.mjs
```

### Sign a URL with expiration

```typescript
console.log(signer.signUrl('/images/photo.jpg', { expires: 2524647600 }));
```

### Sign an HLS URL

```typescript
console.log(signer.signHlsUrl('/streams/live/playlist.m3u8'));
```

### Sign an HLS URL with expiration

```typescript
console.log(signer.signHlsUrl('/streams/live/playlist.m3u8', { expires: 2524647600 }));
```

## Error handling

The signer throws a `TypeError` if the configuration, path or options are invalid.

## Documentation

[CDNsun URL Signing](https://cdnsun.com/knowledgebase/cdn-static/setting-a-url-signing-protect-your-cdn-content)
