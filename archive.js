import { createHash } from 'node:crypto';
import { TextDecoder } from 'node:util';

const TABLE = Buffer.from('f6acbe8a856987fe4d0e54c024183e2aadc1f36ffc61b4f0af474eff38a16edd', 'hex');
const MAGIC = Buffer.from('Re=L&');
const utf8 = new TextDecoder('utf-8', { fatal: true });
const MAX_U32 = 0xffffffff;
const rol = (x, n) => (x << n | x >>> (32 - n)) >>> 0;
const swap = x => (x & 0x7b) | ((x >>> 5) & 4) | ((x & 4) << 5);
const sha256 = data => createHash('sha256').update(data).digest();
function requireThat(condition, message) {
  if (!condition) throw new Error(message);
}
function uint32(value, label) {
  requireThat(Number.isSafeInteger(value) && value >= 0 && value <= MAX_U32, `${label} exceeds LARC/ASAR 32-bit limits`);
  return value;
}
function nameOf(name) {
  requireThat(typeof name === 'string' && name.length > 0, 'Empty or invalid archive path');
  const normalized = name.replaceAll('\\', '/');
  requireThat(!normalized.includes('\0') && !normalized.includes(':') &&
    normalized.split('/').every(part => part && part !== '.' && part !== '..'), `Unsafe archive path: ${JSON.stringify(name)}`);
  return normalized;
}
function checkedEntries(entries) {
  const result = [], files = new Set(), dirs = new Set();
  for (const entry of entries) {
    const name = nameOf(entry.name);
    requireThat(Buffer.isBuffer(entry.data), `Missing file data: ${name}`);
    requireThat(!files.has(name) && !dirs.has(name), `Duplicate or conflicting path: ${name}`);
    const parts = name.split('/');
    requireThat(parts.length < 256, `Archive path is too deep: ${name}`);
    for (let i = 1; i < parts.length; i++) {
      const dir = parts.slice(0, i).join('/');
      requireThat(!files.has(dir), `File/directory collision: ${dir}`);
      dirs.add(dir);
    }
    files.add(name);
    result.push({ name, data: entry.data });
  }
  return result;
}
function periodicKey(position, state) {
  return position % 5 === 0 ? 0x69 : position % 19 === 0 ? 0xd1 :
    position % 83 === 0 ? 0x48 : position % 97 === 0 ? 2 : state;
}

// The seed is stored immediately before a file's ciphertext. Intermediate-byte
// feedback and plaintext feedback make the second pass asymmetric; encoding
// solves that pass first and then reverses the bit-swap/table-XOR pass.
export function transform(data, offset, seed, encode = false) {
  let previousRaw = swap(seed) ^ TABLE[(offset + 26) & 31] ^ 0x47;
  let previousPlain = previousRaw ^ 0x69, state = 250;
  const output = Buffer.alloc(data.length);
  for (let i = 0; i < data.length; i++) {
    const feedback = periodicKey(i + 1, state) ^ ((previousRaw & 0x75) | (previousPlain & 0x48));
    const tableKey = TABLE[(offset - 5 + i) & 31] ^ 0x47;
    const raw = encode ? data[i] ^ feedback : swap(data[i]) ^ tableKey;
    const plain = encode ? data[i] : raw ^ feedback;
    output[i] = encode ? swap(raw ^ tableKey) : plain;
    previousRaw = raw;
    previousPlain = plain;
    state -= (i + 1) % 3;
    if (state < 0) state = 255;
  }
  return output;
}

export function readLarc(buffer) {
  requireThat(buffer.length >= 9, 'Truncated LARC header');
  requireThat(buffer.subarray(0, 4).equals(MAGIC.subarray(0, 4)) && (buffer[4] & 0x27) === 0x26, 'Invalid LARC magic');
  const indexStart = ((buffer.readUInt32LE(5) ^ 0xef3c3607) >>> 0) + 5;
  requireThat(indexStart >= 9 && indexStart <= buffer.length, 'Invalid LARC index pointer');
  let a = 0xba444c27, b = 0x1af8fd38, c = 0xd1bf40dc, d = 0x6c1a60ab;
  const entries = [], ranges = [];
  for (let p = indexStart; p < buffer.length;) {
    requireThat(p + 9 <= buffer.length, 'Truncated LARC index record');
    a = rol(a, 30); b = rol(b, 29); c = rol(c, 27);
    const offset = ((buffer.readUInt32LE(p) ^ a) >>> 0) + 6;
    const size = ((buffer.readUInt32LE(p + 4) ^ b) >>> 0) - 1;
    const length = buffer[p + 8] ^ (c & 255);
    requireThat(p + 41 + length <= buffer.length, 'Truncated LARC filename/hash');
    requireThat(size >= 0 && offset >= 10 && offset + size <= indexStart, 'LARC file range outside data section');
    const decoded = Buffer.alloc(length + 32);
    for (let i = 0; i < decoded.length; i++) {
      d = rol(d, 29);
      decoded[i] = buffer[p + 9 + i] ^ (d & 255);
    }
    const name = nameOf(utf8.decode(decoded.subarray(0, length)));
    const stored = buffer.subarray(offset - 1, offset + size);
    requireThat(sha256(stored).equals(decoded.subarray(length)), `LARC SHA-256 mismatch: ${name}`);
    entries.push({ name, data: transform(stored.subarray(1), offset, stored[0]) });
    ranges.push([offset - 1, offset + size]);
    p += 41 + length;
  }
  ranges.sort((x, y) => x[0] - y[0]);
  for (let i = 1; i < ranges.length; i++) requireThat(ranges[i][0] >= ranges[i - 1][1], 'Overlapping LARC files');
  return checkedEntries(entries);
}

export function writeLarc(input, { seed = 0 } = {}) {
  requireThat(Number.isInteger(seed) && seed >= 0 && seed <= 255, 'Seed must be an integer from 0 to 255');
  const entries = checkedEntries(input), chunks = [], records = [];
  let position = 9, a = 0xba444c27, b = 0x1af8fd38, c = 0xd1bf40dc, d = 0x6c1a60ab;
  for (const { name, data } of entries) {
    const filename = Buffer.from(name.replaceAll('/', '\\'), 'utf8');
    requireThat(filename.length <= 255, `LARC filename exceeds 255 UTF-8 bytes: ${name}`);
    const offset = position + 1;
    uint32(offset, 'File offset'); uint32(data.length + 1, 'File size');
    const stored = Buffer.concat([Buffer.from([seed]), transform(data, offset, seed, true)]);
    chunks.push(stored);
    const record = Buffer.alloc(41 + filename.length);
    a = rol(a, 30); b = rol(b, 29); c = rol(c, 27);
    record.writeUInt32LE(((offset - 6) ^ a) >>> 0, 0);
    record.writeUInt32LE(((data.length + 1) ^ b) >>> 0, 4);
    record[8] = filename.length ^ (c & 255);
    const decoded = Buffer.concat([filename, sha256(stored)]);
    for (let i = 0; i < decoded.length; i++) {
      d = rol(d, 29);
      record[9 + i] = decoded[i] ^ (d & 255);
    }
    records.push(record);
    position += stored.length;
    uint32(position, 'Index offset');
  }
  const header = Buffer.alloc(9);
  MAGIC.copy(header);
  header.writeUInt32LE(((position - 5) ^ 0xef3c3607) >>> 0, 5);
  return Buffer.concat([header, ...chunks, ...records]);
}

// ASAR uses an 8-byte size Pickle followed by a Pickle containing a JSON string.
export function readAsar(buffer, { loadUnpacked } = {}) {
  requireThat(buffer.length >= 16 && buffer.readUInt32LE(0) === 4, 'Invalid ASAR size Pickle');
  const headerSize = buffer.readUInt32LE(4), jsonSize = buffer.readUInt32LE(12);
  requireThat(headerSize >= 8 && headerSize % 4 === 0 && 8 + headerSize <= buffer.length &&
    buffer.readUInt32LE(8) === headerSize - 4 && jsonSize <= headerSize - 8, 'Invalid ASAR header bounds');
  const header = JSON.parse(utf8.decode(buffer.subarray(16, 16 + jsonSize)));
  const dataStart = 8 + headerSize, entries = [];
  function walk(node, prefix = '', depth = 0) {
    requireThat(depth < 256 && node && typeof node === 'object' && !Array.isArray(node), 'Invalid or excessively deep ASAR tree');
    requireThat(!Object.hasOwn(node, 'link'), `ASAR links cannot be represented in LARC: ${prefix}`);
    if (Object.hasOwn(node, 'files')) {
      requireThat(node.files && typeof node.files === 'object' && !Array.isArray(node.files), 'Invalid ASAR directory');
      const children = Object.entries(node.files);
      requireThat(!prefix || children.length > 0, `Empty ASAR directories cannot be represented in LARC: ${prefix}`);
      for (const [part, child] of children) {
        requireThat(part && !/[\\/]/.test(part), `Invalid ASAR path component: ${part}`);
        walk(child, nameOf(prefix ? `${prefix}/${part}` : part), depth + 1);
      }
      return;
    }
    requireThat(prefix && Number.isSafeInteger(node.size) && node.size >= 0, `Invalid ASAR file size: ${prefix}`);
    let data;
    if (node.unpacked) {
      requireThat(typeof loadUnpacked === 'function', `ASAR needs an external unpacked file: ${prefix}`);
      data = loadUnpacked(prefix);
      requireThat(Buffer.isBuffer(data) && data.length === node.size, `Unpacked ASAR size mismatch: ${prefix}`);
    } else {
      requireThat(typeof node.offset === 'string' && /^\d+$/.test(node.offset), `Invalid ASAR offset: ${prefix}`);
      const offset = Number(node.offset);
      requireThat(Number.isSafeInteger(offset) && offset >= 0 && dataStart + offset + node.size <= buffer.length,
        `ASAR file range outside archive: ${prefix}`);
      data = buffer.subarray(dataStart + offset, dataStart + offset + node.size);
    }
    if (node.integrity) {
      requireThat(node.integrity.algorithm === 'SHA256' && typeof node.integrity.hash === 'string', `Unsupported ASAR integrity: ${prefix}`);
      requireThat(sha256(data).toString('hex') === node.integrity.hash.toLowerCase(), `ASAR SHA-256 mismatch: ${prefix}`);
    }
    entries.push({ name: prefix, data });
  }
  requireThat(header && Object.hasOwn(header, 'files'), 'ASAR root has no files tree');
  walk(header);
  return checkedEntries(entries);
}

export function writeAsar(input) {
  const entries = checkedEntries(input), header = { files: Object.create(null) };
  let offset = 0;
  for (const { name, data } of entries) {
    const parts = name.split('/');
    let dir = header;
    for (const part of parts.slice(0, -1)) dir = dir.files[part] ??= { files: Object.create(null) };
    dir.files[parts.at(-1)] = { size: data.length, offset: String(offset) };
    offset += data.length;
    requireThat(Number.isSafeInteger(offset), 'ASAR payload too large');
  }
  const json = Buffer.from(JSON.stringify(header));
  const payloadSize = Math.ceil((4 + json.length) / 4) * 4;
  const prefix = Buffer.alloc(12 + payloadSize);
  prefix.writeUInt32LE(4, 0);
  prefix.writeUInt32LE(uint32(4 + payloadSize, 'ASAR header'), 4);
  prefix.writeUInt32LE(payloadSize, 8);
  prefix.writeUInt32LE(json.length, 12);
  json.copy(prefix, 16);
  return Buffer.concat([prefix, ...entries.map(entry => entry.data)]);
}
