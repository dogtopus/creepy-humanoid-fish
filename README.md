# creepy-humanoid-fish

A dependency-free Node.js 18+ command-line tool for the custom `.larc` format in the examined Electron executable.

**TRIGGER WARNING**: High concentration of AI slop, but it werks™️.

## Usage

```sh
cd /path/to/creepy-humanoid-fish

# Recover a normal ASAR from the supplied LARC:
node cli.js deobfuscate /path/to/za-geimu/app.larc app.asar

# Obfuscate a standard ASAR for this modified Electron archive loader:
node cli.js obfuscate app.asar app.larc

# Optional: choose the per-file seed byte; default is 0.
node cli.js obfuscate app.asar other.larc --seed 174

# Explicitly replace an existing destination:
node cli.js deobfuscate app.larc app.asar --force
```

`encode` / `decode` are aliases for `obfuscate` / `deobfuscate`. `node cli.js --help` prints usage. The executable can also be invoked directly as `./cli.js` or installed locally using `npm link` to expose the `larc` command. No install step is required to use it with Node.

The converter validates the complete input before writing output. Existing destinations are refused by default, and converting a file onto itself is rejected.

## What is preserved

- File contents, relative names, and nonempty directory structure.
- Unicode names; LARC's backslashes are normalized to `/` in ASAR.
- Empty files and empty archives.
- Unpacked ASAR files: external contents from `<input.asar>.unpacked/` are embedded into the resulting LARC. Missing files, size mismatches, and paths escaping that directory are rejected.

LARC cannot represent ASAR symlinks or empty directories; conversion rejects them rather than silently discarding them. ASAR-specific metadata such as executable flags and unpacked placement is not retained. Standard ASAR headers and integrity metadata are rebuilt/not retained; output ASARs are fully packed and do not require a companion unpacked directory. Existing ASAR whole-file SHA-256 integrity hashes are checked on input when present.

Conversions preserve file data, **not byte-identical archive serialization**. File ordering, JSON layout, seed choices, integrity records, or other metadata may differ from the original. Filename length in LARC is limited to 255 UTF-8 bytes. File sizes and offsets use the recovered format's 32-bit limits. The tool buffers archives in memory and is intended for archives that fit comfortably in RAM; platform Buffer limits can be lower than the format limits.

This is reversible obfuscation, not secure encryption.

## Recovered format

`archive.js` implements:

1. `Re=L&` header and XOR-obfuscated trailing-index pointer.
2. Stateful rolling-XOR index records containing offset, size, filename, and hash.
3. SHA-256 over each file's stored seed byte followed by its ciphertext.
4. The payload bit swap/table XOR and position-dependent feedback decoder, plus its inverse encoder.
5. Standard Chromium Pickle/JSON ASAR framing.

The native routines used to recover the algorithm are `0x1403449f0` (archive initialization), `0x1403467e0` (read/decode setup), `0x140346bd0` (payload decoder), and `0x1403483f0` (integrity verification).

## Library API

```js
import { readAsar, writeAsar, readLarc, writeLarc } from './archive.js';
// Readers return [{ name: 'relative/file', data: Buffer }, ...].
const larc = writeLarc(readAsar(asarBuffer), { seed: 0 });
const asar = writeAsar(readLarc(larcBuffer));
```

For unpacked ASAR input, pass `readAsar(buffer, { loadUnpacked(name) { return aBuffer; } })`. The CLI supplies a filesystem loader with path containment checks.

## License

Public domain, like all AI slop should be in.

If your country doesn't have public domain, Unlicense works too.
