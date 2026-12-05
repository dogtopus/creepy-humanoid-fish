#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { readAsar, writeAsar, readLarc, writeLarc } from './archive.js';

const usage = `Usage:
  node cli.js obfuscate   input.asar output.larc [--seed 0..255] [--force]
  node cli.js deobfuscate input.larc output.asar [--force]

Aliases: encode, decode. Existing outputs are refused unless --force is given.
Unpacked ASAR files are read from input.asar.unpacked and included in the LARC.
Links and empty directories are rejected; LARC cannot represent them.
`;
function main(args) {
  if (!args.length || args.includes('--help') || args.includes('-h')) {
    console.log(usage);
    return;
  }
  let [command, input, output, ...options] = args;
  command = ({ encode: 'obfuscate', decode: 'deobfuscate' })[command] ?? command;
  if (!['obfuscate', 'deobfuscate'].includes(command) || !input || !output) throw new Error(usage);
  let force = false, seed = 0;
  for (let i = 0; i < options.length; i++) {
    if (options[i] === '--force') force = true;
    else if (options[i] === '--seed' && command === 'obfuscate') {
      const value = options[++i];
      if (!value || !/^\d+$/.test(value) || Number(value) > 255) throw new Error('--seed requires an integer from 0 to 255');
      seed = Number(value);
    } else throw new Error(`Unknown option: ${options[i]}`);
  }
  const source = fs.realpathSync(input);
  if (path.resolve(input) === path.resolve(output)) throw new Error('Input and output must be different files');
  if (fs.existsSync(output)) {
    const a = fs.statSync(source), b = fs.statSync(output);
    if (a.dev === b.dev && a.ino === b.ino) throw new Error('Input and output refer to the same file');
    if (!force) throw new Error(`Output exists (use --force): ${output}`);
    if (fs.lstatSync(output).isSymbolicLink()) throw new Error('Refusing a symbolic-link output');
  }
  const buffer = fs.readFileSync(source);
  const entries = command === 'deobfuscate' ? readLarc(buffer) : readAsar(buffer, {
    loadUnpacked(name) {
      const root = fs.realpathSync(`${input}.unpacked`);
      const file = fs.realpathSync(path.join(root, ...name.split('/')));
      const relative = path.relative(root, file);
      if (!relative || relative === '..' || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) {
        throw new Error(`Unpacked file escapes its directory: ${name}`);
      }
      return fs.readFileSync(file);
    }
  });
  const result = command === 'deobfuscate' ? writeAsar(entries) : writeLarc(entries, { seed });
  // Complete conversion and validation before touching the destination.
  fs.writeFileSync(output, result, { flag: force ? 'w' : 'wx' });
  console.log(`${command}: ${entries.length} files, ${result.length} bytes -> ${output}`);
}
try {
  main(process.argv.slice(2));
} catch (error) {
  console.error(`larc: ${error.message}`);
  process.exitCode = 1;
}
