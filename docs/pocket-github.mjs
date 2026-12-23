import { parseDocument } from '../lib/pocket-json.js';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

import { convertGithub, MAX_BYTES } from '../lib/pocket-github.js';
export { convertGithub, MAX_BYTES };

export async function runGithub(input = process.stdin, output = process.stdout, errors = process.stderr) {
  let result = convertGithub({});
  let exitCode = 0;
  try {
    const chunks = [];
    let bytes = 0;
    for await (const chunk of input) {
      const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      bytes += buffer.length;
      if (bytes > MAX_BYTES) throw new Error('limit');
      chunks.push(buffer);
    }
    const source = parseDocument(Buffer.concat(chunks));
    if (source === null || typeof source !== 'object' || Array.isArray(source)) throw new Error('shape');
    result = convertGithub(source);
  } catch {
    errors.write('GitHub export unavailable or invalid. No settings were changed.\n');
    exitCode = 2;
  }
  output.write(JSON.stringify(result) + '\n');
  return exitCode;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = await runGithub();
}
