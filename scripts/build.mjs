import { cp, mkdir, rm } from 'node:fs/promises';
import { resolve } from 'node:path';

const root = process.cwd();
const output = resolve(root, 'dist');
await rm(output, { recursive: true, force: true });
await mkdir(output, { recursive: true });

for (const file of ['index.html', 'app.html', 'app.css', '_headers', 'demo.html']) {
  await cp(resolve(root, file), resolve(output, file), { recursive: true });
}
for (const directory of ['app', 'assets']) {
  await cp(resolve(root, directory), resolve(output, directory), { recursive: true });
}
console.log('NUKTE static files copied to dist. Netlify Functions stay in netlify/functions.');
