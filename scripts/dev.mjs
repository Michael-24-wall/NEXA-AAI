import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const isWin = process.platform === 'win32';
const children = [];

function run(name, args, env = {}) {
  const child = spawn(process.execPath, args, {
    cwd: ROOT,
    stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, ...env },
    windowsHide: true,
  });
  children.push(child);
  const prefix = `[${name}] `;
  const pipe = (stream, out) => {
    let buffer = '';
    stream.on('data', (chunk) => {
      buffer += chunk.toString();
      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop() ?? '';
      for (const line of lines) if (line.trim()) out.write(prefix + line + '\n');
    });
    stream.on('end', () => {
      if (buffer.trim()) out.write(prefix + buffer + '\n');
    });
  };
  pipe(child.stdout, process.stdout);
  pipe(child.stderr, process.stderr);
  child.on('exit', (code) => {
    if (code && code !== 0 && !shuttingDown) {
      console.error(`${prefix}exited with code ${code}`);
      shutdown(code);
    }
  });
  return child;
}

let shuttingDown = false;
function shutdown(code = 0) {
  if (shuttingDown) return;
  shuttingDown = true;
  for (const c of children) {
    try {
      if (c.pid && !c.killed) {
        if (isWin) spawn('taskkill', ['/pid', String(c.pid), '/t', '/f'], { stdio: 'ignore', windowsHide: true });
        else c.kill('SIGTERM');
      }
    } catch {
      /* ignore */
    }
  }
  setTimeout(() => process.exit(code), 500).unref();
}

const labMode = process.argv.includes('--lab') || process.env.NEXA_WEBSITE_LAB_LOCAL_MODE === 'true';
run('api', [path.join(ROOT, 'server', 'index.mjs')], { NEXA_SERVE_STATIC: '0', ...(labMode ? { NEXA_WEBSITE_LAB_LOCAL_MODE: 'true' } : {}) });
if (labMode) run('lab-site', [path.join(ROOT, 'scripts', 'website-lab-target.mjs')], {});
run('web', [path.join(ROOT, 'node_modules', 'vite', 'bin', 'vite.js')], { FORCE_COLOR: '1' });

process.on('SIGINT', () => shutdown(0));
process.on('SIGTERM', () => shutdown(0));
process.on('SIGHUP', () => shutdown(0));
