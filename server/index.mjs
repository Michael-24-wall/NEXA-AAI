import { createNexaServer } from './app.mjs';
import { createStore } from './store.mjs';

const PORT = Number(process.env.PORT || 8787);
const HOST = process.env.HOST || '127.0.0.1';
const store = createStore();
const server = createNexaServer({ store, enableStatic: process.env.NEXA_SERVE_STATIC !== '0' });

server.listen(PORT, HOST, () => {
  console.log('');
  console.log('  NEXA AAI — cyber intelligence backend');
  console.log(`  API + lab targets: http://127.0.0.1:${PORT}`);
  console.log(`  Health:            http://127.0.0.1:${PORT}/api/health`);
  console.log(`  Lab (vulnerable):  http://127.0.0.1:${PORT}/lab/vuln/`);
  console.log(`  Lab (hardened):    http://127.0.0.1:${PORT}/lab/hardened/`);
  console.log(`  Data directory:    ${store.dataDir}`);
  console.log('  Mode: deterministic core · optional Groq interpretation (website evidence only)');
  console.log('');
});

const shutdown = () => {
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 1500).unref();
};
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
