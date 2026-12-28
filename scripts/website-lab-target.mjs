import { startWebsiteLabTargets } from '../server/websiteLabTarget.mjs';

const httpPort = Number(process.env.WEBSITE_LAB_HTTP_PORT || 8899);
const httpsPort = Number(process.env.WEBSITE_LAB_HTTPS_PORT || 8898);

const targets = await startWebsiteLabTargets({ httpPort, httpsPort });
console.log('');
console.log('  NEXA Website Security Lab — controlled loopback targets');
console.log(`  HTTP  target: ${targets.httpUrl}`);
console.log(`  HTTPS target: ${targets.httpsUrl} (synthetic self-signed certificate)`);
console.log('  Scope: loopback only. Intentionally vulnerable for authorised local testing.');
console.log('  Use with the NEXA server started with NEXA_WEBSITE_LAB_LOCAL_MODE=true (no .env edits required).');
console.log('');

const shutdown = async () => {
  await targets.close();
  process.exit(0);
};
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
