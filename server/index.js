/**
 * Inicia o Batedor: API e painel. Variáveis em .env (veja .env.example).
 * Por padrão só escuta neste computador e só varre a rede local.
 */
import { existsSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadEnvFile } from './http.js';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
await loadEnvFile(resolve(root, '.env'));
const { createScans } = await import('./scans.js');
const { createBatedorServer } = await import('./app.js');

const env = process.env;
const fail = (message) => {
  console.error(message);
  process.exit(1);
};
const host = env.HOST || '127.0.0.1';
const port = Number(env.PORT || 3027);
if (!Number.isInteger(port) || port < 1 || port > 65535) fail('PORT deve ser um número de 1 a 65535.');
const adminKey = (env.ADMIN_KEY ?? '').trim();
if (adminKey && adminKey.length < 16) fail('ADMIN_KEY precisa ter pelo menos 16 caracteres.');
if (!adminKey && !['127.0.0.1', 'localhost', '::1'].includes(host)) fail('HOST não é local: defina ADMIN_KEY (16+ caracteres) para ninguém na rede usar o Batedor por você.');
const allowPublic = env.PERMITIR_ALVOS_PUBLICOS === '1';
const dist = resolve(root, 'dist');
const staticDir = env.SERVE_STATIC === 'false' ? null : existsSync(dist) ? dist : null;

const scans = createScans({ allowPublic, historyFile: resolve(root, 'data', 'historico.json') });
await scans.loadHistory();
const server = createBatedorServer({ scans, adminKey, staticDir, corsOrigins: (env.CORS_ORIGINS ?? '').split(',').map((s) => s.trim()).filter(Boolean) });
server.listen(port, host, () => {
  console.log(`Batedor em http://${host === '::1' ? '[::1]' : host}:${port}${staticDir ? '' : ' (só a API; o painel roda com npm run dev)'}`);
  console.log(allowPublic ? 'Atenção: alvos públicos liberados (PERMITIR_ALVOS_PUBLICOS=1) — só com autorização do dono.' : 'Só a rede local pode ser varrida (alvos públicos bloqueados).');
  process.send?.({ ready: true, port });
});
const stop = async () => {
  await scans.shutdown();
  server.close(() => process.exit(0));
};
process.on('SIGINT', stop);
process.on('SIGTERM', stop);
