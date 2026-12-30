// Demonstração: sobe o laboratório (127.0.0.2–6), o Batedor e já faz uma varredura da "rede".
// Depois "liga" a Área de Trabalho Remota (3389) no servidor do ERP: a próxima varredura mostra
// a diferença. Histórico só na memória (não mexe em data/).
//   npm run demo                      (porta 3027; portas do laboratório reais: precisa de administrador no Linux)
//   npm run demo -- --alto            portas do laboratório + 10000
import { dirname, resolve } from 'node:path';
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { startLab } from './laboratorio.mjs';
import { createScans } from '../server/scans.js';
import { createBatedorServer } from '../server/app.js';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const arg = (name, fallback) => {
  const i = process.argv.indexOf(name);
  return i >= 0 ? process.argv[i + 1] : fallback;
};
const port = Number(arg('--porta', 3027));
const offset = process.argv.includes('--alto') ? 10_000 : 0;

const lab = await startLab({ offset });
const scans = createScans();
const portas = offset ? '10021-10025,10080,10139,10445,13000,13050,13306,13389,16379,19100' : 'comuns';
const first = await scans.start({ alvo: '127.0.0.0/29', portas, timeoutMs: 800 });
await scans.wait(first.id);
await lab.openLater();
const dist = resolve(root, 'dist');
const server = createBatedorServer({ scans, staticDir: existsSync(dist) ? dist : null });
server.listen(port, '127.0.0.1', () => {
  console.log(`Demonstração do Batedor em http://127.0.0.1:${port} — varra 127.0.0.0/29 de novo para ver a porta 3389 que abriu.`);
  process.send?.({ ready: true, port });
});
const stop = async () => {
  await scans.shutdown();
  await lab.close();
  server.close(() => process.exit(0));
};
process.on('SIGINT', stop);
process.on('SIGTERM', stop);
