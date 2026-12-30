// Laboratório de demonstração: uma "rede de escritório" de mentira em 127.0.0.2 a 127.0.0.6,
// com serviços que só se apresentam (o banner) — nenhum deles faz o trabalho de verdade.
// Serve para mostrar o Batedor sem varrer a sua rede. Endereços 127.x são sempre este computador.
//
//   npm run laboratorio            portas reais (22, 80, 445…) — no Linux/macOS precisa de administrador
//   npm run laboratorio -- --alto  soma 10000 às portas (22 → 10022), sem precisar de administrador
import net from 'node:net';
import http from 'node:http';

/** Apresentações no formato real de cada protocolo. */
const greet = {
  ssh: (version) => (s) => s.write(`SSH-2.0-${version}\r\n`),
  ftp: (text) => (s) => s.write(`220 ${text}\r\n`),
  smtp: (text) => (s) => s.write(`220 ${text}\r\n`),
  silent: () => () => {}, // aceita e não diz nada (SMB, RDP, Firebird, impressora…)
  redis: () => (s) => s.on('data', () => s.end('-NOAUTH Authentication required.\r\n')),
  mysql: (version) => (s) => {
    // pacote de saudação: tamanho (3 bytes), sequência 0, protocolo 10, versão terminada em 0 e o resto
    const body = Buffer.concat([Buffer.from([10]), Buffer.from(`${version}\0`, 'latin1'), Buffer.alloc(40, 0x41)]);
    const head = Buffer.from([body.length & 255, (body.length >> 8) & 255, (body.length >> 16) & 255, 0]);
    s.write(Buffer.concat([head, body]));
  },
};

export const LAB = [
  { ip: '127.0.0.2', name: 'servidor de arquivos', services: [[22, 'ssh', greet.ssh('OpenSSH_8.2p1 Ubuntu-4ubuntu0.11')], [139, 'silent', greet.silent()], [445, 'silent', greet.silent()]] },
  { ip: '127.0.0.3', name: 'servidor do ERP', services: [[80, 'http', { Server: 'Microsoft-IIS/10.0', 'X-Powered-By': 'ASP.NET' }], [3050, 'silent', greet.silent()], [3389, 'silent', greet.silent(), { later: true }]] },
  { ip: '127.0.0.4', name: 'impressora', services: [[80, 'http', { Server: 'Embedded Web Server', Location: '/web/index.html' }, { status: 302 }], [9100, 'silent', greet.silent()], [23, 'silent', (s) => s.write('\r\nLogin: ')]] },
  { ip: '127.0.0.5', name: 'NAS', services: [[21, 'ftp', greet.ftp('(vsFTPd 3.0.5)')], [25, 'smtp', greet.smtp('nas.escritorio.lan ESMTP Postfix')]] },
  { ip: '127.0.0.6', name: 'máquina do desenvolvedor', services: [[3000, 'http', { 'X-Powered-By': 'Express' }], [3306, 'mysql', greet.mysql('8.0.36')], [6379, 'redis', greet.redis()]] },
];

/** Sobe o laboratório. `offset` soma às portas; `later` deixa de fora os marcados para "abrir depois". */
export async function startLab({ offset = 0, withLater = false } = {}) {
  const servers = [];
  const listen = (server, ip, port) =>
    new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(port, ip, () => resolve(server));
    });
  const start = async (host, [port, kind, handler, opts = {}]) => {
    let server;
    if (kind === 'http') {
      server = http.createServer((req, res) => {
        res.writeHead(opts.status ?? 200, { ...handler, 'Content-Type': 'text/html; charset=utf-8' });
        res.end(req.method === 'HEAD' ? undefined : `<h1>${host.name}</h1>`);
      });
    } else {
      server = net.createServer((socket) => {
        socket.on('error', () => {});
        handler(socket);
        setTimeout(() => socket.destroy(), 10_000).unref();
      });
    }
    await listen(server, host.ip, port + offset);
    servers.push(server);
  };
  for (const host of LAB) for (const svc of host.services) if (!svc[3]?.later || withLater) await start(host, svc);
  return {
    servers,
    /** Abre os serviços marcados como "depois" (para a comparação com a varredura anterior). */
    async openLater() {
      for (const host of LAB) for (const svc of host.services) if (svc[3]?.later) await start(host, svc);
    },
    close: () => Promise.all(servers.map((s) => new Promise((r) => s.close(r)))),
  };
}

if (process.argv[1]?.endsWith('laboratorio.mjs')) {
  const offset = process.argv.includes('--alto') ? 10_000 : 0;
  try {
    await startLab({ offset, withLater: true });
  } catch (error) {
    if (error.code === 'EACCES') console.error('Sem permissão para portas abaixo de 1024. Rode como administrador ou use: npm run laboratorio -- --alto');
    else if (error.code === 'EADDRNOTAVAIL') console.error('Este sistema não aceita os endereços 127.0.0.2–6 (macOS: sudo ifconfig lo0 alias 127.0.0.2 up, e assim por diante).');
    else console.error(error.message);
    process.exit(1);
  }
  console.log(`Laboratório no ar em 127.0.0.2 a 127.0.0.6${offset ? ' (portas + 10000)' : ''}. Varra 127.0.0.0/29 no Batedor. Ctrl+C para sair.`);
}
