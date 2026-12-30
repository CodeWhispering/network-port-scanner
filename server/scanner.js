// Varredura TCP "connect": abre uma conexão normal em cada porta (como um navegador faria) e
// vê o que acontece. Não manda pacotes forjados, não precisa de administrador e é o que o
// `nmap -sT` faz.
//
//   conectou            → aberta     (lê a apresentação do serviço, se houver)
//   recusou (RST)       → fechada    (o host está lá, mas nada escuta na porta)
//   sem resposta        → filtrada   (firewall descartando, ou host desligado)
//   rota inexistente    → inalcançável
import net from 'node:net';
import tls from 'node:tls';
import { cleanBanner, httpProbe, identify } from './banner.js';
import { serviceFor } from '../shared/ports.js';

export const STATE_LABELS = { aberta: 'Aberta', fechada: 'Fechada', filtrada: 'Filtrada', inalcancavel: 'Inalcançável', bloqueada: 'Bloqueada aqui', erro: 'Erro' };

export function stateFromError(error) {
  switch (error?.code) {
    case 'ECONNREFUSED':
    case 'ECONNRESET':
      return 'fechada';
    case 'ETIMEDOUT':
      return 'filtrada';
    case 'EHOSTUNREACH':
    case 'ENETUNREACH':
    case 'EHOSTDOWN':
    case 'ENETDOWN':
    case 'EADDRNOTAVAIL':
      return 'inalcancavel';
    case 'EACCES':
    case 'EPERM':
      return 'bloqueada'; // firewall deste computador (ou antivírus) impediu a conexão
    default:
      return 'erro';
  }
}

/** Lê o que o socket mandar até `wait` ms (ou até parar de chegar dados por 150 ms). */
function collect(socket, wait, limit = 4096) {
  return new Promise((resolve) => {
    const chunks = [];
    let size = 0;
    let idle;
    const done = () => {
      clearTimeout(timer);
      clearTimeout(idle);
      socket.off('data', onData);
      socket.off('close', done);
      socket.off('error', done);
      resolve(Buffer.concat(chunks));
    };
    const onData = (d) => {
      chunks.push(d);
      size += d.length;
      if (size >= limit) return done();
      clearTimeout(idle);
      idle = setTimeout(done, 150);
    };
    const timer = setTimeout(done, wait);
    socket.on('data', onData);
    socket.on('close', done);
    socket.on('error', done);
  });
}

function connectTcp(connect, host, port, timeout) {
  return new Promise((resolve) => {
    const started = performance.now();
    const socket = connect({ host, port });
    // erros depois de conectar (RST no meio da leitura) não podem derrubar o processo
    socket.on('error', () => {});
    let settled = false;
    const finish = (r) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ ...r, latencyMs: Math.round(performance.now() - started) });
    };
    const timer = setTimeout(() => {
      socket.destroy();
      finish({ state: 'filtrada' });
    }, timeout);
    socket.once('connect', () => finish({ state: 'aberta', socket }));
    socket.once('error', (error) => {
      socket.destroy();
      finish({ state: stateFromError(error), code: error.code });
    });
  });
}

/** Tenta um aperto de mão TLS (para portas que não falam nada em texto). */
function tryTls(tlsConnect, host, port, timeout, servername) {
  return new Promise((resolve) => {
    const socket = tlsConnect({ host, port, servername, rejectUnauthorized: false, ALPNProtocols: ['http/1.1'] });
    socket.on('error', () => {});
    const timer = setTimeout(() => {
      socket.destroy();
      resolve(null);
    }, timeout);
    socket.once('secureConnect', async () => {
      clearTimeout(timer);
      const cert = socket.getPeerCertificate();
      const info = {
        protocol: socket.getProtocol(),
        subject: cert?.subject?.CN ?? null,
        issuer: cert?.issuer?.O ?? cert?.issuer?.CN ?? null,
        validTo: cert?.valid_to ? new Date(cert.valid_to).toISOString() : null,
        selfSigned: Boolean(cert?.subject && cert?.issuer && JSON.stringify(cert.subject) === JSON.stringify(cert.issuer)),
      };
      socket.write(httpProbe(servername ?? host));
      const reply = await collect(socket, Math.min(timeout, 2000));
      socket.destroy();
      resolve({ tls: info, reply });
    });
    socket.once('error', () => {
      clearTimeout(timer);
      socket.destroy();
      resolve(null);
    });
  });
}

/**
 * Testa uma porta. `connect`/`tlsConnect` podem ser trocados nos testes.
 * Opções: timeout (conexão), banner (ler a apresentação), bannerWait, hostname (para o SNI/Host).
 */
export async function probePort(host, port, { timeout = 1000, banner = true, bannerWait = 800, hostname = null, connect = net.connect, tlsConnect = tls.connect } = {}) {
  const r = await connectTcp(connect, host, port, timeout);
  const base = { port, state: r.state, latencyMs: r.latencyMs, ...(r.code ? { code: r.code } : {}) };
  const known = serviceFor(port);
  if (r.state !== 'aberta') return base;
  const result = { ...base, service: known?.name ?? null, guessed: true, banner: null };
  if (!banner) {
    r.socket.destroy();
    return result;
  }
  try {
    // 1) alguns serviços se apresentam sozinhos (SSH, FTP, SMTP, MySQL…)
    let bytes = HTTP_FIRST.has(port) ? Buffer.alloc(0) : await collect(r.socket, bannerWait);
    let probe = null;
    // 2) se não, pergunta como HTTP
    if (!bytes.length && !r.socket.destroyed) {
      r.socket.write(httpProbe(hostname ?? host));
      probe = 'http';
      bytes = await collect(r.socket, bannerWait);
    }
    r.socket.destroy();
    let found = identify(bytes, { probe });
    if (bytes.length) result.banner = cleanBanner(bytes.subarray(0, 512));
    // 3) se nada fez sentido, pode ser TLS (HTTPS, IMAPS…)
    if (!found) {
      const t = await tryTls(tlsConnect, host, port, Math.max(timeout, 1500), hostname && !net.isIP(hostname) ? hostname : undefined);
      if (t) {
        result.tls = t.tls;
        found = identify(t.reply, { probe: 'https' }) ?? { service: `TLS (${t.tls.protocol})`, product: null, version: null, detail: null };
        if (t.reply.length) result.banner = cleanBanner(t.reply.subarray(0, 512));
      }
    }
    if (found) {
      result.service = found.service;
      result.guessed = false;
      result.product = found.product ?? null;
      result.version = found.version ?? null;
      result.detail = found.detail ?? null;
    }
  } catch {
    r.socket.destroy();
  }
  return result;
}

// Portas onde quase sempre há um servidor web: a pergunta HTTP vai direto, sem esperar apresentação.
const HTTP_FIRST = new Set([80, 81, 591, 3000, 4200, 5000, 5173, 8000, 8008, 8080, 8081, 8888, 9000, 9090]);

/** Portas usadas para descobrir se um host existe antes da varredura completa (redes inteiras). */
export const DISCOVERY_PORTS = [22, 80, 135, 139, 443, 445, 3389, 8080];

/**
 * Executa as tentativas com no máximo `concurrency` conexões ao mesmo tempo.
 * `tasks` é uma lista de { host, port }. Para no `signal`.
 */
export async function runPool(tasks, worker, { concurrency = 100, signal } = {}) {
  let next = 0;
  const lanes = Array.from({ length: Math.min(concurrency, tasks.length) }, async () => {
    while (next < tasks.length && !signal?.aborted) {
      const task = tasks[next++];
      await worker(task);
    }
  });
  await Promise.all(lanes);
}
