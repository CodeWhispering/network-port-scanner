import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { EventEmitter } from 'node:events';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import tls from 'node:tls';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { probePort, runPool, stateFromError } from '../server/scanner.js';

const servers = [];
const listen = (server, port = 0) => new Promise((resolve) => server.listen(port, '127.0.0.1', () => resolve(server.address().port)));
let ports;
let freePort;
let certDir;

// certificado autoassinado de teste, gerado na hora (nada de chave privada no repositório)
const hasOpenssl = (() => {
  try {
    execFileSync('openssl', ['version'], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
})();

beforeAll(async () => {
  const quiet = (s) => s.on('error', () => {}); // o Batedor fecha a conexão sem cerimônia
  const ssh = net.createServer((s) => quiet(s).write('SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n'));
  const web = http.createServer((req, res) => {
    res.writeHead(200, { Server: 'nginx/1.24.0', 'X-Powered-By': 'PHP/8.3.6' });
    res.end();
  });
  const silent = net.createServer(quiet);
  const closer = net.createServer((s) => quiet(s).destroy());
  ports = { ssh: await listen(ssh), web: await listen(web), silent: await listen(silent), closer: await listen(closer) };
  servers.push(ssh, web, silent, closer);
  const tmp = net.createServer();
  freePort = await listen(tmp);
  await new Promise((r) => tmp.close(r)); // porta livre de verdade: ninguém escuta → fechada
  if (hasOpenssl) {
    certDir = mkdtempSync(path.join(tmpdir(), 'batedor-cert-'));
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', path.join(certDir, 'k.pem'), '-out', path.join(certDir, 'c.pem'), '-days', '2', '-subj', '/CN=intranet.teste'], { stdio: 'ignore' });
    const secure = tls.createServer({ key: readFileSync(path.join(certDir, 'k.pem')), cert: readFileSync(path.join(certDir, 'c.pem')) }, (s) => {
      s.once('data', () => s.end('HTTP/1.1 200 OK\r\nServer: Caddy\r\n\r\n'));
    });
    secure.on('tlsClientError', () => {});
    ports.tls = await listen(secure);
    servers.push(secure);
  }
});
afterAll(() => {
  for (const s of servers) s.close();
  if (certDir) rmSync(certDir, { recursive: true, force: true });
});

describe('uma porta', () => {
  it('aberta com apresentação (SSH)', async () => {
    const r = await probePort('127.0.0.1', ports.ssh, { timeout: 1000, bannerWait: 300 });
    expect(r).toMatchObject({ state: 'aberta', service: 'SSH', guessed: false, product: 'OpenSSH', version: '9.6p1', banner: 'SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13' });
    expect(r.latencyMs).toBeGreaterThanOrEqual(0);
  });

  it('aberta sem apresentação: pergunta como HTTP', async () => {
    const r = await probePort('127.0.0.1', ports.web, { timeout: 1000, bannerWait: 300 });
    expect(r).toMatchObject({ state: 'aberta', service: 'HTTP', product: 'nginx', version: '1.24.0', detail: 'HTTP 200 OK · X-Powered-By: PHP/8.3.6' });
  });

  it('aberta e muda: fica com o serviço provável pela porta (ou nenhum)', async () => {
    const r = await probePort('127.0.0.1', ports.silent, { timeout: 500, bannerWait: 150 });
    expect(r).toMatchObject({ state: 'aberta', guessed: true, banner: null });
    const quick = await probePort('127.0.0.1', ports.closer, { timeout: 500, bannerWait: 150 });
    expect(quick.state).toBe('aberta');
  });

  it.runIf(hasOpenssl)('TLS: protocolo, certificado e o HTTP por dentro', async () => {
    const r = await probePort('127.0.0.1', ports.tls, { timeout: 1000, bannerWait: 200, hostname: 'intranet.teste' });
    expect(r).toMatchObject({ state: 'aberta', service: 'HTTPS', product: 'Caddy', guessed: false });
    expect(r.tls).toMatchObject({ subject: 'intranet.teste', selfSigned: true });
    expect(r.tls.protocol).toMatch(/^TLSv1\.[23]$/);
  });

  it('fechada (ninguém escuta) e sem ler apresentação', async () => {
    expect(await probePort('127.0.0.1', freePort, { timeout: 1000 })).toMatchObject({ port: freePort, state: 'fechada', code: 'ECONNREFUSED' });
    const r = await probePort('127.0.0.1', ports.ssh, { banner: false });
    expect(r).toMatchObject({ state: 'aberta', banner: null, guessed: true });
  });

  it('filtrada: sem resposta até o tempo limite', async () => {
    // um socket que nunca conecta (como um firewall que descarta) — não há como forçar isso no loopback
    const sockets = [];
    const connect = () => {
      const s = new EventEmitter();
      s.destroy = () => (s.destroyed = true);
      sockets.push(s);
      return s;
    };
    const t = Date.now();
    const r = await probePort('192.168.0.250', 445, { timeout: 120, connect });
    expect(r.state).toBe('filtrada');
    expect(Date.now() - t).toBeGreaterThanOrEqual(110);
    expect(sockets[0].destroyed).toBe(true);
  });

  it('erros do sistema viram estados', () => {
    expect(['ECONNREFUSED', 'ECONNRESET', 'ETIMEDOUT', 'EHOSTUNREACH', 'ENETUNREACH', 'EACCES', 'EWHATEVER'].map((code) => stateFromError({ code }))).toEqual(['fechada', 'fechada', 'filtrada', 'inalcancavel', 'inalcancavel', 'bloqueada', 'erro']);
  });
});

describe('fila', () => {
  it('respeita o limite de conexões ao mesmo tempo e para no cancelamento', async () => {
    let now = 0;
    let max = 0;
    const done = [];
    await runPool(
      Array.from({ length: 50 }, (_, i) => i),
      async (i) => {
        now++;
        max = Math.max(max, now);
        await new Promise((r) => setTimeout(r, 2));
        now--;
        done.push(i);
      },
      { concurrency: 7 },
    );
    expect(max).toBe(7);
    expect(done).toHaveLength(50);
    const controller = new AbortController();
    const seen = [];
    await runPool(
      Array.from({ length: 100 }, (_, i) => i),
      async (i) => {
        seen.push(i);
        if (i === 10) controller.abort();
        await new Promise((r) => setTimeout(r, 1));
      },
      { concurrency: 3, signal: controller.signal },
    );
    expect(seen.length).toBeLessThan(20);
  });
});
