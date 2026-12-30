import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { LIMITS, createScans, scanCsv } from '../server/scans.js';
import { createBatedorServer } from '../server/app.js';
import { startLab } from '../scripts/laboratorio.mjs';
import { main } from '../bin/batedor.js';

const OFFSET = 20_000; // laboratório em portas altas: não precisa de administrador
const lp = (p) => p + OFFSET;
const LAB_PORTS = [21, 22, 23, 25, 80, 139, 445, 3000, 3050, 3306, 3389, 6379, 9100].map(lp).join(',');
let lab;
let dir;

/** Sonda de mentira e determinística: as portas abertas de cada host são dadas na tabela. */
function fakeProbe(table, { delay = 0 } = {}) {
  return async (ip, port) => {
    if (delay) await new Promise((r) => setTimeout(r, delay));
    const host = table[ip];
    if (!host) return { port, state: 'filtrada', latencyMs: 1 };
    if (host.includes(port)) return { port, state: 'aberta', latencyMs: 1, service: null, guessed: true, banner: null };
    return { port, state: 'fechada', latencyMs: 1 };
  };
}

beforeAll(async () => {
  lab = await startLab({ offset: OFFSET });
  dir = mkdtempSync(path.join(tmpdir(), 'batedor-'));
});
afterAll(async () => {
  await lab.close();
  rmSync(dir, { recursive: true, force: true });
});

describe('varredura de verdade no laboratório (127.0.0.2–6)', () => {
  it('rede /29: descobre os hosts e identifica os serviços pela apresentação', async () => {
    const scans = createScans();
    const v = await scans.start({ alvo: '127.0.0.0/29', portas: LAB_PORTS, timeoutMs: 800 });
    expect(v).toMatchObject({ status: 'executando', target: { kind: 'rede', cidr: '127.0.0.0/29' }, ports: { count: 13 } });
    const done = await scans.wait(v.id);
    expect(done.status).toBe('concluida');
    const open = Object.fromEntries(done.hosts.map((h) => [h.ip, h.open.map((o) => o.port - OFFSET)]));
    expect(open).toMatchObject({
      '127.0.0.2': [22, 139, 445],
      '127.0.0.3': [80, 3050],
      '127.0.0.4': [23, 80, 9100],
      '127.0.0.5': [21, 25],
      '127.0.0.6': [3000, 3306, 6379],
    });
    const svc = (ip, port) => done.hosts.find((h) => h.ip === ip).open.find((o) => o.port === lp(port));
    expect(svc('127.0.0.2', 22)).toMatchObject({ service: 'SSH', product: 'OpenSSH', version: '8.2p1', guessed: false });
    expect(svc('127.0.0.3', 80)).toMatchObject({ service: 'HTTP', product: 'Microsoft-IIS', version: '10.0' });
    expect(svc('127.0.0.5', 21)).toMatchObject({ service: 'FTP', product: 'vsFTPd', version: '3.0.5' });
    expect(svc('127.0.0.6', 3306)).toMatchObject({ service: 'MySQL', version: '8.0.36' });
    expect(svc('127.0.0.6', 6379)).toMatchObject({ service: 'Redis' });
    expect(done.counts.aberta).toBe(13);
  });
});

describe('regras da varredura', () => {
  it('valida alvo, portas, limites e escopo', async () => {
    const scans = createScans({ probe: fakeProbe({}) });
    await expect(scans.start({ alvo: '', portas: '80' })).rejects.toThrow(/Informe o alvo/);
    await expect(scans.start({ alvo: '10.0.0.1', portas: '99999' })).rejects.toThrow(/não existe/);
    await expect(scans.start({ alvo: '10.0.0.1', portas: '80', timeoutMs: 5 })).rejects.toThrow(/"timeoutMs" deve ser um número inteiro de 100 a 10000/);
    await expect(scans.start({ alvo: '10.0.0.0/24', portas: 'bem-conhecidas,8000-8100' })).rejects.toThrow(/254 host\(s\) × 1\.125 portas = 285\.750 tentativas/);
    await expect(scans.start({ alvo: '8.8.8.8', portas: '53' })).rejects.toMatchObject({ reason: 'publico' });
    const publicOk = createScans({ allowPublic: true, probe: fakeProbe({ '8.8.8.8': [53] }) });
    await expect(publicOk.start({ alvo: '8.8.8.8', portas: '53' })).rejects.toMatchObject({ reason: 'autorizacao' });
    const v = await publicOk.start({ alvo: '8.8.8.8', portas: '53', autorizado: true });
    expect((await publicOk.wait(v.id)).public).toBe(true);
  });

  it('nome: resolve uma vez e varre o endereço resolvido; nome público é bloqueado', async () => {
    const seen = [];
    const probe = async (ip, port) => (seen.push(ip), { port, state: 'fechada', latencyMs: 1 });
    const scans = createScans({ probe, resolve: async (name) => (name === 'nas.lan' ? ['192.168.0.20', 'fd00::20'] : ['192.168.0.30', '200.200.1.1']) });
    const v = await scans.start({ alvo: 'nas.lan', portas: '80,443' });
    const done = await scans.wait(v.id);
    expect(done.addresses).toEqual(['192.168.0.20', 'fd00::20']);
    expect(new Set(seen)).toEqual(new Set(['192.168.0.20']));
    await expect(scans.start({ alvo: 'misto.lan', portas: '80' })).rejects.toThrow(/200\.200\.1\.1 é um endereço público/);
  });

  it('rede: só varre quem respondeu na descoberta (ou todos, se pedido)', async () => {
    const seen = new Set();
    const table = { '192.168.5.10': [22], '192.168.5.20': [3389, 445] };
    const base = fakeProbe(table);
    const scans = createScans({ probe: async (ip, port, o) => (o.banner !== false && seen.add(ip), base(ip, port)) });
    const done = await scans.wait((await scans.start({ alvo: '192.168.5.0/24', portas: '22,80,445,3389' })).id);
    expect(done.hosts.map((h) => [h.ip, h.open.map((o) => o.port)])).toEqual([
      ['192.168.5.10', [22]],
      ['192.168.5.20', [445, 3389]],
    ]);
    expect(done.silentHosts).toBe(252);
    expect([...seen].sort()).toEqual(['192.168.5.10', '192.168.5.20']); // a varredura completa só foi feita nos dois
    expect(done.hosts[1].open[0]).toMatchObject({ risk: 'alto', note: expect.stringMatching(/WannaCry/) });
    const all = await scans.wait((await scans.start({ alvo: '192.168.5.0/30', portas: '22', descobrir: false })).id);
    expect(all.hosts.map((h) => h.ip)).toEqual(['192.168.5.1', '192.168.5.2']);
  });

  it('compara com a anterior, guarda o histórico e lê de volta', async () => {
    const file = path.join(dir, 'historico.json');
    const table = { '10.1.1.1': [22, 80] };
    let now = new Date('2026-12-01T10:00:00Z');
    const scans = createScans({ probe: fakeProbe(table), historyFile: file, now: () => now });
    const first = await scans.wait((await scans.start({ alvo: '10.1.1.1', portas: '22,80,3389' })).id);
    expect(first.diff).toBeNull();
    table['10.1.1.1'] = [22, 3389];
    now = new Date('2026-12-08T10:00:00Z');
    const second = await scans.wait((await scans.start({ alvo: '10.1.1.1', portas: '22,80,3389' })).id);
    expect(second.diff).toEqual({ previousId: first.id, previousAt: '2026-12-01T10:00:00.000Z', opened: [{ ip: '10.1.1.1', port: 3389, service: 'RDP' }], closed: [{ ip: '10.1.1.1', port: 80, service: 'HTTP' }] });
    // portas que não foram varridas agora não contam como "fechou"
    now = new Date('2026-12-09T10:00:00Z');
    const partial = await scans.wait((await scans.start({ alvo: '10.1.1.1', portas: '22' })).id);
    expect(partial.diff.closed).toEqual([]);
    const saved = JSON.parse(readFileSync(file, 'utf8'));
    expect(saved.map((s) => s.id)).toEqual([first.id, second.id, partial.id]);
    const reopened = createScans({ probe: fakeProbe(table), historyFile: file });
    await reopened.loadHistory();
    expect(reopened.list().map((s) => s.id)).toEqual([partial.id, second.id, first.id]);
    expect(reopened.get(first.id).hosts[0]).toMatchObject({ closed: '3389', open: [{ port: 22 }, { port: 80 }] });
    table['10.1.1.1'] = [22];
    const third = await reopened.wait((await reopened.start({ alvo: '10.1.1.1', portas: '22,80,3389' })).id);
    expect(third.diff).toMatchObject({ previousId: partial.id, closed: [] }); // compara com a última do arquivo (que só tinha a 22)
    await reopened.remove(first.id);
    expect(() => reopened.get(first.id)).toThrow(/não encontrada/);
  });

  it('cancelar, limite de varreduras simultâneas e CSV', async () => {
    const scans = createScans({ probe: fakeProbe({ '10.2.2.2': [80] }, { delay: 5 }) });
    const a = await scans.start({ alvo: '10.2.2.2', portas: '1-2000', concorrencia: 2 });
    const b = await scans.start({ alvo: '10.2.2.3', portas: '1-2000', concorrencia: 2 });
    await expect(scans.start({ alvo: '10.2.2.4', portas: '80' })).rejects.toThrow(new RegExp(`Já há ${LIMITS.maxRunning} varreduras`));
    await expect(scans.remove(a.id)).rejects.toThrow(/Cancele/);
    scans.cancel(a.id);
    scans.cancel(b.id);
    const ca = await scans.wait(a.id);
    expect(ca.status).toBe('cancelada');
    expect(ca.progress.done).toBeLessThan(2000);
    expect(() => scans.cancel(a.id)).toThrow(/já terminou/);
    const done = await createScans({ probe: fakeProbe({ '10.3.3.3': [445] }) }).start({ alvo: '10.3.3.3', portas: '440-446' });
    const view = await (async () => {
      const s = createScans({ probe: fakeProbe({ '10.3.3.3': [445] }) });
      return s.wait((await s.start({ alvo: '10.3.3.3', portas: '440-446' })).id);
    })();
    expect(done.status).toBe('executando');
    const csv = scanCsv(view);
    expect(csv.startsWith('﻿host;porta;estado;servico')).toBe(true);
    expect(csv).toMatch(/10\.3\.3\.3;445;aberta;SMB \(provável\);;;;alto;/);
    expect(csv).toMatch(/10\.3\.3\.3;440-444, 446;fechada/);
  });
});

describe('API', () => {
  let server;
  let base;
  let scans;
  const call = (p, init = {}) => fetch(base + p, { ...init, headers: { 'Content-Type': 'application/json', ...init.headers } });

  beforeAll(async () => {
    scans = createScans({ probe: fakeProbe({ '192.168.9.9': [22, 3306] }, { delay: 3 }) });
    server = createBatedorServer({ scans, heartbeatMs: 50 });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    base = `http://127.0.0.1:${server.address().port}`;
  });
  afterAll(() => new Promise((r) => server.close(r)));

  it('configuração e erros com mensagem', async () => {
    const config = await (await call('/api/config')).json();
    expect(config).toMatchObject({ allowPublic: false, keyRequired: false, presets: { comuns: { count: 100 }, todas: { count: 65535 } } });
    const bad = await call('/api/varreduras', { method: 'POST', body: JSON.stringify({ alvo: '1.1.1.1', portas: '80' }) });
    expect(bad.status).toBe(422);
    expect(await bad.json()).toMatchObject({ error: { code: 'validation_failed', details: { reason: 'publico' } } });
    expect((await call('/api/varreduras/nao-existe')).status).toBe(404);
  });

  it('acompanha ao vivo (eventos) e baixa o relatório', async () => {
    const res = await call('/api/varreduras', { method: 'POST', body: JSON.stringify({ alvo: '192.168.9.9', portas: '20-40,3300-3310', concorrencia: 4 }) });
    expect(res.status).toBe(202);
    const scan = await res.json();
    expect(res.headers.get('location')).toBe(`/api/varreduras/${scan.id}`);
    const stream = await call(`/api/varreduras/${scan.id}/eventos`);
    expect(stream.headers.get('content-type')).toMatch(/text\/event-stream/);
    const text = await stream.text(); // termina sozinho no "fim"
    const events = [...text.matchAll(/^event: (\w+)$/gm)].map((m) => m[1]);
    expect(events[0]).toBe('inicio');
    expect(events.filter((e) => e === 'aberta')).toHaveLength(2);
    expect(events.at(-1)).toBe('fim');
    const final = JSON.parse(text.trim().split('\n').at(-1).replace(/^data: /, ''));
    expect(final).toMatchObject({ status: 'concluida', counts: { aberta: 2, fechada: 30 } });
    const csv = await call(`/api/varreduras/${scan.id}/relatorio.csv`);
    expect(csv.headers.get('content-disposition')).toMatch(/varredura-192\.168\.9\.9-\d{4}-\d{2}-\d{2}\.csv/);
    expect(await csv.text()).toMatch(/192\.168\.9\.9;3306;aberta;MySQL\/MariaDB \(provável\)/);
    const list = await (await call('/api/varreduras')).json();
    expect(list[0]).toMatchObject({ id: scan.id, openCount: 2, hostsCount: 1 });
    expect((await call(`/api/varreduras/${scan.id}/cancelar`, { method: 'POST' })).status).toBe(409);
    expect((await call(`/api/varreduras/${scan.id}`, { method: 'DELETE' })).status).toBe(204);
  });

  it('com ADMIN_KEY, exige a chave', async () => {
    const locked = createBatedorServer({ scans: createScans(), adminKey: 'chave-de-teste-bem-longa' });
    await new Promise((r) => locked.listen(0, '127.0.0.1', r));
    const url = `http://127.0.0.1:${locked.address().port}/api/config`;
    expect((await fetch(url)).status).toBe(401);
    expect((await fetch(url, { headers: { 'X-Api-Key': 'errada' } })).status).toBe(401);
    expect((await fetch(url, { headers: { 'X-Api-Key': 'chave-de-teste-bem-longa' } })).status).toBe(200);
    await new Promise((r) => locked.close(r));
  });
});

describe('linha de comando', () => {
  const run = async (argv) => {
    const out = [];
    const code = await main(argv, { log: (s) => out.push(s), err: () => {}, historyFile: null });
    return { code, out: out.join('\n') };
  };

  it('varre o laboratório e mostra serviços e riscos', async () => {
    const r = await run(['127.0.0.2', '-p', `${lp(22)},${lp(139)},${lp(445)},${lp(80)}`, '-t', '800']);
    expect(r.code).toBe(0);
    expect(r.out).toMatch(new RegExp(`${lp(22)}\\s+SSH\\s+OpenSSH 8\\.2p1`));
    expect(r.out).toMatch(/1 fechada\(s\)/);
  });

  it('JSON, CSV e recusas', async () => {
    const csv = path.join(dir, 'r.csv');
    const r = await run(['127.0.0.6', '-p', String(lp(3306)), '--json', '--csv', csv]);
    expect(JSON.parse(r.out).hosts[0].open[0]).toMatchObject({ service: 'MySQL', version: '8.0.36' });
    expect(readFileSync(csv, 'utf8')).toMatch(/aberta;MySQL/);
    const pub = await run(['8.8.8.8']);
    expect(pub).toMatchObject({ code: 2, out: '8.8.8.8 é um endereço público (internet). Use --autorizado se tiver autorização por escrito do dono.' });
    expect((await run(['10.0.0.1', '10.0.0.2'])).code).toBe(2);
    expect((await run(['-h'])).out).toMatch(/^Uso:/);
  });
});
