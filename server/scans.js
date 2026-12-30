// Varreduras: valida o pedido, confere o escopo (rede local × pública), executa em segundo plano
// avisando o andamento, compara com a varredura anterior do mesmo alvo e guarda o histórico.
import { randomUUID } from 'node:crypto';
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import { lookup } from 'node:dns/promises';
import { ScopeError, checkScope, parseTarget } from '../shared/scope.js';
import { PortSpecError, compactPorts, parsePorts, serviceFor } from '../shared/ports.js';
import { DISCOVERY_PORTS, probePort, runPool } from './scanner.js';

export class ValidationError extends Error {}
export class NotFoundError extends Error {}
export class StateError extends Error {}

export const LIMITS = { maxProbes: 70_000, minTimeout: 100, maxTimeout: 10_000, maxConcurrency: 500, maxRunning: 2, historySize: 30 };

const int = (v, name, min, max, fallback) => {
  if (v === undefined || v === null || v === '') return fallback;
  const n = Number(v);
  if (!Number.isInteger(n) || n < min || n > max) throw new ValidationError(`"${name}" deve ser um número inteiro de ${min} a ${max}.`);
  return n;
};

/** Resolve um nome para IPs (IPv4 primeiro). */
export async function resolveName(name) {
  try {
    const all = await lookup(name, { all: true, verbatim: false });
    return [...new Set(all.map((a) => a.address))].sort((a, b) => Number(b.includes('.')) - Number(a.includes('.')));
  } catch (error) {
    if (error.code === 'ENOTFOUND' || error.code === 'EAI_NONAME') throw new ValidationError(`Não achei o endereço de "${name}" (o nome não existe ou o DNS não respondeu).`);
    throw new ValidationError(`Erro ao resolver "${name}": ${error.code ?? error.message}.`);
  }
}

/**
 * @param {object} o
 * @param {boolean} [o.allowPublic] PERMITIR_ALVOS_PUBLICOS=1
 * @param {string|null} [o.historyFile]
 * @param {(name: string) => Promise<string[]>} [o.resolve]
 * @param {typeof probePort} [o.probe]
 */
export function createScans({ allowPublic = false, historyFile = null, resolve = resolveName, probe = probePort, now = () => new Date() } = {}) {
  const scans = new Map(); // id → varredura (as em andamento e o histórico)
  const listeners = new Map(); // id → Set(fn)

  const emit = (scan, type, data) => {
    for (const fn of listeners.get(scan.id) ?? []) fn(type, data);
  };

  function summary(scan) {
    const { hosts, ...rest } = view(scan);
    return { ...rest, hostsCount: hosts.length, openCount: hosts.reduce((s, h) => s + h.open.length, 0) };
  }

  /** Forma pública (JSON) da varredura. */
  function view(scan) {
    return {
      id: scan.id,
      target: scan.target,
      addresses: scan.addresses,
      public: scan.public,
      ports: { spec: scan.ports.spec, count: scan.ports.list.length, compact: compactPorts(scan.ports.list) },
      options: scan.options,
      status: scan.status,
      phase: scan.phase,
      startedAt: scan.startedAt,
      finishedAt: scan.finishedAt,
      durationMs: scan.finishedAt ? new Date(scan.finishedAt) - new Date(scan.startedAt) : null,
      progress: { ...scan.progress },
      counts: { ...scan.counts },
      hosts: [...scan.hosts.values()]
        .filter((h) => h.alive !== false || scan.target.kind !== 'rede')
        .map((h) => ({
          ip: h.ip,
          name: h.name,
          alive: h.alive,
          open: [...h.open].sort((a, b) => a.port - b.port),
          closed: compactPorts(h.closed),
          closedCount: h.closed.length,
          filtered: compactPorts(h.filtered),
          filteredCount: h.filtered.length,
          other: h.other.sort((a, b) => a.port - b.port),
        })),
      silentHosts: scan.target.kind === 'rede' ? [...scan.hosts.values()].filter((h) => h.alive === false).length : 0,
      diff: scan.diff,
      error: scan.error,
    };
  }

  async function saveHistory() {
    if (!historyFile) return;
    const finished = [...scans.values()].filter((s) => s.finishedAt).slice(-LIMITS.historySize).map(view);
    await mkdir(dirname(historyFile), { recursive: true });
    const tmp = `${historyFile}.tmp`;
    await writeFile(tmp, JSON.stringify(finished, null, 1));
    await rename(tmp, historyFile);
  }

  async function loadHistory() {
    if (!historyFile) return;
    let data;
    try {
      data = JSON.parse(await readFile(historyFile, 'utf8'));
    } catch {
      return;
    }
    for (const v of Array.isArray(data) ? data : []) {
      if (!v?.id || !v.finishedAt) continue;
      const hosts = new Map(
        (v.hosts ?? []).map((h) => [h.ip, { ip: h.ip, name: h.name, alive: h.alive, open: h.open ?? [], closed: expand(h.closed), filtered: expand(h.filtered), other: h.other ?? [] }]),
      );
      scans.set(v.id, { ...v, ports: { spec: v.ports.spec, list: expand(v.ports.compact) }, hosts, controller: null });
    }
  }
  const expand = (compact) =>
    String(compact ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
      .flatMap((r) => {
        const [a, b] = r.split('-').map(Number);
        return Array.from({ length: (b ?? a) - a + 1 }, (_, i) => a + i);
      });

  /** Compara com a última varredura concluída do mesmo alvo: o que abriu e o que fechou. */
  function computeDiff(scan) {
    const previous = [...scans.values()]
      .filter((s) => s !== scan && s.status === 'concluida' && s.target.input.toLowerCase() === scan.target.input.toLowerCase())
      .sort((a, b) => new Date(b.finishedAt) - new Date(a.finishedAt))[0];
    if (!previous) return null;
    const scannedNow = new Set(scan.ports.list);
    const opened = [];
    const closed = [];
    for (const h of scan.hosts.values()) {
      const before = previous.hosts.get(h.ip);
      const beforeOpen = new Set((before?.open ?? []).map((o) => o.port));
      const nowOpen = new Set(h.open.map((o) => o.port));
      for (const p of nowOpen) if (!beforeOpen.has(p)) opened.push({ ip: h.ip, port: p, service: h.open.find((o) => o.port === p).service });
      for (const p of beforeOpen) if (!nowOpen.has(p) && scannedNow.has(p)) closed.push({ ip: h.ip, port: p, service: before.open.find((o) => o.port === p).service });
    }
    return { previousId: previous.id, previousAt: previous.finishedAt, opened, closed };
  }

  async function run(scan) {
    const { options } = scan;
    const signal = scan.controller.signal;
    let lastProgress = 0;
    const progress = (force = false) => {
      const t = Date.now();
      if (!force && t - lastProgress < 250) return;
      lastProgress = t;
      emit(scan, 'progresso', { phase: scan.phase, progress: scan.progress, counts: scan.counts });
    };
    try {
      let hosts = [...scan.hosts.values()];
      // 1) numa rede inteira, primeiro descobre quem responde (poupa esperar o tempo limite em 254 hosts desligados)
      if (scan.target.kind === 'rede' && options.discover) {
        scan.phase = 'descoberta';
        scan.progress = { done: 0, total: hosts.length * DISCOVERY_PORTS.length };
        progress(true);
        const tasks = hosts.flatMap((h) => DISCOVERY_PORTS.map((port) => ({ h, port })));
        await runPool(
          tasks,
          async ({ h, port }) => {
            if (h.alive) {
              scan.progress.done += 1;
              return;
            }
            const r = await probe(h.ip, port, { timeout: options.timeoutMs, banner: false });
            if (r.state === 'aberta' || r.state === 'fechada') {
              if (!h.alive) emit(scan, 'host', { ip: h.ip });
              h.alive = true;
            }
            scan.progress.done += 1;
            progress();
          },
          { concurrency: options.concurrency, signal },
        );
        for (const h of hosts) h.alive ??= false;
        hosts = hosts.filter((h) => h.alive);
      }
      // 2) a varredura das portas
      scan.phase = 'varredura';
      const tasks = hosts.flatMap((h) => scan.ports.list.map((port) => ({ h, port })));
      scan.progress = { done: 0, total: tasks.length };
      progress(true);
      await runPool(
        tasks,
        async ({ h, port }) => {
          const r = await probe(h.ip, port, { timeout: options.timeoutMs, banner: options.banners, hostname: scan.target.name ?? null });
          scan.counts[r.state] = (scan.counts[r.state] ?? 0) + 1;
          scan.progress.done += 1;
          if (r.state === 'aberta') {
            const known = serviceFor(port);
            const entry = { ...r, service: r.service ?? known?.name ?? null, about: known?.about ?? null, risk: known?.risk ?? null, note: known?.note ?? null };
            h.open.push(entry);
            h.alive = true;
            emit(scan, 'aberta', { ip: h.ip, ...entry });
          } else if (r.state === 'fechada') {
            h.closed.push(port);
            h.alive = true;
          } else if (r.state === 'filtrada') h.filtered.push(port);
          else h.other.push({ port, state: r.state, code: r.code ?? null });
          progress();
        },
        { concurrency: options.concurrency, signal },
      );
      scan.status = signal.aborted ? 'cancelada' : 'concluida';
    } catch (error) {
      scan.status = 'erro';
      scan.error = error.message;
    }
    scan.phase = null;
    scan.finishedAt = now().toISOString();
    if (scan.status === 'concluida') scan.diff = computeDiff(scan);
    scan.controller = null;
    try {
      await saveHistory();
    } catch (error) {
      console.error('Não deu para gravar o histórico:', error.message);
    }
    emit(scan, 'fim', view(scan));
    listeners.delete(scan.id);
  }

  return {
    loadHistory,
    get allowPublic() {
      return allowPublic;
    },

    /** Valida e inicia. Devolve a varredura (já em andamento). */
    async start(input = {}) {
      let target;
      let ports;
      try {
        target = parseTarget(input.alvo);
        ports = parsePorts(input.portas ?? 'comuns');
      } catch (error) {
        if (error instanceof ScopeError || error instanceof PortSpecError) throw new ValidationError(error.message);
        throw error;
      }
      const options = {
        timeoutMs: int(input.timeoutMs, 'timeoutMs', LIMITS.minTimeout, LIMITS.maxTimeout, 1000),
        concurrency: int(input.concorrencia, 'concorrencia', 1, LIMITS.maxConcurrency, 100),
        banners: input.banners !== false,
        discover: input.descobrir !== false,
      };
      let hosts = target.hosts;
      let addresses = target.hosts;
      if (target.kind === 'nome') {
        addresses = await resolve(target.name);
        if (!addresses.length) throw new ValidationError(`"${target.name}" não tem endereço.`);
        hosts = [addresses[0]]; // varre o endereço resolvido agora (o nome não é resolvido de novo no meio)
      }
      let scope;
      try {
        scope = checkScope(addresses, { authorized: input.autorizado === true, allowPublic });
      } catch (error) {
        if (error instanceof ScopeError) {
          const e = new ValidationError(error.message);
          e.reason = error.cause;
          throw e;
        }
        throw error;
      }
      const total = hosts.length * ports.length;
      if (total > LIMITS.maxProbes) throw new ValidationError(`${hosts.length} host(s) × ${ports.length.toLocaleString('pt-BR')} portas = ${total.toLocaleString('pt-BR')} tentativas; o limite é ${LIMITS.maxProbes.toLocaleString('pt-BR')}. Diminua as portas ou a rede.`);
      const running = [...scans.values()].filter((s) => s.status === 'executando').length;
      if (running >= LIMITS.maxRunning) throw new StateError(`Já há ${running} varreduras em andamento; espere uma terminar ou cancele.`);

      const scan = {
        id: randomUUID(),
        target: { input: String(input.alvo).trim(), kind: target.kind, ...(target.cidr ? { cidr: target.cidr } : {}), ...(target.name ? { name: target.name } : {}) },
        addresses,
        public: scope.public,
        ports: { spec: String(input.portas ?? 'comuns'), list: ports },
        options,
        status: 'executando',
        phase: 'preparando',
        startedAt: now().toISOString(),
        finishedAt: null,
        progress: { done: 0, total },
        counts: {},
        hosts: new Map(hosts.map((ip) => [ip, { ip, name: target.name ?? null, alive: undefined, open: [], closed: [], filtered: [], other: [] }])),
        diff: null,
        error: null,
        controller: new AbortController(),
      };
      scans.set(scan.id, scan);
      // mantém o histórico limitado (as em andamento nunca saem)
      const finished = [...scans.values()].filter((s) => s.finishedAt);
      for (const old of finished.slice(0, Math.max(0, finished.length - LIMITS.historySize))) scans.delete(old.id);
      scan.done = run(scan);
      return view(scan);
    },

    list() {
      return [...scans.values()].sort((a, b) => new Date(b.startedAt) - new Date(a.startedAt)).map(summary);
    },

    get(id) {
      const scan = scans.get(id);
      if (!scan) throw new NotFoundError('Varredura não encontrada.');
      return view(scan);
    },

    /** Espera terminar (usado nos testes e na linha de comando). */
    async wait(id) {
      const scan = scans.get(id);
      if (!scan) throw new NotFoundError('Varredura não encontrada.');
      await scan.done;
      return view(scan);
    },

    cancel(id) {
      const scan = scans.get(id);
      if (!scan) throw new NotFoundError('Varredura não encontrada.');
      if (scan.status !== 'executando') throw new StateError('Esta varredura já terminou.');
      scan.controller.abort();
      return view(scan);
    },

    async remove(id) {
      const scan = scans.get(id);
      if (!scan) throw new NotFoundError('Varredura não encontrada.');
      if (scan.status === 'executando') throw new StateError('Cancele a varredura antes de apagar.');
      scans.delete(id);
      await saveHistory();
    },

    /** Inscreve para receber os eventos; devolve a função para cancelar a inscrição. */
    subscribe(id, fn) {
      const scan = scans.get(id);
      if (!scan) throw new NotFoundError('Varredura não encontrada.');
      if (scan.status !== 'executando') {
        fn('fim', view(scan));
        return () => {};
      }
      if (!listeners.has(id)) listeners.set(id, new Set());
      listeners.get(id).add(fn);
      return () => listeners.get(id)?.delete(fn);
    },

    /** Cancela tudo (ao desligar o servidor). */
    async shutdown() {
      const running = [...scans.values()].filter((s) => s.status === 'executando');
      for (const s of running) s.controller.abort();
      await Promise.all(running.map((s) => s.done));
    },
  };
}

/** Relatório CSV (abre no Excel): uma linha por porta aberta. */
export function scanCsv(view) {
  const esc = (v) => {
    const s = String(v ?? '');
    const safe = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
    return /[;"\n\r]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
  };
  const rows = [['host', 'porta', 'estado', 'servico', 'produto', 'versao', 'detalhe', 'risco', 'observacao', 'latencia_ms', 'apresentacao']];
  for (const h of view.hosts) {
    for (const o of h.open) rows.push([h.ip, o.port, 'aberta', `${o.service ?? ''}${o.guessed && o.service ? ' (provável)' : ''}`, o.product ?? '', o.version ?? '', o.detail ?? '', o.risk ?? '', o.note ?? '', o.latencyMs, o.banner ?? '']);
    if (h.filteredCount) rows.push([h.ip, h.filtered, 'filtrada', '', '', '', '', '', '', '', '']);
    if (h.closedCount) rows.push([h.ip, h.closed, 'fechada', '', '', '', '', '', '', '', '']);
  }
  return `﻿${rows.map((r) => r.map(esc).join(';')).join('\r\n')}\r\n`;
}
