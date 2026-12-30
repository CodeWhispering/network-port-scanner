#!/usr/bin/env node
/**
 * Batedor na linha de comando: a mesma varredura do painel, sem servidor.
 *
 *   npm run batedor -- 192.168.0.10
 *   npm run batedor -- 192.168.0.0/24 -p windows
 *   npm run batedor -- servidor.local -p 1-1024 --csv relatorio.csv
 *
 * Alvo público só com --autorizado (declara que você tem autorização do dono).
 * Códigos de saída: 0 terminou · 1 cancelada (Ctrl+C) · 2 erro no pedido.
 */
import { realpathSync } from 'node:fs';
import { writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createScans, scanCsv, ValidationError, StateError } from '../server/scans.js';
import { STATE_LABELS } from '../server/scanner.js';
import { PRESETS } from '../shared/ports.js';

const color = process.stdout.isTTY && !process.env.NO_COLOR;
const paint = (code) => (s) => (color ? `\x1b[${code}m${s}\x1b[0m` : String(s));
const bold = paint(1);
const dim = paint(2);
const red = paint(31);
const yellow = paint(33);
const green = paint(32);
const RISK = { alto: red('risco alto'), atencao: yellow('atenção'), info: dim('info') };

export const USAGE = `Uso:
  batedor <alvo> [opções]

  alvo: IP (192.168.0.10), nome (servidor.local) ou rede até /24 (192.168.0.0/24)

Opções:
  -p, --portas <lista>      "22,80,443", "1-1024" ou um conjunto: ${Object.keys(PRESETS).join(', ')} (padrão: comuns)
  -t, --timeout <ms>        espera por porta (padrão 1000)
  -c, --concorrencia <n>    conexões ao mesmo tempo (padrão 100, máx. 500)
  --sem-banner              não lê a apresentação dos serviços (mais rápido)
  --sem-descoberta          numa rede, varre todos os endereços, mesmo os que não respondem
  --autorizado              permite alvo público: declara que você tem autorização do dono
  --json                    resultado em JSON
  --csv <arquivo>           grava o relatório em CSV (Excel)
  -h, --ajuda               esta ajuda`;

export function parseArgs(argv) {
  const args = { portas: 'comuns', banners: true, descobrir: true, autorizado: false, json: false };
  const value = (i, flag) => {
    if (i + 1 >= argv.length) throw new Error(`${flag} precisa de um valor`);
    return argv[i + 1];
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-p' || a === '--portas') args.portas = value(i++, a);
    else if (a === '-t' || a === '--timeout') args.timeoutMs = Number(value(i++, a));
    else if (a === '-c' || a === '--concorrencia') args.concorrencia = Number(value(i++, a));
    else if (a === '--sem-banner') args.banners = false;
    else if (a === '--sem-descoberta') args.descobrir = false;
    else if (a === '--autorizado') args.autorizado = true;
    else if (a === '--json') args.json = true;
    else if (a === '--csv') args.csv = value(i++, a);
    else if (a === '-h' || a === '--ajuda' || a === '--help') args.help = true;
    else if (a.startsWith('-')) throw new Error(`opção desconhecida: ${a}`);
    else if (args.alvo) throw new Error('Informe um alvo só (para vários hosts, use uma rede como 192.168.0.0/24).');
    else args.alvo = a;
  }
  return args;
}

function print(v, log) {
  const where = v.target.kind === 'nome' ? `${v.target.name} (${v.addresses[0]})` : v.target.kind === 'rede' ? v.target.cidr : v.target.input;
  log(bold(`\n${where} · ${v.ports.count.toLocaleString('pt-BR')} porta(s) · ${(v.durationMs / 1000).toLocaleString('pt-BR', { maximumFractionDigits: 1 })} s${v.status === 'cancelada' ? red(' · CANCELADA') : ''}`));
  if (v.target.kind === 'rede') log(dim(`${v.hosts.length} host(s) responderam; ${v.silentHosts} não responderam`));
  for (const h of v.hosts) {
    if (v.target.kind === 'rede' || v.hosts.length > 1) log(bold(`\n${h.ip}`));
    if (h.alive !== true) log(yellow('  nenhuma resposta: host desligado, inexistente ou atrás de firewall'));
    for (const o of h.open) {
      const prod = [o.product, o.version].filter(Boolean).join(' ');
      log(`  ${green(String(o.port).padStart(5))}  ${bold(o.service ?? '?')}${o.guessed && o.service ? dim(' (provável)') : ''}${prod ? `  ${prod}` : ''}${o.risk ? `  ${RISK[o.risk]}` : ''}`);
      if (o.detail) log(dim(`         ${o.detail}`));
      if (o.tls) log(dim(`         ${o.tls.protocol}${o.tls.subject ? ` · certificado de ${o.tls.subject}` : ''}${o.tls.selfSigned ? ' (autoassinado)' : ''}`));
      if (o.note) log(dim(`         ${o.note}`));
    }
    const rest = [];
    if (h.closedCount) rest.push(`${h.closedCount} fechada(s)`);
    if (h.filteredCount) rest.push(`${h.filteredCount} filtrada(s)`);
    for (const o of h.other) rest.push(`${o.port}: ${STATE_LABELS[o.state]}`);
    if (rest.length) log(dim(`  ${rest.join(' · ')}`));
  }
  if (v.diff) {
    if (!v.diff.opened.length && !v.diff.closed.length) log(dim('\nNada mudou desde a varredura anterior.'));
    for (const d of v.diff.opened) log(yellow(`\n+ ${d.ip}:${d.port} abriu desde a varredura anterior`));
    for (const d of v.diff.closed) log(dim(`- ${d.ip}:${d.port} fechou desde a varredura anterior`));
  }
}

export async function main(argv = process.argv.slice(2), io = {}) {
  const log = io.log ?? console.log;
  const err = io.err ?? ((s) => process.stderr.write(s));
  let args;
  try {
    args = parseArgs(argv);
  } catch (e) {
    log(e.message);
    return 2;
  }
  if (args.help || !args.alvo) {
    log(USAGE);
    return args.help ? 0 : 2;
  }
  // Na linha de comando quem roda é a própria pessoa: --autorizado libera o alvo público
  // o histórico é o mesmo do painel: a varredura aparece lá e é comparada com a anterior
  const historyFile = io.historyFile === undefined ? resolve(dirname(fileURLToPath(import.meta.url)), '..', 'data', 'historico.json') : io.historyFile;
  const scans = io.scans ?? createScans({ allowPublic: args.autorizado, probe: io.probe, historyFile });
  await scans.loadHistory();
  let view;
  try {
    view = await scans.start(args);
  } catch (e) {
    if (e instanceof ValidationError || e instanceof StateError) {
      log(e.reason === 'autorizacao' || e.reason === 'publico' ? `${e.message.replace(/ Este servidor.*$/, '')} Use --autorizado se tiver autorização por escrito do dono.` : e.message);
      return 2;
    }
    throw e;
  }
  const onSigint = () => scans.cancel(view.id);
  process.once('SIGINT', onSigint);
  const live = !args.json && process.stderr.isTTY;
  const timer = live
    ? setInterval(() => {
        const v = scans.get(view.id);
        if (v.status === 'executando') err(`\r${dim(`${v.phase === 'descoberta' ? 'procurando hosts' : 'varrendo'}… ${v.progress.done.toLocaleString('pt-BR')}/${v.progress.total.toLocaleString('pt-BR')}`)}`);
      }, 300)
    : null;
  const done = await scans.wait(view.id);
  if (timer) {
    clearInterval(timer);
    err('\r\x1b[K');
  }
  process.off('SIGINT', onSigint);
  if (args.json) log(JSON.stringify(done, null, 2));
  else print(done, log);
  if (args.csv) {
    await writeFile(args.csv, scanCsv(done));
    if (!args.json) log(dim(`\nRelatório gravado em ${args.csv}`));
  }
  if (done.status === 'erro') {
    log(done.error);
    return 2;
  }
  return done.status === 'cancelada' ? 1 : 0;
}

const isMain = (() => {
  try {
    return import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href;
  } catch {
    return false;
  }
})();
if (isMain) main().then((code) => (process.exitCode = code));
