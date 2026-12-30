import '@fontsource/exo-2/400.css';
import '@fontsource/exo-2/600.css';
import '@fontsource/exo-2/800.css';
import '@fontsource/share-tech-mono/400.css';
import './style.css';
import { $, $$, h, fill } from './dom.js';
import { classify, parseTarget } from '../shared/scope.js';
import { PortSpecError, PRESETS, parsePorts } from '../shared/ports.js';

const STATE_LABELS = { aberta: 'abertas', fechada: 'fechadas', filtrada: 'filtradas', inalcancavel: 'inalcançáveis', bloqueada: 'bloqueadas aqui', erro: 'com erro' };
const RISK_LABELS = { alto: 'Risco alto se exposta', atencao: 'Atenção', info: 'Observação' };

const state = { config: null, key: sessionStorage.getItem('batedor-chave') ?? '', current: null, stream: null, history: [] };

// ───────────── API
class ApiError extends Error {
  constructor(status, body) {
    super(body?.error?.message ?? `Erro HTTP ${status}`);
    this.status = status;
    this.code = body?.error?.code;
    this.details = body?.error?.details;
  }
}

async function api(path, { method = 'GET', body, raw = false, signal } = {}) {
  const headers = {};
  if (state.key) headers['X-Api-Key'] = state.key;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), signal });
  if (res.status === 401) {
    await askKey();
    return api(path, { method, body, raw, signal });
  }
  if (raw) {
    if (!res.ok) throw new ApiError(res.status, await res.json().catch(() => null));
    return res;
  }
  const data = res.status === 204 ? null : await res.json().catch(() => null);
  if (!res.ok) throw new ApiError(res.status, data);
  return data;
}

let keyWaiter = null;
function askKey(message) {
  const dialog = $('#key-dialog');
  $('#key-error').hidden = !message && !state.key;
  $('#key-error').textContent = message ?? (state.key ? 'Chave inválida.' : '');
  if (!dialog.open) dialog.showModal();
  keyWaiter ??= new Promise((resolve) => {
    $('#key-form').onsubmit = () => {
      state.key = $('#key-input').value.trim();
      sessionStorage.setItem('batedor-chave', state.key);
      keyWaiter = null;
      resolve();
    };
  });
  return keyWaiter;
}

/** Lê um fluxo Server-Sent Events pelo fetch (assim a chave vai no cabeçalho). */
async function streamEvents(id, onEvent, signal) {
  const res = await api(`/api/varreduras/${id}/eventos`, { raw: true, signal });
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    let cut;
    while ((cut = buffer.indexOf('\n\n')) >= 0) {
      const block = buffer.slice(0, cut);
      buffer = buffer.slice(cut + 2);
      const type = /^event: (.+)$/m.exec(block)?.[1];
      const data = /^data: (.+)$/m.exec(block)?.[1];
      if (type && data) onEvent(type, JSON.parse(data));
    }
  }
}

// ───────────── formulário
function fillPresets() {
  const presets = state.config?.presets ?? Object.fromEntries(Object.entries(PRESETS).map(([k, v]) => [k, { label: v.label, count: v.ports?.length ?? 65535 }]));
  fill(
    $('#f-preset'),
    Object.entries(presets).map(([k, v]) => h('option', { value: k }, `${v.label} — ${v.count.toLocaleString('pt-BR')} porta${v.count === 1 ? '' : 's'}`)),
    h('option', { value: 'personalizado' }, 'Escolher as portas…'),
  );
}

function portsSpec() {
  return $('#f-preset').value === 'personalizado' ? $('#f-portas').value : $('#f-preset').value;
}

function updatePortsHint() {
  $('#custom-wrap').hidden = $('#f-preset').value !== 'personalizado';
  const hint = $('#portas-hint');
  try {
    const ports = parsePorts(portsSpec());
    // nos conjuntos prontos a contagem já está no nome
    hint.textContent = $('#f-preset').value === 'personalizado' ? `${ports.length.toLocaleString('pt-BR')} porta${ports.length === 1 ? '' : 's'}` : '';
    hint.dataset.kind = '';
  } catch (error) {
    hint.textContent = $('#f-preset').value === 'personalizado' && !$('#f-portas').value.trim() ? 'Ex.: 22,80,443 ou 8000-8100' : error.message;
    hint.dataset.kind = error instanceof PortSpecError && $('#f-portas').value.trim() ? 'error' : '';
  }
}

/** Dica sob o alvo (sem rede: o nome é resolvido no servidor). */
function updateTargetHint() {
  const hint = $('#alvo-hint');
  const raw = $('#f-alvo').value;
  $('#auth-wrap').hidden = true;
  hint.dataset.kind = '';
  if (!raw.trim()) {
    hint.textContent = 'Um computador, um nome ou a rede inteira (até /24).';
    return;
  }
  try {
    const t = parseTarget(raw);
    if (t.kind === 'nome') {
      hint.textContent = `Nome: o endereço é descoberto na hora (${t.name}).`;
      return;
    }
    const c = classify(t.hosts[0]);
    const count = t.kind === 'rede' ? ` · ${t.hosts.length} endereço${t.hosts.length === 1 ? '' : 's'} (${t.hosts[0]} a ${t.hosts.at(-1)})` : '';
    hint.textContent = `${c.range[0].toUpperCase()}${c.range.slice(1)}${count}`;
    if (c.kind === 'proibido') hint.dataset.kind = 'error';
    if (c.kind === 'publico') {
      hint.dataset.kind = 'warn';
      if (state.config?.allowPublic) $('#auth-wrap').hidden = false;
      else hint.textContent += ' — este servidor só varre a rede local.';
    }
  } catch (error) {
    hint.textContent = error.message;
    hint.dataset.kind = 'error';
  }
}

function showFormError(message) {
  $('#form-error').hidden = !message;
  $('#form-error').textContent = message ?? '';
}

$('#f-alvo').addEventListener('input', updateTargetHint);
$('#f-preset').addEventListener('change', updatePortsHint);
$('#f-portas').addEventListener('input', updatePortsHint);
for (const b of $$('[data-target]')) {
  b.addEventListener('click', () => {
    $('#f-alvo').value = b.dataset.target;
    updateTargetHint();
    $('#f-alvo').focus();
  });
}

$('#form').addEventListener('submit', async (e) => {
  e.preventDefault();
  showFormError(null);
  const body = {
    alvo: $('#f-alvo').value,
    portas: portsSpec(),
    timeoutMs: Number($('#f-timeout').value),
    concorrencia: Number($('#f-concorrencia').value),
    banners: $('#f-banners').checked,
    descobrir: $('#f-descobrir').checked,
    autorizado: $('#f-autorizado').checked,
  };
  $('#start').disabled = true;
  try {
    const scan = await api('/api/varreduras', { method: 'POST', body });
    follow(scan);
    loadHistory(); // já aparece como "em andamento"

  } catch (error) {
    showFormError(error.message);
    if (error.details?.reason === 'autorizacao') $('#auth-wrap').hidden = false;
    $('#start').disabled = false;
  }
});

$('#cancel').addEventListener('click', async () => {
  if (!state.current) return;
  $('#cancel').disabled = true;
  try {
    await api(`/api/varreduras/${state.current.id}/cancelar`, { method: 'POST' });
  } catch (error) {
    showFormError(error.message);
  }
});

// ───────────── resultado
function openCard(o) {
  // "Redis Redis": o produto só aparece se disser algo além do nome do serviço
  const product = [o.product && o.product !== o.service ? o.product : null, o.version].filter(Boolean).join(' ');
  return h(
    'li',
    { class: 'port', dataset: { risk: o.risk ?? '' }, id: `p-${o.port}` },
    h('div', { class: 'port__num' }, String(o.port)),
    h(
      'div',
      { class: 'port__body' },
      h('p', { class: 'port__service' }, o.service ?? 'Serviço desconhecido', o.guessed && o.service ? h('span', { class: 'tag', title: 'Pela porta: o serviço não se apresentou.' }, 'provável') : null, product ? h('span', { class: 'port__product' }, product) : null),
      o.about ? h('p', { class: 'port__about' }, o.about) : null,
      o.detail ? h('p', { class: 'port__detail' }, o.detail) : null,
      o.tls ? h('p', { class: 'port__detail' }, `${o.tls.protocol}${o.tls.subject ? ` · certificado de ${o.tls.subject}` : ''}${o.tls.issuer ? `, emitido por ${o.tls.issuer}` : ''}${o.tls.selfSigned ? ' (autoassinado)' : ''}`) : null,
      o.risk ? h('p', { class: 'port__risk' }, h('strong', {}, `${RISK_LABELS[o.risk]}: `), o.note) : null,
      o.banner ? h('details', { class: 'port__banner' }, h('summary', {}, 'Apresentação recebida'), h('code', {}, o.banner)) : null,
    ),
    h('span', { class: 'port__latency', title: 'Tempo para conectar' }, `${o.latencyMs} ms`),
  );
}

function renderHosts(scan) {
  const running = scan.status === 'executando';
  const hosts = scan.hosts.filter((x) => scan.target.kind !== 'rede' || x.alive === true || x.open.length);
  if (!hosts.length) {
    const msg = running ? (scan.phase === 'descoberta' ? 'Procurando quem responde na rede…' : 'Nada aberto até agora…') : scan.target.kind === 'rede' ? 'Nenhum host respondeu nesta rede.' : 'Nenhuma porta aberta.';
    return fill($('#r-hosts'), h('p', { class: 'hosts__empty' }, msg));
  }
  fill(
    $('#r-hosts'),
    hosts.map((host) => {
      const x = host;
      const rest = [];
      if (x.closedCount) rest.push(`${x.closedCount} fechada${x.closedCount === 1 ? '' : 's'}`);
      if (x.filteredCount) rest.push(`${x.filteredCount} filtrada${x.filteredCount === 1 ? '' : 's'}${x.filteredCount <= 12 ? ` (${x.filtered})` : ''}`);
      for (const o of x.other ?? []) rest.push(`${o.port}: ${o.state}`);
      const silent = !running && x.alive !== true;
      return h(
        'section',
        { class: 'host', dataset: { ip: x.ip } },
        h('h2', { class: 'host__title' }, x.ip, x.name ? h('span', { class: 'host__name' }, x.name) : null, h('span', { class: 'host__count' }, `${x.open.length} aberta${x.open.length === 1 ? '' : 's'}`)),
        silent ? h('p', { class: 'host__silent' }, 'Nenhuma resposta: o host está desligado, não existe ou um firewall descarta tudo.') : null,
        x.open.length ? h('ol', { class: 'ports' }, x.open.map(openCard)) : !silent && !running ? h('p', { class: 'hosts__empty' }, 'Nenhuma porta aberta entre as varridas.') : null,
        rest.length ? h('p', { class: 'host__rest' }, rest.join(' · ')) : null,
      );
    }),
  );
}

function renderDiff(scan) {
  const box = $('#r-diff');
  const d = scan.diff;
  box.hidden = !d;
  if (!d) return;
  const when = new Date(d.previousAt).toLocaleString('pt-BR', { dateStyle: 'short', timeStyle: 'short' });
  if (!d.opened.length && !d.closed.length) return fill(box, h('p', {}, `Nada mudou desde a varredura de ${when}.`));
  box.dataset.changed = String(d.opened.length > 0);
  fill(
    box,
    h('p', { class: 'diff__title' }, `Mudou desde ${when}:`),
    h('ul', {}, d.opened.map((o) => h('li', { class: 'diff__opened' }, `+ ${o.ip}:${o.port}${o.service ? ` (${o.service})` : ''} abriu`)), d.closed.map((o) => h('li', { class: 'diff__closed' }, `− ${o.ip}:${o.port}${o.service ? ` (${o.service})` : ''} fechou`))),
  );
}

function render(scan) {
  state.current = scan;
  $('#empty').hidden = true;
  $('#result').hidden = false;
  const running = scan.status === 'executando';
  document.body.dataset.scanning = String(running);
  const where = scan.target.kind === 'nome' ? `${scan.target.name}` : scan.target.kind === 'rede' ? scan.target.cidr : scan.target.input;
  $('#r-title').textContent = where;
  const meta = [
    scan.target.kind === 'nome' ? scan.addresses[0] : null,
    `${scan.ports.count.toLocaleString('pt-BR')} porta${scan.ports.count === 1 ? '' : 's'}`,
    new Date(scan.startedAt).toLocaleString('pt-BR', { dateStyle: 'short', timeStyle: 'medium' }),
    scan.durationMs != null ? `${(scan.durationMs / 1000).toLocaleString('pt-BR', { maximumFractionDigits: 1 })} s` : null,
    scan.status === 'cancelada' ? 'cancelada' : null,
    scan.public ? 'endereço público' : null,
  ].filter(Boolean);
  $('#r-meta').textContent = meta.join(' · ');
  $('#r-actions').hidden = running;
  $('#r-csv').href = `/api/varreduras/${scan.id}/relatorio.csv`;
  const pct = scan.progress.total ? Math.floor((scan.progress.done / scan.progress.total) * 100) : 0;
  $('#r-progress').hidden = !running;
  $('#r-bar').style.width = `${pct}%`;
  $('#r-phase').textContent = running ? `${scan.phase === 'descoberta' ? 'Procurando hosts' : 'Varrendo portas'} — ${scan.progress.done.toLocaleString('pt-BR')} de ${scan.progress.total.toLocaleString('pt-BR')} (${pct}%)` : '';
  // ordem fixa (abertas primeiro), qualquer que seja a ordem em que chegaram
  const counts = Object.keys(STATE_LABELS).filter((k) => scan.counts[k]).map((k) => [k, scan.counts[k]]);
  fill($('#r-counts'), counts.map(([k, n]) => h('li', { dataset: { state: k } }, h('strong', {}, n.toLocaleString('pt-BR')), ` ${STATE_LABELS[k] ?? k}`)), scan.silentHosts ? h('li', { dataset: { state: 'silencio' } }, h('strong', {}, String(scan.silentHosts)), ' hosts sem resposta') : null);
  if (scan.error) showFormError(scan.error);
  renderDiff(scan);
  renderHosts(scan);
  $('#cancel').hidden = !running;
  $('#cancel').disabled = false;
  $('#start').disabled = running;
  document.body.dataset.state = running ? 'busy' : 'ready';
}

/** Acompanha uma varredura ao vivo. */
async function follow(scan) {
  state.stream?.abort();
  const controller = new AbortController();
  state.stream = controller;
  let current = scan;
  render(current);
  try {
    await streamEvents(
      scan.id,
      (type, data) => {
        if (controller.signal.aborted) return;
        if (type === 'inicio' || type === 'fim') current = data;
        else if (type === 'progresso') current = { ...current, phase: data.phase, progress: data.progress, counts: data.counts };
        else if (type === 'host') current = { ...current, hosts: current.hosts.map((x) => (x.ip === data.ip ? { ...x, alive: true } : x)) };
        else if (type === 'aberta') {
          const { ip, ...port } = data;
          // a contagem chega a cada 250 ms; a porta aberta, na hora — então soma aqui também
          current = { ...current, counts: { ...current.counts, aberta: (current.counts.aberta ?? 0) + 1 }, hosts: current.hosts.map((x) => (x.ip === ip ? { ...x, alive: true, open: [...x.open, port].sort((a, b) => a.port - b.port) } : x)) };
        }
        render(current);
      },
      controller.signal,
    );
  } catch (error) {
    if (error.name !== 'AbortError') showFormError(`Perdi a conexão com o andamento: ${error.message}`);
  }
  if (controller.signal.aborted) return;
  // garante o estado final (o fluxo pode ter caído antes do "fim")
  try {
    render(await api(`/api/varreduras/${scan.id}`));
  } catch {
    // a varredura foi apagada
  }
  loadHistory();
}

$('#r-json').addEventListener('click', () => {
  const s = state.current;
  if (!s) return;
  const url = URL.createObjectURL(new Blob([JSON.stringify(s, null, 2)], { type: 'application/json' }));
  const a = h('a', { href: url, download: `varredura-${s.target.input.replace(/[^\w.-]+/g, '_')}.json` });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});
$('#r-csv').addEventListener('click', async (e) => {
  // com chave de acesso, o link direto não leva o cabeçalho: baixa pelo fetch
  if (!state.key) return;
  e.preventDefault();
  const res = await api($('#r-csv').getAttribute('href'), { raw: true });
  const url = URL.createObjectURL(await res.blob());
  const a = h('a', { href: url, download: 'varredura.csv' });
  document.body.append(a);
  a.click();
  a.remove();
});
$('#r-delete').addEventListener('click', async () => {
  const s = state.current;
  if (!s) return;
  try {
    await api(`/api/varreduras/${s.id}`, { method: 'DELETE' });
    state.current = null;
    $('#result').hidden = true;
    $('#empty').hidden = false;
    loadHistory();
  } catch (error) {
    showFormError(error.message);
  }
});

// ───────────── histórico
async function loadHistory() {
  try {
    state.history = await api('/api/varreduras');
  } catch (error) {
    state.history = [];
    showFormError(error.message);
  }
  fill(
    $('#history'),
    state.history.length
      ? state.history.map((s) =>
          h(
            'li',
            { dataset: { status: s.status, current: String(s.id === state.current?.id) } },
            h(
              'button',
              { type: 'button', class: 'history__item', onclick: () => openScan(s.id) },
              h('span', { class: 'history__target' }, s.target.kind === 'rede' ? s.target.cidr : s.target.input),
              h('span', { class: 'history__meta' }, `${new Date(s.startedAt).toLocaleString('pt-BR', { dateStyle: 'short', timeStyle: 'short' })} · ${s.status === 'executando' ? 'em andamento' : `${s.openCount} aberta${s.openCount === 1 ? '' : 's'}`}${s.status === 'cancelada' ? ' · cancelada' : ''}`),
            ),
          ),
        )
      : h('li', { class: 'history__empty' }, 'Nenhuma varredura ainda.'),
  );
}

async function openScan(id) {
  try {
    const scan = await api(`/api/varreduras/${id}`);
    if (scan.status === 'executando') follow(scan);
    else {
      state.stream?.abort();
      render(scan);
    }
    loadHistory();
  } catch (error) {
    showFormError(error.message);
  }
}

// ───────────── início
async function init() {
  fillPresets();
  updatePortsHint();
  try {
    state.config = await api('/api/config');
    fillPresets();
    $('#scope-note').textContent = state.config.allowPublic ? 'Alvos públicos liberados neste servidor — só com autorização do dono.' : 'Só a rede local (alvos públicos bloqueados).';
    $('#scope-note').dataset.public = String(state.config.allowPublic);
    await loadHistory();
    const running = state.history.find((s) => s.status === 'executando');
    if (running) openScan(running.id);
    document.body.dataset.state = running ? 'busy' : 'ready';
  } catch (error) {
    showFormError(`Não deu para falar com o servidor do Batedor: ${error.message}. Ele está rodando (npm start)?`);
    document.body.dataset.state = 'error';
  }
}
init();
