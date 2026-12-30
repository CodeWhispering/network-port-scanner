// @vitest-environment jsdom
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createScans } from '../server/scans.js';
import { createBatedorServer } from '../server/app.js';

const $ = (s, root = document) => root.querySelector(s);
const $$ = (s, root = document) => [...root.querySelectorAll(s)];
function text(el) {
  const node = typeof el === 'string' ? $(el) : el;
  if (!node) return undefined;
  const parts = [];
  const w = document.createTreeWalker(node, NodeFilter.SHOW_TEXT);
  while (w.nextNode()) parts.push(w.currentNode.nodeValue);
  return parts.join(' ').replace(/\s+/g, ' ').trim();
}
const nodeFetch = globalThis.fetch;
let server;
const table = { '192.168.1.10': [22, 80], '192.168.1.20': [445, 3389] };

async function waitFor(check, { timeout = 5000, message = 'condição' } = {}) {
  const start = Date.now();
  for (;;) {
    try {
      const v = check();
      if (v) return v;
    } catch {
      // ainda não
    }
    if (Date.now() - start > timeout) throw new Error(`tempo esgotado esperando ${message}`);
    await new Promise((r) => setTimeout(r, 10));
  }
}
const type = (id, value) => {
  $(id).value = value;
  $(id).dispatchEvent(new Event('input', { bubbles: true }));
};
const choose = (id, value) => {
  $(id).value = value;
  $(id).dispatchEvent(new Event('change', { bubbles: true }));
};
const submit = () => $('#form').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));

beforeAll(async () => {
  // sonda de mentira (a de verdade é testada em scanner.test.js e no laboratório)
  const probe = async (ip, port) => {
    await new Promise((r) => setTimeout(r, 2));
    if (!table[ip]) return { port, state: 'filtrada', latencyMs: 2 };
    if (table[ip].includes(port)) return { port, state: 'aberta', latencyMs: 2, service: port === 22 ? 'SSH' : null, product: port === 22 ? 'OpenSSH' : null, version: port === 22 ? '9.6p1' : null, guessed: port !== 22, banner: port === 22 ? 'SSH-2.0-OpenSSH_9.6p1' : null };
    return { port, state: 'fechada', latencyMs: 2 };
  };
  server = createBatedorServer({ scans: createScans({ probe }) });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  globalThis.fetch = (p, init) => nodeFetch(base + p, init);
  document.documentElement.innerHTML = readFileSync(path.resolve(__dirname, '../index.html'), 'utf8').replace(/<script[\s\S]*?<\/script>/g, '');
  await import('../src/main.js');
  await waitFor(() => document.body.dataset.state === 'ready', { message: 'painel pronto' });
});
afterAll(() => new Promise((r) => server.close(r)));

describe('formulário', () => {
  it('mostra o escopo e explica o alvo enquanto digita', () => {
    expect(text('#scope-note')).toBe('Só a rede local (alvos públicos bloqueados).');
    type('#f-alvo', '192.168.1.0/24');
    expect(text('#alvo-hint')).toBe('Rede privada · 254 endereços (192.168.1.1 a 192.168.1.254)');
    type('#f-alvo', '8.8.8.8');
    expect($('#alvo-hint').dataset.kind).toBe('warn');
    expect(text('#alvo-hint')).toBe('Internet — este servidor só varre a rede local.');
    expect($('#auth-wrap').hidden).toBe(true);
    type('#f-alvo', '10.0.0.0/16');
    expect(text('#alvo-hint')).toMatch(/o limite é 256/);
    type('#f-alvo', 'nas.escritorio.lan');
    expect(text('#alvo-hint')).toBe('Nome: o endereço é descoberto na hora (nas.escritorio.lan).');
  });

  it('conjuntos de portas e lista própria', () => {
    expect($$('#f-preset option').map((o) => o.value)).toEqual(['comuns', 'web', 'bancos', 'windows', 'bem_conhecidas', 'todas', 'personalizado']);
    expect(text('#f-preset option')).toBe('Mais comuns — 100 portas');
    choose('#f-preset', 'personalizado');
    expect($('#custom-wrap').hidden).toBe(false);
    type('#f-portas', '22, 80, 8000-8009');
    expect(text('#portas-hint')).toBe('12 portas');
    type('#f-portas', '80-20');
    expect($('#portas-hint').dataset.kind).toBe('error');
  });

  it('erro do servidor aparece no formulário', async () => {
    type('#f-alvo', '8.8.8.8');
    type('#f-portas', '53');
    submit();
    await waitFor(() => !$('#form-error').hidden);
    expect(text('#form-error')).toMatch(/^8\.8\.8\.8 é um endereço público/);
    expect($('#start').disabled).toBe(false);
  });
});

describe('varredura', () => {
  it('rede: acompanha ao vivo e mostra portas, riscos e contagens', async () => {
    type('#f-alvo', '192.168.1.0/27');
    type('#f-portas', '22,80,445,3389,8080');
    submit();
    await waitFor(() => document.body.dataset.scanning === 'true', { message: 'início' });
    expect($('#cancel').hidden).toBe(false);
    await waitFor(() => document.body.dataset.state === 'ready' && $('#r-progress').hidden, { message: 'fim' });
    expect(text('#r-title')).toBe('192.168.1.0/27');
    expect($$('.host').map((h) => [h.dataset.ip, $$('.port__num', h).map((n) => n.textContent)])).toEqual([
      ['192.168.1.10', ['22', '80']],
      ['192.168.1.20', ['445', '3389']],
    ]);
    const ssh = $('#p-22');
    expect(text($('.port__service', ssh))).toBe('SSH OpenSSH 9.6p1');
    expect(text($('.port__banner code', ssh))).toBe('SSH-2.0-OpenSSH_9.6p1');
    const rdp = $('.host[data-ip="192.168.1.20"] #p-3389');
    expect(rdp.dataset.risk).toBe('alto');
    expect(text($('.port__service', rdp))).toBe('RDP provável');
    expect(text($('.port__risk', rdp))).toMatch(/^Risco alto se exposta: Exposto na internet/);
    expect($$('#r-counts li').map(text)).toEqual(['4 abertas', '6 fechadas', '28 hosts sem resposta']);
    expect(text('.host[data-ip="192.168.1.10"] .host__rest')).toBe('3 fechadas');
    expect($('#r-diff').hidden).toBe(true);
    await waitFor(() => /^192\.168\.1\.0\/27 .* · 4 abertas$/.test(text('#history .history__item') ?? ''), { message: 'histórico' });
  });

  it('a segunda varredura do mesmo alvo mostra o que mudou', async () => {
    table['192.168.1.20'] = [445];
    table['192.168.1.10'] = [22, 80, 8080];
    submit();
    await waitFor(() => !$('#r-diff').hidden, { message: 'comparação' });
    expect($$('#r-diff li').map(text)).toEqual(['+ 192.168.1.10:8080 (HTTP (alternativo)) abriu', '− 192.168.1.20:3389 (RDP) fechou']);
    expect($('#r-diff').dataset.changed).toBe('true');
    await waitFor(() => $$('#history li').length === 2 && !/andamento/.test(text('#history')), { message: 'histórico com as duas' });
  });

  it('cancelar no meio, abrir do histórico e apagar', async () => {
    type('#f-alvo', '192.168.1.10');
    choose('#f-preset', 'bem_conhecidas');
    $('#f-concorrencia').value = '2';
    submit();
    await waitFor(() => !$('#cancel').hidden, { message: 'em andamento' });
    $('#cancel').click();
    await waitFor(() => document.body.dataset.state === 'ready' && /cancelada/.test(text('#r-meta')), { message: 'cancelada' });
    await waitFor(() => /cancelada$/.test(text('#history li:first-child .history__meta')), { message: 'histórico atualizado' });
    // abre a primeira varredura pelo histórico
    $$('.history__item').at(-1).click();
    await waitFor(() => text('#r-title') === '192.168.1.0/27' && $$('.port').length === 4, { message: 'abrir do histórico' });
    $('#r-delete').click();
    await waitFor(() => !$('#empty').hidden);
    expect($$('#history li')).toHaveLength(2);
  });
});
