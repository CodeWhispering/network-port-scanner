// Alvo da varredura: interpreta "192.168.0.10", "servidor.local", "192.168.0.0/24", "::1" e
// decide se o endereço é da rede local (pode varrer) ou público (só com autorização explícita).
// Esta parte não usa rede: a resolução de nomes fica em server/resolve.js.

export class ScopeError extends Error {}

/** IPv4 em número (0..2^32-1), ou null. */
export function ipv4ToInt(ip) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!m) return null;
  const parts = m.slice(1).map(Number);
  if (parts.some((p) => p > 255) || m.slice(1).some((p) => p.length > 1 && p.startsWith('0'))) return null;
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}
export const intToIpv4 = (n) => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');

const inRange = (n, base, bits) => n >>> (32 - bits) === ipv4ToInt(base) >>> (32 - bits);

/** Expande um IPv6 para 8 grupos de 16 bits (ou null). */
export function ipv6Groups(ip) {
  let s = String(ip).toLowerCase().replace(/^\[|\]$/g, '').split('%')[0];
  if (!/^[0-9a-f:.]+$/.test(s) || !s.includes(':')) return null;
  // IPv4 no fim (::ffff:192.168.0.1)
  const v4 = /(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  if (v4) {
    const n = ipv4ToInt(v4[1]);
    if (n === null) return null;
    s = s.slice(0, -v4[1].length) + `${(n >>> 16).toString(16)}:${(n & 0xffff).toString(16)}`;
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - head.length - tail.length;
  if ((halves.length === 1 && missing !== 0) || missing < 0) return null;
  const groups = [...head, ...Array(halves.length === 2 ? missing : 0).fill('0'), ...tail];
  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return null;
  return groups.map((g) => parseInt(g, 16));
}

export const isIp = (s) => ipv4ToInt(s) !== null || ipv6Groups(s) !== null;

/**
 * Classifica um endereço:
 * - 'local': loopback, redes privadas (RFC 1918), link-local, IPv6 ULA — a sua rede;
 * - 'publico': o resto da internet;
 * - 'proibido': endereços que não são de um host (0.0.0.0, broadcast, multicast, reservados).
 */
export function classify(ip) {
  const n = ipv4ToInt(ip);
  if (n !== null) {
    if (inRange(n, '127.0.0.0', 8)) return { kind: 'local', range: 'loopback (este computador)' };
    if (inRange(n, '10.0.0.0', 8) || inRange(n, '172.16.0.0', 12) || inRange(n, '192.168.0.0', 16)) return { kind: 'local', range: 'rede privada' };
    if (inRange(n, '169.254.0.0', 16)) return { kind: 'local', range: 'link-local' };
    if (inRange(n, '0.0.0.0', 8)) return { kind: 'proibido', range: '"este host" (0.0.0.0/8)' };
    if (inRange(n, '224.0.0.0', 4)) return { kind: 'proibido', range: 'multicast' };
    if (inRange(n, '240.0.0.0', 4)) return { kind: 'proibido', range: 'reservado/broadcast' };
    // 100.64/10 é o CGNAT da operadora: não é a sua rede, mesmo parecendo privada
    if (inRange(n, '100.64.0.0', 10)) return { kind: 'publico', range: 'CGNAT da operadora (não é a sua rede)' };
    return { kind: 'publico', range: 'internet' };
  }
  const g = ipv6Groups(ip);
  if (g) {
    if (g.every((x, i) => (i < 7 ? x === 0 : x === 1))) return { kind: 'local', range: 'loopback (este computador)' };
    if (g.every((x) => x === 0)) return { kind: 'proibido', range: 'endereço não especificado (::)' };
    if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) return classify(intToIpv4(((g[6] << 16) | g[7]) >>> 0));
    if ((g[0] & 0xfe00) === 0xfc00) return { kind: 'local', range: 'rede privada IPv6 (ULA)' };
    if ((g[0] & 0xffc0) === 0xfe80) return { kind: 'local', range: 'link-local' };
    if ((g[0] & 0xff00) === 0xff00) return { kind: 'proibido', range: 'multicast' };
    return { kind: 'publico', range: 'internet' };
  }
  throw new ScopeError(`"${ip}" não é um endereço IP.`);
}

export const MAX_HOSTS = 256;

/**
 * Interpreta o alvo digitado. Devolve { kind: 'ip' | 'nome' | 'rede', ... }.
 * Rede só IPv4, de /24 (256 endereços) para menor.
 */
export function parseTarget(input) {
  const raw = String(input ?? '').trim();
  if (!raw) throw new ScopeError('Informe o alvo: um IP, um nome (servidor.local) ou uma rede (192.168.0.0/24).');
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) {
    // colaram uma URL: aproveita só o host
    try {
      return parseTarget(new URL(raw).hostname);
    } catch {
      throw new ScopeError('Endereço inválido.');
    }
  }
  const cidr = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(raw);
  if (cidr) {
    const base = ipv4ToInt(cidr[1]);
    const bits = Number(cidr[2]);
    if (base === null || bits > 32) throw new ScopeError(`"${raw}" não é uma rede válida.`);
    const size = 2 ** (32 - bits);
    if (size > MAX_HOSTS) throw new ScopeError(`A rede /${bits} tem ${size.toLocaleString('pt-BR')} endereços; o limite é ${MAX_HOSTS} (/24).`);
    const network = bits === 32 ? base : ((base >>> (32 - bits)) << (32 - bits)) >>> 0;
    const first = bits >= 31 ? network : network + 1; // pula o endereço da rede e o de broadcast
    const last = bits >= 31 ? network + size - 1 : network + size - 2;
    const hosts = [];
    for (let n = first; n <= last; n++) hosts.push(intToIpv4(n >>> 0));
    return { kind: 'rede', input: raw, cidr: `${intToIpv4(network)}/${bits}`, hosts };
  }
  if (isIp(raw)) return { kind: 'ip', input: raw, hosts: [raw.replace(/^\[|\]$/g, '')] };
  if (/^[\d.]+$/.test(raw)) throw new ScopeError(`"${raw}" não é um IPv4 válido (cada parte vai de 0 a 255).`);
  const name = raw.toLowerCase().replace(/\.$/, '');
  if (name.length > 253 || !/^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/.test(name)) {
    throw new ScopeError(`"${raw}" não é um IP, nome de host nem rede (ex.: 192.168.0.0/24).`);
  }
  return { kind: 'nome', input: raw, name };
}

/**
 * Decide se os endereços (já resolvidos) podem ser varridos.
 * Público só com `authorized` (a pessoa declarou ter autorização) E `allowPublic` (o servidor
 * foi configurado para isso).
 */
export function checkScope(addresses, { authorized = false, allowPublic = false } = {}) {
  const verdicts = addresses.map((ip) => ({ ip, ...classify(ip) }));
  const forbidden = verdicts.find((v) => v.kind === 'proibido');
  if (forbidden) throw new ScopeError(`${forbidden.ip} é ${forbidden.range}: não é um host que dê para varrer.`);
  const pub = verdicts.filter((v) => v.kind === 'publico');
  if (pub.length) {
    if (!allowPublic) throw new ScopeError(`${pub[0].ip} é um endereço público (${pub[0].range}). Este servidor só varre a rede local; para alvos públicos, configure PERMITIR_ALVOS_PUBLICOS=1 e tenha autorização por escrito do dono.`, { cause: 'publico' });
    if (!authorized) throw new ScopeError(`${pub[0].ip} é um endereço público. Confirme que você tem autorização do dono para testá-lo.`, { cause: 'autorizacao' });
  }
  return { public: pub.length > 0, verdicts };
}
