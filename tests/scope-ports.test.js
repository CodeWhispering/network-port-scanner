import { describe, expect, it } from 'vitest';
import { checkScope, classify, ipv6Groups, parseTarget } from '../shared/scope.js';
import { compactPorts, parsePorts, PRESETS, serviceFor } from '../shared/ports.js';
import { cleanBanner, identify } from '../server/banner.js';

describe('escopo', () => {
  it('classifica endereços locais, públicos e proibidos', () => {
    const kinds = (ips) => ips.map((ip) => classify(ip).kind);
    expect(kinds(['127.0.0.1', '10.1.2.3', '172.16.0.1', '172.31.255.254', '192.168.100.7', '169.254.1.1', '::1', 'fe80::1', 'fd00::5', '::ffff:10.0.0.1'])).toEqual(Array(10).fill('local'));
    expect(kinds(['8.8.8.8', '172.32.0.1', '100.64.0.1', '2001:4860:4860::8888', '::ffff:8.8.4.4'])).toEqual(Array(5).fill('publico'));
    expect(classify('100.100.1.1').range).toMatch(/CGNAT/);
    expect(kinds(['0.0.0.0', '224.0.0.251', '255.255.255.255', '::', 'ff02::1'])).toEqual(Array(5).fill('proibido'));
    expect(ipv6Groups('2001:db8::8a2e:370:7334')).toEqual([0x2001, 0xdb8, 0, 0, 0, 0x8a2e, 0x370, 0x7334]);
    expect(ipv6Groups('1:2:3')).toBeNull();
    expect(() => classify('servidor')).toThrow(/não é um endereço IP/);
  });

  it('interpreta IP, nome, URL e rede até /24', () => {
    expect(parseTarget(' 192.168.0.10 ')).toEqual({ kind: 'ip', input: '192.168.0.10', hosts: ['192.168.0.10'] });
    expect(parseTarget('[::1]').hosts).toEqual(['::1']);
    expect(parseTarget('Servidor.Local.')).toMatchObject({ kind: 'nome', name: 'servidor.local' });
    expect(parseTarget('http://intranet.empresa.lan:8080/login')).toMatchObject({ kind: 'nome', name: 'intranet.empresa.lan' });
    const net = parseTarget('192.168.0.77/24');
    expect(net).toMatchObject({ kind: 'rede', cidr: '192.168.0.0/24' });
    expect([net.hosts.length, net.hosts[0], net.hosts.at(-1)]).toEqual([254, '192.168.0.1', '192.168.0.254']);
    expect(parseTarget('10.0.0.8/30').hosts).toEqual(['10.0.0.9', '10.0.0.10']);
    expect(parseTarget('10.0.0.8/31').hosts).toEqual(['10.0.0.8', '10.0.0.9']);
    expect(parseTarget('10.0.0.8/32').hosts).toEqual(['10.0.0.8']);
  });

  it('erros explicados', () => {
    expect(() => parseTarget('')).toThrow(/Informe o alvo/);
    expect(() => parseTarget('10.0.0.0/16')).toThrow(/65\.536 endereços; o limite é 256/);
    expect(() => parseTarget('300.1.1.1')).toThrow(/não é um IPv4 válido/);
    expect(() => parseTarget('192.168.01.1')).toThrow(/não é um IPv4 válido/);
    expect(() => parseTarget('meu servidor')).toThrow(/não é um IP, nome de host nem rede/);
  });

  it('público só com autorização e com o servidor permitindo', () => {
    expect(checkScope(['192.168.0.1', '10.0.0.1']).public).toBe(false);
    expect(() => checkScope(['8.8.8.8'])).toThrow(expect.objectContaining({ cause: 'publico' }));
    expect(() => checkScope(['8.8.8.8'], { allowPublic: true })).toThrow(expect.objectContaining({ cause: 'autorizacao' }));
    expect(checkScope(['8.8.8.8'], { allowPublic: true, authorized: true }).public).toBe(true);
    // um nome que resolve para um IP local e um público conta como público
    expect(() => checkScope(['192.168.0.1', '8.8.8.8'])).toThrow(/8\.8\.8\.8 é um endereço público/);
    expect(() => checkScope(['224.0.0.1'], { allowPublic: true, authorized: true })).toThrow(/multicast/);
  });
});

describe('portas', () => {
  it('lista, intervalos, conjuntos e sem repetição', () => {
    expect(parsePorts('443, 22,80 22')).toEqual([22, 80, 443]);
    expect(parsePorts('8000-8003;8002')).toEqual([8000, 8001, 8002, 8003]);
    expect(parsePorts('windows,22')).toEqual([22, ...PRESETS.windows.ports].sort((a, b) => a - b));
    expect(parsePorts('comuns')).toHaveLength(100);
    expect(parsePorts('bem-conhecidas')).toHaveLength(1024);
    expect(parsePorts('todas')).toHaveLength(65535);
  });

  it('erros', () => {
    expect(() => parsePorts('')).toThrow(/Informe as portas/);
    expect(() => parsePorts('0')).toThrow(/porta 0 não existe/);
    expect(() => parsePorts('70000')).toThrow(/não existe/);
    expect(() => parsePorts('100-20')).toThrow(/ao contrário: 100-20 \(use 20-100\)/);
    expect(() => parsePorts('http')).toThrow(/não é uma porta/);
  });

  it('forma compacta e serviços conhecidos', () => {
    expect(compactPorts([5, 1, 2, 3, 9, 10])).toBe('1-3, 5, 9-10');
    expect(compactPorts([])).toBe('');
    expect(serviceFor(3389)).toMatchObject({ name: 'RDP', risk: 'alto' });
    expect(serviceFor(3050).about).toMatch(/Firebird/);
    expect(serviceFor(31337)).toBeNull();
  });
});

describe('apresentações (banners)', () => {
  const id = (s, o) => identify(Buffer.isBuffer(s) ? s : Buffer.from(s, 'latin1'), o);
  it('SSH, HTTP, FTP, SMTP, POP3, IMAP, Redis, VNC', () => {
    expect(id('SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n')).toEqual({ service: 'SSH', product: 'OpenSSH', version: '9.6p1', detail: 'protocolo 2.0 · Ubuntu-3ubuntu13' });
    expect(id('HTTP/1.1 301 Moved Permanently\r\nServer: nginx/1.24.0\r\nLocation: https://x/\r\n\r\n')).toMatchObject({ service: 'HTTP', product: 'nginx', version: '1.24.0', status: 301, detail: 'HTTP 301 Moved Permanently · redireciona para https://x/' });
    expect(id('HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0\r\n\r\n', { probe: 'https' })).toMatchObject({ service: 'HTTPS', product: 'Microsoft-IIS', version: '10.0' });
    expect(id('220 (vsFTPd 3.0.5)\r\n')).toMatchObject({ service: 'FTP', product: 'vsFTPd', version: '3.0.5' });
    expect(id('220 mail.exemplo.com ESMTP Postfix (Ubuntu)\r\n')).toMatchObject({ service: 'SMTP', product: 'Postfix' });
    expect(id('+OK Dovecot ready.\r\n').service).toBe('POP3');
    expect(id('* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n')).toMatchObject({ service: 'IMAP', product: 'Dovecot' });
    expect(id('-NOAUTH Authentication required.\r\n').service).toBe('Redis');
    expect(id('RFB 003.008\n')).toMatchObject({ service: 'VNC', version: '003.008' });
    expect(id('qualquer coisa')).toBeNull();
    expect(identify(Buffer.alloc(0))).toBeNull();
  });

  it('saudação binária do MySQL e do MariaDB', () => {
    const greeting = (version) => {
      const body = Buffer.concat([Buffer.from([10]), Buffer.from(`${version}\0`), Buffer.alloc(30, 1)]);
      return Buffer.concat([Buffer.from([body.length, 0, 0, 0]), body]);
    };
    expect(id(greeting('8.0.36'))).toMatchObject({ service: 'MySQL', version: '8.0.36' });
    expect(id(greeting('5.5.5-10.11.6-MariaDB-0+deb12u1'))).toMatchObject({ service: 'MariaDB', version: '10.11.6' });
  });

  it('limpa o que vai para a tela', () => {
    expect(cleanBanner(Buffer.from('SSH-2.0-X\r\n\u0000\u0001ok'))).toBe('SSH-2.0-X ⏎ ··ok');
    expect(cleanBanner('a'.repeat(500))).toHaveLength(200);
  });
});
