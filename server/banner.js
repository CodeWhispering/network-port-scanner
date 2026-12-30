// Identificação do serviço pela "apresentação" (banner) que ele manda ao conectar, ou pela
// resposta a uma requisição HTTP simples. Só lê — não tenta login nem explora nada.

/** Deixa o banner legível: só caracteres imprimíveis, sem quebras, no máximo 200. */
export function cleanBanner(buf) {
  const text = Buffer.isBuffer(buf) ? buf.toString('latin1') : String(buf ?? '');
  return text
    .replace(/\r?\n/g, ' ⏎ ')
    .replace(/[^\x20-\x7e -ÿ⏎]/g, '·')
    .replace(/(?: ⏎ )+$/, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 200);
}

/**
 * Tenta reconhecer o serviço. Devolve { service, product?, version?, detail? } ou null.
 * `bytes` é o que chegou (Buffer); `probe` diz se foi a resposta a uma requisição HTTP nossa.
 */
export function identify(bytes, { probe = null } = {}) {
  if (!bytes?.length) return null;
  const text = bytes.toString('latin1');

  let m = /^SSH-([\d.]+)-(\S+)(?:\s+(.*))?/.exec(text);
  if (m) {
    const [prod, ver] = m[2].split('_');
    return { service: 'SSH', product: prod, version: ver ?? null, detail: [`protocolo ${m[1]}`, m[3]?.trim()].filter(Boolean).join(' · ') };
  }
  if (/^HTTP\/\d(?:\.\d)? \d{3}/.test(text)) {
    const status = /^HTTP\/[\d.]+ (\d{3})(?: ([^\r\n]*))?/.exec(text);
    const header = (name) => new RegExp(`^${name}:\\s*(.+?)\\s*$`, 'im').exec(text)?.[1] ?? null;
    const server = header('Server');
    const powered = header('X-Powered-By');
    const location = header('Location');
    const parts = [`HTTP ${status[1]}${status[2] ? ` ${status[2].trim()}` : ''}`];
    if (location) parts.push(`redireciona para ${location}`);
    if (powered) parts.push(`X-Powered-By: ${powered}`);
    const sv = /^([A-Za-z][\w.-]*)\/([\w.-]+)/.exec(server ?? '');
    return { service: probe === 'https' ? 'HTTPS' : 'HTTP', product: sv ? sv[1] : server, version: sv ? sv[2] : null, detail: parts.join(' · '), status: Number(status[1]), location };
  }
  m = /^220[ -]([^\r\n]*)/.exec(text);
  if (m) {
    const line = m[1];
    if (/ftp/i.test(line)) return { service: 'FTP', product: /(vsftpd|ProFTPD|Pure-FTPd|FileZilla Server|Microsoft FTP Service)[ /]?([\w.]*)/i.exec(line)?.[1] ?? null, version: /(vsftpd|ProFTPD|Pure-FTPd|FileZilla Server)[ /]([\d.]+)/i.exec(line)?.[2] ?? null, detail: line.trim() };
    if (/smtp|mail|postfix|exim|sendmail/i.test(line)) return { service: 'SMTP', product: /(Postfix|Exim|Sendmail|Microsoft ESMTP|hMailServer)/i.exec(line)?.[1] ?? null, version: null, detail: line.trim() };
    return { service: 'FTP ou SMTP', product: null, version: null, detail: line.trim() };
  }
  if (/^\+OK/.test(text)) return { service: 'POP3', product: null, version: null, detail: cleanBanner(text.split(/\r?\n/)[0]) };
  if (/^\* OK/.test(text)) return { service: 'IMAP', product: /(Dovecot|Courier|Cyrus|Microsoft Exchange)/i.exec(text)?.[1] ?? null, version: null, detail: cleanBanner(text.split(/\r?\n/)[0]) };
  // Saudação do MySQL/MariaDB: 3 bytes de tamanho, 1 de sequência (0), versão do protocolo 10 e a versão em texto
  if (bytes.length > 6 && bytes[3] === 0 && bytes[4] === 10) {
    const end = bytes.indexOf(0, 5);
    if (end > 5) {
      const version = bytes.subarray(5, end).toString('latin1');
      if (/^\d+\.\d+/.test(version)) return { service: /mariadb/i.test(version) ? 'MariaDB' : 'MySQL', product: /mariadb/i.test(version) ? 'MariaDB' : 'MySQL', version: version.replace(/-MariaDB.*$/i, '').replace(/^5\.5\.5-/, ''), detail: null };
    }
  }
  // MySQL recusando a máquina: pacote de erro 0xff com "Host '…' is not allowed"
  if (bytes.length > 5 && bytes[4] === 0xff && /is not allowed to connect/i.test(text)) return { service: 'MySQL', product: 'MySQL', version: null, detail: 'recusou este computador (permissão por host)' };
  if (/^-ERR|^-NOAUTH|^-DENIED/.test(text)) return { service: 'Redis', product: 'Redis', version: null, detail: cleanBanner(text.split(/\r?\n/)[0]) };
  if (/^RFB \d{3}\.\d{3}/.test(text)) return { service: 'VNC', product: null, version: text.slice(4, 11), detail: 'protocolo RFB' };
  if (/^AMQP/.test(text)) return { service: 'AMQP', product: 'RabbitMQ (ou outro AMQP)', version: null, detail: null };
  return null;
}

/** Requisição HTTP mínima, usada quando o serviço não se apresenta sozinho. */
export const httpProbe = (host) => `HEAD / HTTP/1.0\r\nHost: ${host.includes(':') ? `[${host}]` : host}\r\nUser-Agent: Batedor (varredura autorizada)\r\nConnection: close\r\n\r\n`;
