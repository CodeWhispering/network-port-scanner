// Portas: leitura da lista digitada ("22,80,8000-8100"), conjuntos prontos e o que costuma
// rodar em cada uma — com o risco de deixá-la acessível. As notas de risco são orientações
// gerais (o Batedor não testa vulnerabilidades, só vê se a porta responde).

export class PortSpecError extends Error {}

/** Serviço típico por porta: nome, o que é e, se houver, o risco de expor. */
export const SERVICES = {
  20: { name: 'FTP (dados)', about: 'Canal de dados do FTP.' },
  21: { name: 'FTP', about: 'Transferência de arquivos.', risk: 'alto', note: 'Senha e arquivos trafegam sem criptografia. Prefira SFTP (porta 22) ou FTPS.' },
  22: { name: 'SSH', about: 'Acesso remoto ao terminal, criptografado.', risk: 'atencao', note: 'Se estiver acessível pela internet, use chave em vez de senha e bloqueie tentativas repetidas (fail2ban).' },
  23: { name: 'Telnet', about: 'Acesso remoto antigo.', risk: 'alto', note: 'Sem criptografia nenhuma: a senha passa em texto puro. Desative e use SSH. Comum em roteadores e câmeras velhos.' },
  25: { name: 'SMTP', about: 'Envio de e-mail entre servidores.', risk: 'atencao', note: 'Num servidor de e-mail é normal. Em outra máquina, pode ser um relay aberto usado para spam.' },
  53: { name: 'DNS', about: 'Resolução de nomes.', risk: 'atencao', note: 'Se for um servidor DNS aberto para a internet, pode ser usado em ataques de amplificação.' },
  67: { name: 'DHCP', about: 'Distribui endereços IP na rede.' },
  69: { name: 'TFTP', about: 'Transferência de arquivos sem senha.', risk: 'alto', note: 'Sem autenticação: só deveria existir em redes isoladas (boot de rede, telefones IP).' },
  80: { name: 'HTTP', about: 'Site ou painel web sem criptografia.', risk: 'info', note: 'Se for um painel com login, a senha trafega sem criptografia: prefira HTTPS. Em sites, o normal é redirecionar para HTTPS.' },
  88: { name: 'Kerberos', about: 'Autenticação do Active Directory.' },
  110: { name: 'POP3', about: 'Leitura de e-mail.', risk: 'atencao', note: 'Sem TLS, a senha do e-mail trafega aberta. Prefira POP3S (995).' },
  111: { name: 'RPC (portmapper)', about: 'Serviços RPC do Unix (NFS).', risk: 'alto', note: 'Não deveria estar acessível fora da rede interna.' },
  123: { name: 'NTP', about: 'Sincronização de relógio.' },
  135: { name: 'MS-RPC', about: 'Serviços remotos do Windows.', risk: 'alto', note: 'Nunca deve ficar acessível pela internet.' },
  137: { name: 'NetBIOS (nomes)', about: 'Nomes de computadores Windows na rede.', risk: 'alto', note: 'Só faz sentido dentro da rede local.' },
  139: { name: 'NetBIOS (sessão)', about: 'Compartilhamento de arquivos Windows antigo.', risk: 'alto', note: 'Nunca deve ficar acessível pela internet.' },
  143: { name: 'IMAP', about: 'Leitura de e-mail.', risk: 'atencao', note: 'Sem TLS, a senha do e-mail trafega aberta. Prefira IMAPS (993).' },
  161: { name: 'SNMP', about: 'Monitoramento de equipamentos de rede.', risk: 'alto', note: 'Com a comunidade padrão "public", qualquer um lê a configuração do equipamento.' },
  389: { name: 'LDAP', about: 'Diretório de usuários (Active Directory).', risk: 'alto', note: 'Sem TLS e acessível de fora, expõe usuários e grupos.' },
  443: { name: 'HTTPS', about: 'Site ou painel web com criptografia.' },
  445: { name: 'SMB', about: 'Compartilhamento de arquivos e impressoras do Windows.', risk: 'alto', note: 'Nunca deve ficar acessível pela internet (foi a porta do WannaCry). Na rede local, mantenha o Windows atualizado e o SMBv1 desligado.' },
  465: { name: 'SMTPS', about: 'Envio de e-mail com TLS.' },
  500: { name: 'IKE (VPN IPsec)', about: 'Negociação de VPN.' },
  514: { name: 'Syslog', about: 'Recebimento de logs.' },
  515: { name: 'LPD', about: 'Impressão em rede (antigo).' },
  587: { name: 'SMTP (envio)', about: 'Envio de e-mail por clientes, com autenticação.' },
  631: { name: 'IPP', about: 'Impressão em rede (CUPS).' },
  636: { name: 'LDAPS', about: 'Diretório de usuários com TLS.' },
  873: { name: 'rsync', about: 'Sincronização de arquivos.', risk: 'alto', note: 'Módulos sem senha deixam qualquer um baixar os arquivos.' },
  993: { name: 'IMAPS', about: 'Leitura de e-mail com TLS.' },
  995: { name: 'POP3S', about: 'Leitura de e-mail com TLS.' },
  1080: { name: 'SOCKS', about: 'Proxy.', risk: 'alto', note: 'Proxy aberto é usado por terceiros para esconder a origem de ataques.' },
  1194: { name: 'OpenVPN', about: 'VPN.' },
  1433: { name: 'SQL Server', about: 'Banco de dados Microsoft.', risk: 'alto', note: 'Banco de dados só deveria aceitar conexões da rede interna ou por VPN. Alvo constante de força bruta no usuário "sa".' },
  1521: { name: 'Oracle', about: 'Banco de dados Oracle.', risk: 'alto', note: 'Banco de dados só deveria aceitar conexões da rede interna ou por VPN.' },
  1723: { name: 'PPTP', about: 'VPN antiga.', risk: 'alto', note: 'Criptografia quebrada há anos: troque por WireGuard ou OpenVPN.' },
  1883: { name: 'MQTT', about: 'Mensagens de dispositivos IoT.', risk: 'atencao', note: 'Sem senha, qualquer um lê e publica nas filas dos dispositivos.' },
  2049: { name: 'NFS', about: 'Compartilhamento de arquivos Unix.', risk: 'alto', note: 'Não deveria estar acessível fora da rede interna.' },
  2375: { name: 'Docker (API)', about: 'Controle do Docker sem TLS.', risk: 'alto', note: 'Quem acessa esta porta controla o servidor inteiro. Nunca deixe exposta.' },
  2376: { name: 'Docker (API TLS)', about: 'Controle do Docker com TLS.' },
  3000: { name: 'HTTP (dev)', about: 'Comum em aplicações Node, Grafana e servidores de desenvolvimento.', risk: 'info', note: 'Servidor de desenvolvimento esquecido aberto costuma ter debug ligado.' },
  3050: { name: 'Firebird', about: 'Banco de dados Firebird/InterBase (comum em ERPs Delphi).', risk: 'alto', note: 'Banco de dados só deveria aceitar conexões da rede interna ou por VPN. Troque a senha padrão do SYSDBA ("masterkey").' },
  3128: { name: 'Proxy HTTP (Squid)', about: 'Proxy web.', risk: 'atencao', note: 'Se aceitar conexões de fora sem autenticação, vira proxy aberto.' },
  3306: { name: 'MySQL/MariaDB', about: 'Banco de dados.', risk: 'alto', note: 'Banco de dados só deveria aceitar conexões da rede interna ou por VPN.' },
  3389: { name: 'RDP', about: 'Área de Trabalho Remota do Windows.', risk: 'alto', note: 'Exposto na internet, recebe tentativas de senha o tempo todo e é porta de entrada de ransomware. Acesse por VPN.' },
  3690: { name: 'Subversion', about: 'Controle de versão.' },
  4369: { name: 'EPMD (Erlang)', about: 'Usado pelo RabbitMQ.' },
  5000: { name: 'HTTP (dev/UPnP)', about: 'Comum em Flask, painéis de NAS e AirPlay.' },
  5060: { name: 'SIP', about: 'Telefonia VoIP.', risk: 'atencao', note: 'Ramais com senha fraca são usados para ligações internacionais pagas por você.' },
  5353: { name: 'mDNS', about: 'Descoberta de dispositivos na rede (Bonjour).' },
  5432: { name: 'PostgreSQL', about: 'Banco de dados.', risk: 'alto', note: 'Banco de dados só deveria aceitar conexões da rede interna ou por VPN.' },
  5672: { name: 'AMQP (RabbitMQ)', about: 'Fila de mensagens.', risk: 'atencao', note: 'O usuário padrão guest/guest só deveria funcionar em localhost.' },
  5900: { name: 'VNC', about: 'Acesso remoto à tela.', risk: 'alto', note: 'Muitas instalações têm senha fraca ou nenhuma. Acesse por VPN ou túnel SSH.' },
  5985: { name: 'WinRM (HTTP)', about: 'Administração remota do Windows (PowerShell).', risk: 'alto', note: 'Não deveria estar acessível fora da rede de administração.' },
  5986: { name: 'WinRM (HTTPS)', about: 'Administração remota do Windows (PowerShell).', risk: 'atencao', note: 'Restrinja a quem administra os servidores.' },
  6379: { name: 'Redis', about: 'Banco em memória / cache.', risk: 'alto', note: 'Sem senha por padrão em versões antigas: quem acessa lê e apaga tudo, e às vezes executa comandos no servidor.' },
  6443: { name: 'Kubernetes API', about: 'Controle de um cluster Kubernetes.', risk: 'atencao', note: 'Restrinja a quem administra o cluster.' },
  8000: { name: 'HTTP (alternativo)', about: 'Comum em Django e servidores de desenvolvimento.' },
  8008: { name: 'HTTP (alternativo)', about: 'Servidor web alternativo.' },
  8080: { name: 'HTTP (alternativo)', about: 'Proxy, Tomcat, Jenkins e painéis de equipamentos.', risk: 'info', note: 'Painéis administrativos nesta porta costumam ficar sem HTTPS e com a senha padrão.' },
  8081: { name: 'HTTP (alternativo)', about: 'Servidor web alternativo.' },
  8443: { name: 'HTTPS (alternativo)', about: 'Painéis web com TLS.' },
  8888: { name: 'HTTP (alternativo)', about: 'Jupyter e servidores de desenvolvimento.', risk: 'atencao', note: 'Um Jupyter sem senha permite executar código no computador.' },
  9000: { name: 'HTTP (alternativo)', about: 'Portainer, SonarQube, PHP-FPM.' },
  9090: { name: 'HTTP (alternativo)', about: 'Prometheus, Cockpit.' },
  9100: { name: 'Impressão (RAW/JetDirect)', about: 'Impressora de rede.', risk: 'atencao', note: 'Qualquer um que alcança a porta imprime (e às vezes altera a configuração da impressora).' },
  9200: { name: 'Elasticsearch', about: 'Busca e análise de dados.', risk: 'alto', note: 'Sem autenticação nas versões antigas: vazamentos de bancos inteiros começam aqui.' },
  10000: { name: 'Webmin', about: 'Painel de administração de servidor Linux.', risk: 'atencao', note: 'Painel de administração: restrinja o acesso.' },
  11211: { name: 'Memcached', about: 'Cache em memória.', risk: 'alto', note: 'Sem autenticação; aberto para a internet, é usado em ataques de amplificação.' },
  12005: { name: 'DBISAM Server', about: 'Servidor de banco DBISAM (ERPs em Delphi).', risk: 'atencao', note: 'Só deveria aceitar conexões da rede interna ou por VPN.' },
  12006: { name: 'DBISAM Server (admin)', about: 'Administração remota do servidor DBISAM.', risk: 'alto', note: 'Porta de administração: não deveria estar acessível fora da rede interna.' },
  27017: { name: 'MongoDB', about: 'Banco de dados.', risk: 'alto', note: 'Instalações antigas aceitam conexão sem senha. Só deveria aceitar a rede interna.' },
  51820: { name: 'WireGuard', about: 'VPN (UDP; não aparece numa varredura TCP).' },
};

/** Conjuntos prontos. */
export const PRESETS = {
  comuns: {
    label: 'Mais comuns',
    ports: [
      20, 21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 119, 135, 139, 143, 161, 179, 389, 443, 445, 465, 514, 515, 548, 554, 587, 631, 636, 873, 990, 993, 995, 1025, 1080, 1194, 1433, 1521, 1701, 1723, 1883, 1900, 2000, 2049, 2082, 2083, 2181, 2375, 2376, 3000, 3050, 3128, 3268, 3306, 3389, 3690, 4369, 4443, 5000, 5001, 5060, 5222, 5432, 5555, 5601, 5672, 5900, 5901, 5985, 5986, 6000, 6379, 6443, 7001, 7070, 8000, 8008, 8009, 8080, 8081, 8088, 8443, 8888, 9000, 9001, 9042, 9090, 9100, 9200, 9300, 9418, 10000, 11211, 12005, 12006, 15672, 27017, 50000, 5353, 49152, 8291,
    ],
  },
  web: { label: 'Servidores web', ports: [80, 81, 443, 3000, 4200, 5000, 5173, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090] },
  bancos: { label: 'Bancos de dados', ports: [1433, 1521, 3050, 3306, 5432, 6379, 9042, 9200, 11211, 12005, 27017] },
  windows: { label: 'Windows e acesso remoto', ports: [135, 139, 445, 3389, 5900, 5985, 5986] },
  bem_conhecidas: { label: 'Bem conhecidas (1–1024)', ports: Array.from({ length: 1024 }, (_, i) => i + 1) },
  todas: { label: 'Todas (1–65535)', ports: null },
};

/** Lê "22,80,443", "1-1024", "web", "comuns,8000-8010". Devolve as portas em ordem, sem repetir. */
export function parsePorts(spec) {
  const text = String(spec ?? '').trim().toLowerCase();
  if (!text) throw new PortSpecError('Informe as portas: "22,80,443", "1-1024" ou um conjunto como "comuns".');
  const set = new Set();
  for (const raw of text.split(/[\s,;]+/).filter(Boolean)) {
    const preset = PRESETS[raw.replace(/-/g, '_')];
    if (preset) {
      if (preset.ports) for (const p of preset.ports) set.add(p);
      else for (let p = 1; p <= 65535; p++) set.add(p);
      continue;
    }
    const m = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(raw);
    if (!m) throw new PortSpecError(`"${raw}" não é uma porta nem um intervalo (use 80, 8000-8100 ou ${Object.keys(PRESETS).join(', ')}).`);
    const a = Number(m[1]);
    const b = m[2] === undefined ? a : Number(m[2]);
    for (const p of [a, b]) if (p < 1 || p > 65535) throw new PortSpecError(`A porta ${p} não existe (vai de 1 a 65535).`);
    if (b < a) throw new PortSpecError(`Intervalo ao contrário: ${raw} (use ${b}-${a}).`);
    for (let p = a; p <= b; p++) set.add(p);
  }
  return [...set].sort((x, y) => x - y);
}

export const serviceFor = (port) => SERVICES[port] ?? null;

/** Escreve uma lista de portas de forma compacta: [1,2,3,5] → "1-3, 5". */
export function compactPorts(ports) {
  const out = [];
  const sorted = [...ports].sort((a, b) => a - b);
  for (let i = 0; i < sorted.length; i++) {
    let j = i;
    while (j + 1 < sorted.length && sorted[j + 1] === sorted[j] + 1) j++;
    out.push(j > i ? `${sorted[i]}-${sorted[j]}` : String(sorted[i]));
    i = j;
  }
  return out.join(', ');
}
