![Batedor — varredura de portas](.github/banner.png)

# Batedor — varredura de portas

[![Testes](https://github.com/CodeWhispering/network-port-scanner/actions/workflows/testes.yml/badge.svg)](https://github.com/CodeWhispering/network-port-scanner/actions/workflows/testes.yml)

Mostra quais portas TCP estão abertas na **sua** rede e o que cada uma expõe. Varre um computador ou a rede inteira (até /24) e identifica o serviço pela apresentação que ele manda (SSH, HTTP, FTP, MySQL, TLS…). Para cada porta, explica o risco de deixá-la acessível e compara com a varredura anterior: "a 3389 abriu desde a semana passada".

Tem painel ao vivo e linha de comando. **Alvos públicos são bloqueados por padrão.**

![Batedor — varredura de uma rede de laboratório, com a porta 3389 que abriu desde a varredura anterior](screenshots/desktop.png)

## Fluxo principal

![Fluxo: nova varredura, progresso ao vivo e porta que abriu desde a varredura anterior](.github/fluxo.gif)

## Como funciona

É uma varredura TCP **"connect"**, a mesma do `nmap -sT`: o Batedor abre uma conexão comum em cada porta, como um navegador faria. Não forja pacotes e não precisa de administrador.

| Resultado | O que aconteceu |
|---|---|
| **Aberta** | conectou: há um programa escutando |
| **Fechada** | o computador respondeu "ninguém aqui" (RST) |
| **Filtrada** | nenhuma resposta até o tempo limite: firewall descartando, ou host desligado |
| **Inalcançável** | não existe rota até o endereço |
| **Bloqueada aqui** | o firewall ou antivírus **deste** computador impediu a conexão |

### Identificação do serviço

Em cada porta aberta, o Batedor:

1. **espera a apresentação**: SSH, FTP, SMTP, POP3, IMAP, VNC e MySQL/MariaDB (inclusive a saudação binária) se apresentam sozinhos. Daí saem o produto e a versão (`OpenSSH 9.6p1`, `vsFTPd 3.0.5`, `MySQL 8.0.36`);
2. **pergunta como HTTP** (`HEAD /`) se o serviço não falou nada, e lê `Server`, `X-Powered-By` e redirecionamentos. Em portas de servidor web (80, 8080, 3000…) a pergunta vai direto;
3. **tenta TLS** se nada fez sentido, e mostra a versão do protocolo, de quem é o certificado, quem emitiu, se é autoassinado e o HTTP por dentro.

Quando nada responde, o serviço aparece como **provável**, pelo número da porta.

**Só lê**: não tenta login, não testa vulnerabilidades, não envia nada além do `HEAD /`.

### Riscos de cada porta

Uma tabela própria com cerca de 70 portas diz **o que costuma rodar ali** e o **risco de deixá-la acessível**:

- **alto**: SMB, RDP, Telnet, bancos de dados, Redis, Docker sem TLS…
- **atenção**: SSH, SMTP, impressora RAW…
- **observação**: HTTP sem criptografia…

Entram também portas comuns em ERPs brasileiros, como o **Firebird** (3050) e o **servidor DBISAM** (12005/12006). As notas são orientações gerais, não um teste de vulnerabilidade.

## Recursos

- **Alvos**:
  - IP (v4 ou v6) ou nome, que é resolvido **uma vez**, e a varredura usa o endereço resolvido;
  - URL colada, de onde só o host é aproveitado;
  - **rede inteira** até /24 (254 endereços).
- **Descoberta de hosts** nas redes: antes da varredura completa, o Batedor testa 8 portas típicas em cada endereço. Só varre quem respondeu, aberta ou fechada, e não espera o tempo limite em 250 endereços vazios.
- **Portas**:
  - lista (`22,80,443`) e intervalos (`8000-8100`);
  - conjuntos prontos: mais comuns (100), servidores web, bancos de dados, Windows e acesso remoto, bem conhecidas (1–1024), todas (65535).
- **Ajustes**:
  - espera por porta (100 ms a 10 s);
  - conexões ao mesmo tempo (até 500);
  - ler ou não a apresentação;
  - descobrir ou não os hosts.
- **Ao vivo**: barra de andamento e cada porta aberta aparecendo na hora, com cancelamento.
- **Comparação** com a última varredura do mesmo alvo: o que abriu e o que fechou. Portas que não foram varridas agora não contam como "fechou".
- **Histórico** das últimas 30 varreduras em `data/historico.json`. Painel e linha de comando usam o mesmo arquivo.
- **Relatórios**: CSV para o Excel (uma linha por porta aberta, com risco e apresentação) e JSON.

## Segurança e escopo

- **Só a rede local por padrão**: loopback, redes privadas (10/8, 172.16/12, 192.168/16), link-local e IPv6 ULA.
  - O CGNAT da operadora (100.64/10) conta como público, porque não é a sua rede.
  - Multicast, broadcast e 0.0.0.0 são recusados sempre.
  - Um nome que resolve para um endereço público é tratado como público.
- **Alvo público** exige duas coisas:
  - o servidor configurado com `PERMITIR_ALVOS_PUBLICOS=1`;
  - em cada varredura, a confirmação "tenho autorização por escrito do dono".

  Na linha de comando, a confirmação é o `--autorizado`.
- **Painel**: escuta só em `127.0.0.1`. Para abrir na rede, defina `HOST` **e** `ADMIN_KEY`. O servidor não sobe com `HOST` de rede sem chave.
- **Limites de carga**:
  - no máximo 70 mil tentativas por varredura;
  - 2 varreduras ao mesmo tempo;
  - limite de requisições na API.

Só varra sistemas seus ou com autorização por escrito do dono. Varreduras em redes de terceiros costumam ser proibidas por contrato e podem disparar alertas de segurança.

## Instalação

> **No Windows:** dois cliques em `iniciar.bat` instalam as dependências (só na primeira vez) e abrem o projeto com os dados de demonstração.

```bash
npm install
cp .env.example .env        # Windows: copy .env.example .env  (opcional: os padrões já funcionam)
npm run build
npm start                   # http://127.0.0.1:3027
```

Desenvolvimento: `npm run dev`, com a API na porta 3027 e o Vite na 5173.

### Laboratório e demonstração

Para ver o Batedor funcionando sem varrer a sua rede, há uma **"rede de escritório" de mentira** em `127.0.0.2` a `127.0.0.6`: servidor de arquivos, servidor do ERP, impressora, NAS e a máquina do desenvolvedor.

Esses serviços **só se apresentam** como os de verdade fariam (o banner do OpenSSH, a saudação do MySQL…); não fazem o trabalho deles. Os endereços `127.x` são sempre este computador.

```bash
npm run demo                # laboratório + Batedor + uma varredura já feita; varra 127.0.0.0/29 de novo
npm run demo -- --alto      # portas do laboratório + 10000 (no Linux, portas < 1024 pedem administrador)
npm run laboratorio         # só o laboratório, para usar com npm start ou com a linha de comando
```

No macOS, os endereços `127.0.0.2–6` precisam ser criados antes (`sudo ifconfig lo0 alias 127.0.0.2 up`, e assim por diante). No Windows e no Linux eles já existem.

## Linha de comando

```bash
npm run batedor -- 127.0.0.1
npm run batedor -- 192.168.0.0/24 -p windows
npm run batedor -- servidor.local -p 1-1024 --csv relatorio.csv
npm run batedor -- 192.168.0.10 -p bancos --json
```

| Opção | Para |
|---|---|
| `-p <portas>` | Lista, intervalo ou conjunto (`comuns`, `web`, `bancos`, `windows`, `bem-conhecidas`, `todas`) |
| `-t <ms>`, `-c <n>` | Espera por porta e conexões ao mesmo tempo |
| `--sem-banner`, `--sem-descoberta` | Mais rápido / varre todos os endereços da rede |
| `--autorizado` | Libera alvo público (você declara ter autorização) |
| `--json`, `--csv <arquivo>` | Saídas |

Detalhes:

- Ctrl+C cancela a varredura e mostra o que já foi achado.
- **Códigos de saída**: 0 terminou, 1 cancelada, 2 erro no pedido.

## API

| Método e rota | Para |
|---|---|
| `GET /api/config` | Escopo, limites e conjuntos de portas |
| `POST /api/varreduras` | Inicia (`alvo`, `portas`, `timeoutMs`, `concorrencia`, `banners`, `descobrir`, `autorizado`) → 202 |
| `GET /api/varreduras/:id/eventos` | Andamento ao vivo (Server-Sent Events: `inicio`, `host`, `aberta`, `progresso`, `fim`) |
| `GET /api/varreduras` · `/:id` · `/:id/relatorio.csv` | Histórico, resultado e relatório |
| `POST /api/varreduras/:id/cancelar` · `DELETE /api/varreduras/:id` | Cancelar e apagar |

- **Chave de acesso**: com `ADMIN_KEY`, toda rota exige o cabeçalho `X-Api-Key`. O painel lê os eventos com `fetch`, e não com `EventSource`, justamente para poder enviar a chave.
- **Erros**: vêm em JSON, com mensagem em português.

## Tecnologias

- **Node.js 20+**, sem dependências no servidor:
  - `node:net` e `node:tls` para as conexões;
  - `node:dns` para resolver nomes;
  - `node:http` com roteador próprio.
- `shared/scope.js`: alvo, CIDR e classificação dos endereços, IPv4 e IPv6.
- `shared/ports.js`: portas, conjuntos e riscos.
- `server/banner.js`: reconhece os serviços.
- `server/scanner.js`: sonda e fila com limite.
- `server/scans.js`: varreduras, descoberta, comparação e histórico.
- **Painel**: JavaScript puro e **Vite**, com as fontes Exo 2 e Share Tech Mono (Fontsource).
- **Vitest** + **jsdom** nos testes.

## Arquitetura

```mermaid
flowchart LR
  UI["Página ou CLI<br/>(bin/batedor.js)"] --> SC["shared/scope.js<br/>só rede local por padrão"]
  SC --> S["scanner.js<br/>TCP connect, pool de conexões"]
  S --> BN["banner.js<br/>apresentação → HEAD / → TLS"]
  BN --> P["shared/ports.js<br/>~70 portas com risco"]
  S -->|"SSE: host por host"| UI
  S --> H["scans.js<br/>histórico e diferença"]
```

## Decisões técnicas

- Varredura **TCP connect** (como `nmap -sT`): não forja pacotes e não precisa de administrador.
- Escopo travado na **rede local** por padrão; nome que resolve para IP público conta como público.
- Identificação só lendo: espera a apresentação, depois `HEAD /`, depois TLS. Não tenta login nem explora nada.
- Concorrência limitada por um pool, para não derrubar a rede nem o próprio computador.
- A diferença entre varreduras ("abriu desde a anterior") é o que interessa no dia a dia.

## Estrutura

```
network-port-scanner/
├── bin/batedor.js           # Linha de comando
├── server/                  # index.js · app.js (API) · scans.js · scanner.js · banner.js · http.js
├── shared/                  # scope.js · ports.js (também usados pelo painel)
├── src/                     # Painel: main.js, style.css, dom.js
├── scripts/                 # dev.js · demo.mjs · laboratorio.mjs
└── tests/
```

## Testes

```bash
npm test
```

35 testes:

- **Escopo**:
  - local × público × proibido em IPv4 e IPv6 (inclusive `::ffff:` e CGNAT);
  - redes de /24 a /32;
  - URL colada;
  - nome que resolve para um IP público;
  - autorização em duas etapas.
- **Portas e apresentações**:
  - listas, intervalos, conjuntos e erros;
  - SSH, HTTP/HTTPS, FTP, SMTP, POP3, IMAP, Redis, VNC;
  - **saudação binária do MySQL e do MariaDB**.
- **Sonda contra servidores de verdade no loopback**:
  - aberta com apresentação;
  - HTTP perguntado;
  - serviço mudo;
  - **TLS com certificado gerado na hora** pelo `openssl` (pulado se não houver `openssl`);
  - fechada.
- **Filtrada**: simulada, porque no loopback o sistema sempre responde.
- **Fila**: o limite de conexões é respeitado e o cancelamento para a fila.
- **Varredura de verdade no laboratório**: a rede `127.0.0.0/29` com os 13 serviços achados nos hosts certos e identificados (OpenSSH 8.2p1, IIS 10.0, vsFTPd 3.0.5, MySQL 8.0.36, Redis).
- **Regras**:
  - limites;
  - descoberta de hosts (só os que responderam são varridos);
  - comparação com a anterior, inclusive depois de reabrir o histórico do arquivo;
  - cancelamento e limite de simultâneas;
  - CSV.
- **API**: eventos ao vivo do início ao fim, relatório, erros 422/404/409, chave de acesso.
- **Linha de comando**: laboratório, JSON, CSV e recusa de alvo público.
- **Painel** (jsdom, contra o servidor):
  - dicas do alvo e das portas;
  - erro de escopo;
  - varredura ao vivo de uma rede;
  - riscos;
  - comparação;
  - cancelamento;
  - histórico e apagar.

Também verificado no Chrome (desktop e mobile) com a demonstração.

## Licença

MIT
