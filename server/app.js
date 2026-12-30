/**
 * API do Batedor. Tudo em /api; com ADMIN_KEY definida, exige o cabeçalho X-Api-Key
 * (um serviço que varre a rede não pode ficar aberto para qualquer um).
 */
import { createHash, timingSafeEqual } from 'node:crypto';
import { HttpError, SECURITY_HEADERS, createHttpServer, createRouter, readJson, sendJson, sendText } from './http.js';
import { LIMITS, NotFoundError, StateError, ValidationError, scanCsv } from './scans.js';
import { PRESETS } from '../shared/ports.js';

const digest = (s) => createHash('sha256').update(String(s)).digest();

export function createBatedorServer({ scans, adminKey = '', staticDir = null, corsOrigins = [], rateLimit = { limit: 300, windowMs: 60_000 }, heartbeatMs = 15_000 }) {
  const expected = adminKey ? digest(adminKey) : null;
  const handle = (handler) => async (ctx) => {
    if (expected) {
      const given = ctx.req.headers['x-api-key'];
      if (!given) throw new HttpError(401, 'missing_key', 'Este Batedor exige a chave de acesso (cabeçalho X-Api-Key).');
      if (!timingSafeEqual(digest(given), expected)) throw new HttpError(401, 'invalid_key', 'Chave de acesso inválida.');
    }
    try {
      return await handler(ctx);
    } catch (error) {
      if (error instanceof ValidationError) throw new HttpError(422, 'validation_failed', error.message, error.reason ? { reason: error.reason } : undefined);
      if (error instanceof NotFoundError) throw new HttpError(404, 'not_found', error.message);
      if (error instanceof StateError) throw new HttpError(409, 'invalid_state', error.message);
      throw error;
    }
  };

  const router = createRouter()
    .get(
      '/api/config',
      handle(({ res }) =>
        sendJson(res, 200, {
          allowPublic: scans.allowPublic,
          limits: LIMITS,
          presets: Object.fromEntries(Object.entries(PRESETS).map(([k, v]) => [k, { label: v.label, count: v.ports ? v.ports.length : 65535 }])),
          keyRequired: Boolean(expected),
        }),
      ),
    )
    .get('/api/varreduras', handle(({ res }) => sendJson(res, 200, scans.list())))
    .post(
      '/api/varreduras',
      handle(async ({ req, res }) => {
        const scan = await scans.start(await readJson(req));
        sendJson(res, 202, scan, { Location: `/api/varreduras/${scan.id}` });
      }),
    )
    .get('/api/varreduras/:id', handle(({ res, params }) => sendJson(res, 200, scans.get(params.id))))
    .post('/api/varreduras/:id/cancelar', handle(({ res, params }) => sendJson(res, 200, scans.cancel(params.id))))
    .delete(
      '/api/varreduras/:id',
      handle(async ({ res, params }) => {
        await scans.remove(params.id);
        sendJson(res, 204);
      }),
    )
    .get(
      '/api/varreduras/:id/relatorio.csv',
      handle(({ res, params }) => {
        const v = scans.get(params.id);
        const name = `varredura-${v.target.input.replace(/[^\w.-]+/g, '_')}-${v.startedAt.slice(0, 10)}.csv`;
        sendText(res, 200, scanCsv(v), 'text/csv; charset=utf-8', { 'Content-Disposition': `attachment; filename="${name}"` });
      }),
    )
    // Andamento ao vivo (Server-Sent Events). Lido com fetch, para poder mandar a chave no cabeçalho.
    .get(
      '/api/varreduras/:id/eventos',
      handle(({ req, res, params }) => {
        scans.get(params.id); // 404 antes de abrir o fluxo
        res.writeHead(200, { ...SECURITY_HEADERS, ...res.extraHeaders, 'Content-Type': 'text/event-stream; charset=utf-8', 'Cache-Control': 'no-store', Connection: 'keep-alive', 'X-Accel-Buffering': 'no' });
        const send = (type, data) => res.write(`event: ${type}\ndata: ${JSON.stringify(data)}\n\n`);
        send('inicio', scans.get(params.id));
        let stop = () => {};
        const beat = setInterval(() => res.write(': ainda aqui\n\n'), heartbeatMs);
        const end = () => {
          clearInterval(beat);
          stop();
        };
        stop = scans.subscribe(params.id, (type, data) => {
          send(type, data);
          if (type === 'fim') {
            end();
            res.end();
          }
        });
        req.on('close', end);
      }),
    );

  return createHttpServer({ router, staticDir, corsOrigins, rateLimit });
}
