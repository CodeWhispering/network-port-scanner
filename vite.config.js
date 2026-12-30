import { defineConfig } from 'vite';

// Em desenvolvimento e no preview, /api vai para o servidor do Batedor (porta 3027).
const proxy = { '/api': { target: 'http://127.0.0.1:3027', changeOrigin: false } };

export default defineConfig({
  server: { proxy },
  preview: { proxy },
});
