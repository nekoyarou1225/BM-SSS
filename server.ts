import path from 'node:path';
import express from 'express';
import { createBmddosApp } from './server/createApp';

const PORT = Number(process.env.PORT || 3000);
const isProd = process.env.NODE_ENV === 'production';

async function main() {
  const runtime = await createBmddosApp();
  const { app } = runtime;

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true, hmr: false },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('/{*splat}', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  const server = app.listen(PORT, '0.0.0.0', () => {
    console.log(`[BM-DDOS v2.0] Server listening on http://localhost:${PORT} (${isProd ? 'production' : 'development'})`);
  });

  const handleExit = async () => {
    server.close();
    await runtime.shutdown();
    process.exit(0);
  };

  process.on('SIGINT', handleExit);
  process.on('SIGTERM', handleExit);
}

main().catch((err) => {
  console.error('[BM-DDOS v2.0] Fatal startup error:', err);
  process.exit(1);
});
