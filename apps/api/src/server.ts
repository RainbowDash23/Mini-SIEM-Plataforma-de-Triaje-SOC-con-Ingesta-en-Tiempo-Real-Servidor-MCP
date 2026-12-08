import { createApp } from './app.js';
import { loadConfig } from './config/env.js';

const main = async (): Promise<void> => {
  const config = loadConfig();
  const ctx = await createApp({ config, logger: true });

  const handleSignal = async (signal: string): Promise<void> => {
    ctx.app.log.info({ signal }, 'Shutting down SentinelOps API');
    await ctx.shutdown();
    process.exit(0);
  };

  process.on('SIGINT', () => {
    void handleSignal('SIGINT');
  });
  process.on('SIGTERM', () => {
    void handleSignal('SIGTERM');
  });

  await ctx.app.listen({ host: config.host, port: config.port });
  ctx.app.log.info(
    {
      port: config.port,
      storageMode: config.storageMode,
      demoMode: config.demoMode,
      rulesLoaded: ctx.engine.getRules().length,
      ingestKeyPrefix: ctx.apiKeyGuard.getKeyFingerprint(),
    },
    'SentinelOps API listening',
  );
};

main().catch((error: unknown) => {
  console.error('Fatal startup error:', error);
  process.exit(1);
});
