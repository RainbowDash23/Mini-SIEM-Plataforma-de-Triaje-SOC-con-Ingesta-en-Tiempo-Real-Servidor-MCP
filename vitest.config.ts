import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'node',
    include: [
      'apps/*/tests/**/*.test.ts',
      'apps/*/tests/**/*.test.tsx',
      'packages/*/tests/**/*.test.ts',
    ],
    exclude: [
      '**/node_modules/**',
      '**/dist/**',
      '**/*.integration.test.ts',
      '**/*.integration.test.tsx',
    ],
    globals: false,
    testTimeout: 15_000,
  },
});
