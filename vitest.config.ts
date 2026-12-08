import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'node',
    include: [
      'apps/*/tests/**/*.test.ts',
      'apps/*/tests/**/*.test.tsx',
      'packages/*/tests/**/*.test.ts',
    ],
    globals: false,
    testTimeout: 15_000,
  },
});
