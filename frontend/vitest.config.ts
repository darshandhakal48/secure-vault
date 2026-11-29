import path from 'node:path';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  resolve: {
    alias: {
      '@': path.resolve(import.meta.dirname, './src'),
    },
  },
  test: {
    projects: [
      {
        extends: true,
        test: {
          name: 'crypto',
          environment: 'node',
          include: ['tests/crypto/**/*.test.ts'],
        },
      },
      {
        extends: true,
        test: {
          name: 'foundation',
          environment: 'jsdom',
          include: ['tests/{foundation,features}/**/*.test.{ts,tsx}'],
          setupFiles: ['tests/setup.ts'],
        },
      },
    ],
    coverage: {
      provider: 'v8',
      reporter: ['text', 'lcov'],
      reportsDirectory: './coverage',
      include: [
        'src/lib/{crypto,api,validation,vault}/**/*.ts',
        'src/lib/{clipboard,date,preferences}.ts',
        'src/hooks/**/*.ts',
        'src/app/**/*.{ts,tsx}',
        'src/components/**/*.{ts,tsx}',
        'src/features/**/*.{ts,tsx}',
      ],
      exclude: ['src/**/types.ts', 'src/**/index.ts'],
    },
  },
});
