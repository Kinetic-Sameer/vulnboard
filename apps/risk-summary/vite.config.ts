import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';

// Builds one self-contained ES module the host loads at runtime. React is
// bundled in rather than shared: one remote does not justify a shared-deps
// runtime yet (see docs/decisions/0003-micro-frontends.md).
export default defineConfig({
  plugins: [react()],
  base: '/remotes/risk-summary/',
  define: { 'process.env.NODE_ENV': JSON.stringify(process.env['NODE_ENV'] ?? 'production') },
  build: {
    outDir: 'dist/risk-summary',
    emptyOutDir: true,
    // Library builds skip whitespace minification by default; this is a shipped bundle, so minify it fully.
    minify: true,
    rolldownOptions: { output: { minify: true } },
    lib: {
      entry: 'src/remote.tsx',
      formats: ['es'],
      fileName: () => 'risk-summary.js',
    },
  },
  preview: { cors: false },
  test: { environment: 'jsdom' },
});
