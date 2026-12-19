// Build 1/2: popup page (ES modules are fine for extension pages).
// The content script is built separately by vite.content.config.ts,
// because Chrome content scripts cannot be ES modules.
import { resolve } from 'node:path';
import { defineConfig } from 'vite';

const projectRoot = import.meta.dirname;

export default defineConfig({
  root: 'src',
  publicDir: resolve(projectRoot, 'public'), // manifest.json is copied as-is
  base: './',
  build: {
    outDir: resolve(projectRoot, 'dist'),
    emptyOutDir: true,
    rollupOptions: {
      input: { popup: resolve(projectRoot, 'src/popup/popup.html'), worker: resolve(projectRoot, 'src/reputation/worker.ts') },
      output: {
        entryFileNames: chunk => chunk.name === 'worker' ? 'worker.js' : 'assets/[name]-[hash].js',
        codeSplitting: {
          groups: [{ name: 'unicode', test: /unicode-security\.json|node_modules\/(?:tr46|bidi-js|punycode)\// }],
        },
      },
    },
  },
});
