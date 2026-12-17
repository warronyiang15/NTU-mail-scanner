// Build 2/2: NTU WebMail content script, bundled into one IIFE file.
import { resolve } from 'node:path';
import { defineConfig } from 'vite';

const projectRoot = import.meta.dirname;

export default defineConfig({
  publicDir: false,
  build: {
    outDir: resolve(projectRoot, 'dist'),
    emptyOutDir: false, // keep the popup build from step 1
    lib: {
      entry: resolve(projectRoot, 'src/platforms/ntu-webmail/content.ts'),
      formats: ['iife'],
      name: 'NtuMailScanner',
      fileName: () => 'content-ntu-webmail.js',
    },
  },
});
