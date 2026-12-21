import fs from 'node:fs';
import path from 'node:path';
import type { Plugin } from 'vite';
import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';
import { viteSingleFile } from 'vite-plugin-singlefile';

function virtualModule(id: string, name: string, load: () => string): Plugin {
  const resolved = '\0' + id;
  return {
    name,
    resolveId(source) {
      if (source === id) return resolved;
      return null;
    },
    load(source) {
      if (source !== resolved) return null;
      return load();
    },
  };
}

/**
 * Inlines Capstone's WebAssembly binary as base64 so the production build is a
 * single offline HTML file. The wasm comes from @alexaltea/capstone-js
 * (BSD-3-Clause, Capstone 5.0.9).
 */
function capstoneWasmInline(): Plugin {
  return virtualModule('virtual:capstone-wasm', 'ghidradroid-capstone-wasm-inline', () => {
    const wasmPath = path.resolve(process.cwd(), 'node_modules/@alexaltea/capstone-js/dist/capstone.wasm');
    return `export default ${JSON.stringify(fs.readFileSync(wasmPath).toString('base64'))};`;
  });
}

/** Embeds the bundled demo samples so the offline single-file build can open them without network. */
function demoSamples(): Plugin {
  return virtualModule('virtual:demo-samples', 'ghidradroid-demo-samples', () => {
    const b64 = (file: string) => fs.readFileSync(path.resolve(process.cwd(), 'samples', file)).toString('base64');
    return `export const demoApkBase64 = ${JSON.stringify(b64('demo.apk'))};\nexport const demoSoBase64 = ${JSON.stringify(b64('libdemo.so'))};`;
  });
}

const appVersion = JSON.parse(fs.readFileSync(path.resolve(process.cwd(), 'package.json'), 'utf8')).version as string;

export default defineConfig({
  define: {
    __APP_VERSION__: JSON.stringify(appVersion),
  },
  plugins: [react(), capstoneWasmInline(), demoSamples(), viteSingleFile({ removeViteModuleLoader: true })],
  server: { host: '0.0.0.0', port: 3000 },
  preview: { host: '0.0.0.0', port: 3000 },
  build: {
    target: 'es2022',
    cssCodeSplit: false,
    assetsInlineLimit: 100 * 1024 * 1024,
    chunkSizeWarningLimit: 20000,
  },
  test: {
    environment: 'node',
    include: ['tests/**/*.test.ts'],
    testTimeout: 60000,
  },
});
