import { defineConfig, loadEnv, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import JavaScriptObfuscator from 'javascript-obfuscator';

/**
 * Production Rollup plugin that obfuscates WebOps application chunks while leaving
 * third-party vendor chunks minified-only (fast builds, lean binary, zero FPS penalty).
 * All options are strictly CSP-safe (`script-src 'self'`, zero `eval` / `new Function`).
 */
function webopsObfuscatePlugin(enabled: boolean): Plugin {
  return {
    name: 'webops-obfuscate',
    apply: 'build',
    enforce: 'post',
    generateBundle(_options, bundle) {
      if (!enabled) return;
      for (const output of Object.values(bundle)) {
        if (output.type !== 'chunk') continue;
        // Skip third-party vendor bundles (already deeply minified by Terser)
        if (output.name.startsWith('vendor-')) continue;

        const result = JavaScriptObfuscator.obfuscate(output.code, {
          compact: true,
          controlFlowFlattening: true,
          controlFlowFlatteningThreshold: 0.15,
          deadCodeInjection: false,
          // Keep debugProtection & selfDefending disabled here because javascript-obfuscator's
          // built-in implementation uses Function("debugger"), which violates strict `script-src 'self'` CSP.
          // CSP-safe anti-debugging is provided by src/utils/antiDebug.ts and obfuscated together here.
          debugProtection: false,
          disableConsoleOutput: false,
          identifierNamesGenerator: 'hexadecimal',
          log: false,
          numbersToExpressions: false,
          renameGlobals: false,
          selfDefending: false,
          simplify: true,
          splitStrings: false,
          stringArray: true,
          stringArrayCallsTransform: false,
          stringArrayEncoding: ['base64'],
          stringArrayIndexShift: true,
          stringArrayRotate: true,
          stringArrayShuffle: true,
          stringArrayWrappersCount: 1,
          stringArrayWrappersChainedCalls: false,
          stringArrayWrappersType: 'variable',
          stringArrayThreshold: 0.85,
          target: 'browser',
          unicodeEscapeSequence: false,
        });
        output.code = result.getObfuscatedCode();
      }
    },
  };
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, '.', 'VITE_');
  const obfuscateEnabled = env.VITE_OBFUSCATE !== '0';

  return {
    base: './',
    plugins: [react(), webopsObfuscatePlugin(obfuscateEnabled)],
  server: {
    port: 5173,
    proxy: {
      '/api': {
        target: 'http://localhost:8080',
        changeOrigin: true,
        ws: true,
      },
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    target: 'chrome94',
    cssTarget: 'chrome94',
    sourcemap: false,
    minify: 'terser',
    terserOptions: {
      compress: {
        drop_console: true,
        // Preserve literal `debugger;` inside antiDebug.ts (CSP-safe anti-debug trap)
        drop_debugger: false,
        dead_code: true,
        passes: 2,
        pure_getters: true,
        toplevel: true,
      },
      mangle: {
        toplevel: true,
        safari10: true,
      },
      format: {
        comments: false,
      },
    },
    rollupOptions: {
      output: {
        // Opaque hashed asset filenames (hide module/chunk names in network tab)
        entryFileNames: 'assets/[hash].js',
        chunkFileNames: 'assets/[hash].js',
        assetFileNames: 'assets/[hash][extname]',
        manualChunks(id) {
          if (!id.includes('node_modules')) return undefined;
          if (
            id.includes('/react/') ||
            id.includes('/react-dom/') ||
            id.includes('/react-router') ||
            id.includes('/scheduler/')
          ) {
            return 'vendor-react';
          }
          if (id.includes('/@xterm/')) {
            return 'vendor-xterm';
          }
          if (
            id.includes('/recharts/') ||
            id.includes('/d3-') ||
            id.includes('/victory-vendor/') ||
            id.includes('/lodash/')
          ) {
            return 'vendor-charts';
          }
          if (id.includes('/lucide-react/')) {
            return 'vendor-icons';
          }
          return 'vendor-misc';
        },
      },
    },
  },
};
});
