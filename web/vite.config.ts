import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import { nodePolyfills } from 'vite-plugin-node-polyfills';

export default defineConfig({
  base: './',
  plugins: [
    react(),
    tailwindcss(),
    nodePolyfills({
      globals: {
        Buffer: true,
        global: true,
        process: true,
      },
      protocolImports: true,
    }),
  ],
  optimizeDeps: {
    esbuildOptions: {
      target: 'es2022',
    },
  },
  build: {
    target: 'es2022',
    sourcemap: false,
    chunkSizeWarningLimit: 1800,
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (id.includes('node_modules/react') || id.includes('node_modules/lucide-react')) {
            return 'vendor-ui';
          }
          if (id.includes('node_modules/@stellar')) {
            return 'vendor-stellar';
          }
          if (id.includes('node_modules/@noble/post-quantum')) {
            return 'vendor-pq';
          }
          if (
            id.includes('node_modules/snarkjs') ||
            id.includes('node_modules/ffjavascript') ||
            id.includes('node_modules/circomlibjs')
          ) {
            return 'vendor-zk';
          }
          return undefined;
        },
      },
    },
  },
});
