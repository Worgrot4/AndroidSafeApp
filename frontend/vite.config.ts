import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

export default defineConfig({
  plugins: [react()],
  // amazon-cognito-identity-js still references Node-style globals in its
  // browser bundle. Map only the harmless globals it needs; no secrets are
  // exposed through this shim.
  define: {
    global: 'globalThis',
    'process.env': {},
  },
  server: {
    host: '127.0.0.1',
    port: 5173,
    strictPort: true,
    proxy: {
      '/api': 'http://127.0.0.1:8000',
    },
  },
  preview: {
    host: '127.0.0.1',
    port: 4173,
    strictPort: true,
  },
})
