import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

export default defineConfig({
  plugins: [react(), tailwindcss()],
  // `vite preview` serves the production bundle and needs the same proxy, so
  // the built app can be exercised against a real backend before deploying.
  preview: {
    host: '0.0.0.0',
    port: 5173,
    proxy: {
      '/api': {
        target: process.env.VITE_API_TARGET ?? 'http://localhost:8000',
        changeOrigin: true,
      },
    },
  },
  server: {
    host: '0.0.0.0',
    port: 5173,
    // The app calls /api on its own origin. In development that origin is Vite,
    // so proxy it to the backend — which keeps the client identical in dev and
    // in the Docker deployment, where nginx does the same job. Nothing in the
    // app ever needs an absolute API URL, and CORS never comes up.
    proxy: {
      '/api': {
        target: process.env.VITE_API_TARGET ?? 'http://localhost:8000',
        changeOrigin: true,
      },
    },
  },
})
