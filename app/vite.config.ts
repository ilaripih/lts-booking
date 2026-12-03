import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react({ compiler: true })],
  build: {
    // Prevent small assets (e.g. bundled fonts) from being inlined as data: URIs
    // so the strict CSP (`font-src 'self'; img-src 'self'`) stays intact.
    assetsInlineLimit: 0,
  },
  server: {
    host: "0.0.0.0",
    port: 8080,
    strictPort: true,
    proxy: {
      "/api": {
        target: process.env.VITE_API_TARGET ?? "http://localhost:8081",
        changeOrigin: true,
      },
    },
  },
});
