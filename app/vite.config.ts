import react from "@vitejs/plugin-react";
import { defineConfig, type Plugin } from "vite";

/**
 * Inlines the tiny `@font-face` stylesheet directly into `index.html` during
 * production builds so first paint is never blocked on an extra stylesheet
 * round-trip (while keeping `assetsInlineLimit: 0` so `.woff2` font files stay
 * external under `font-src 'self'`), and preserves the root `/favicon.ico`
 * link so the Go server's dynamic favicon handler is used without a duplicate
 * `/app/favicon.ico` fetch.
 */
function htmlAssetOptimizations(): Plugin {
  return {
    name: "lts-html-asset-optimizations",
    apply: "build",
    enforce: "post",
    transformIndexHtml(html, ctx) {
      let next = html.replace(
        /<link rel="icon" href="[^"]*favicon\.ico" \/>/,
        '<link rel="icon" href="/favicon.ico" />',
      );
      if (!ctx.bundle) {
        return next;
      }
      for (const [fileName, output] of Object.entries(ctx.bundle)) {
        if (output.type !== "asset" || !fileName.endsWith(".css")) {
          continue;
        }
        const css = typeof output.source === "string" ? output.source : "";
        if (css.length === 0 || css.length > 8192) {
          continue;
        }
        const escapedFile = fileName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        const linkRegex = new RegExp(`<link rel="stylesheet"[^>]*href="[^"]*${escapedFile}"[^>]*>`);
        if (linkRegex.test(next)) {
          next = next.replace(linkRegex, `<style>${css}</style>`);
          delete ctx.bundle[fileName];
        }
      }
      return next;
    },
  };
}

export default defineConfig({
  plugins: [react({ compiler: true }), htmlAssetOptimizations()],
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
        changeOrigin: false,
      },
    },
  },
});
