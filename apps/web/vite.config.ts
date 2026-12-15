import { defineConfig } from "vite";
import path from "node:path";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: { "@": path.resolve(__dirname, "src") },
  },
  build: {
    // Never inline an asset as a data: URI (the fonts were): the console's
    // Content-Security-Policy allows fonts and images from 'self' only.
    assetsInlineLimit: 0,
  },
  server: {
    port: 5173,
    proxy: {
      // changeOrigin stays off: the API then sees the dev server's Host,
      // and the browser's own Sec-Fetch-Site / Origin pass through, so the
      // API's cross-site check on cookie-authenticated writes holds in dev
      // exactly as behind the deployment's web server.
      "/api": `http://127.0.0.1:${process.env.F0_API_PORT ?? 8443}`,
    },
  },
});
