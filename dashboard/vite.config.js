import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

/**
 * Strict Content-Security-Policy, injected into the BUILT index.html only (the dev server needs inline HMR code).
 * connect-src allows https: and localhost because the CENTER view's opt-in /health probe targets the center's own
 * endpoint; MetaMask RPC traffic goes through the extension, not page fetches. Scripts are 'self' only.
 */
export const CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self' https: http://localhost:* http://127.0.0.1:*",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
].join("; ");
// frame-ancestors is deliberately absent: browsers ignore it (and log an error) when the policy is delivered in a
// <meta> tag. Clickjacking protection therefore requires the serving web server to send
// "Content-Security-Policy: frame-ancestors 'none'" as an HTTP header (recorded as a limitation).

function cspPlugin() {
  return {
    name: "chronoseal-csp",
    apply: "build",
    transformIndexHtml(html) {
      // After the charset declaration.
      return html.replace(
        '<meta charset="UTF-8" />',
        `<meta charset="UTF-8" />\n    <meta http-equiv="Content-Security-Policy" content="${CSP}" />`
      );
    },
  };
}

export default defineConfig({
  plugins: [react(), cspPlugin()],
  build: { sourcemap: false, assetsInlineLimit: 0 },
  test: {
    environment: "jsdom",
    setupFiles: ["test/setup.js"],
    include: ["test/**/*.test.{js,jsx}"],
    testTimeout: 20000,
    hookTimeout: 240000,
  },
});
