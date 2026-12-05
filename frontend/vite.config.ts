import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The browser always calls /api/... on the same origin; Vite forwards it to
// the backend. In Docker the target is http://backend:8000 (set in
// docker-compose.yml). Outside Docker it defaults to localhost.
const target = process.env.VITE_PROXY_TARGET ?? "http://localhost:8000";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": { target, changeOrigin: true },
    },
  },
});
