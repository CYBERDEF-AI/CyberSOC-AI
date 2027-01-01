import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

const API = "http://127.0.0.1:8000";
const DEV = "http://127.0.0.1:5173";

// `npm run dev` forwards API requests. The API accepts decisions only from its own address, so the
// origin is replaced, but only when it is this development page. Any other site is still refused.
const proxy = {
    target: API,
    // The types of this server need @types/node, which nothing else here uses.
    configure(server: any) {
        server.on("proxyReq", (out: any, request: any) => {
            if (request.headers.origin === DEV) out.setHeader("origin", API);
        });
    },
};

export default defineConfig({
    plugins: [react()],
    server: {
        host: "127.0.0.1",
        port: 5173,
        strictPort: true,
        proxy: {
            "/alerts": proxy,
            "/activity": proxy,
            "/cases": proxy,
            "/graph": proxy,
            "/monitoring": proxy,
            "/sandbox": proxy,
            "/session": proxy,
        },
    },
    test: { environment: "jsdom", setupFiles: "src/setup.ts", restoreMocks: true },
});
