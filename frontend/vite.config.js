import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Port 5173 is whitelisted in backend/api.py CORS settings.
export default defineConfig({ plugins: [react()], server: { port: 5173 } });
