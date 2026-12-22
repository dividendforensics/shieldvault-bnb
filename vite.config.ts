import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  base: "/shieldvault-bnb/",
  plugins: [react()],
  server: {
    port: 5178,
    strictPort: false,
  },
});
