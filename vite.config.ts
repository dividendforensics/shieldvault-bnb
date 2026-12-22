import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  base: "/shieldvault-bnb/",
  plugins: [react()],
  optimizeDeps: {
    exclude: ["@anomaorg/arm-bindings"],
  },
  server: {
    port: 5178,
    strictPort: false,
  },
});
