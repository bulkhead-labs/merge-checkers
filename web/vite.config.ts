import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import react from "@vitejs/plugin-react";
import type { Plugin } from "vite";
import { defineConfig } from "vitest/config";

const licensesDir = fileURLToPath(new URL("./src/fonts/licenses", import.meta.url));

function emitFontLicenses(): Plugin {
  return {
    name: "mc-emit-font-licenses",
    generateBundle() {
      for (const file of readdirSync(licensesDir).sort()) {
        if (!file.endsWith(".txt")) {
          continue;
        }
        this.emitFile({
          type: "asset",
          fileName: `assets/licenses/${file}`,
          source: readFileSync(`${licensesDir}/${file}`),
        });
      }
    },
  };
}

export default defineConfig({
  plugins: [react(), emitFontLicenses()],
  build: {
    outDir: "dist",
    emptyOutDir: true,
    assetsDir: "assets",
    // The content policy allows fonts only from 'self'; never inline them as data: URLs.
    assetsInlineLimit: 0,
  },
  test: {
    include: ["src/**/*.test.{ts,tsx}"],
    environment: "node",
  },
});
