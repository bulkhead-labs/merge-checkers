import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import App from "./App";

describe("S-51-4 scaffold shell", () => {
  it("renders the minimal shell without inline styles", () => {
    const html = renderToStaticMarkup(<App />);
    expect(html).toContain("<h1>Merge Checkers</h1>");
    expect(html).not.toContain("style=");
  });

  it("keeps index.html free of inline scripts and styles for the CSP", () => {
    const indexHtml = readFileSync(fileURLToPath(new URL("../index.html", import.meta.url)), "utf8");
    expect(indexHtml).toContain('<script type="module" src="/src/main.tsx"></script>');
    expect(indexHtml).not.toMatch(/<script(?![^>]*\bsrc=)[^>]*>/i);
    expect(indexHtml).not.toMatch(/<style\b/i);
    expect(indexHtml).not.toMatch(/\sstyle=/i);
  });
});
