import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { CheckContext } from "./CheckContext";

describe("CheckContext", () => {
  it("shows the per-base check name and short base hash under it in smaller text", () => {
    const html = renderToStaticMarkup(
      <CheckContext baseRef="main" baseSha={"2".repeat(40)} />,
    );
    expect(html).toContain("merge-checkers/main");
    expect(html).toContain("check-context-base");
    expect(html).toContain("base 2222222");
    expect(html).toContain("hint");
  });

  it("escapes hostile branch values and handles missing fields", () => {
    const html = renderToStaticMarkup(
      <CheckContext baseRef={"<script>"} baseSha="" />,
    );
    expect(html).not.toContain("<script>");
    expect(html).toContain("merge-checkers/%3cscript%3e");
    expect(html).toContain("base —");
    const empty = renderToStaticMarkup(<CheckContext baseRef="" baseSha="" />);
    expect(empty).toContain("—");
  });
});
