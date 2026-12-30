// Shared browser screen-fit check for every signed-in screen (#305).
//
// A Playwright `toBeVisible` passes for a row its container has clipped, so
// this measures the laid-out boxes instead. One call waits for the screen's
// loaded content (screen test ids appear only once loaded, #304), then fails
// when:
//   R1 the page scrolls sideways, or a fixed/sticky element escapes the window;
//   R2 a container that cannot scroll (overflow hidden/clip) cuts off its
//      content;
//   R3 a scrolling container is too short to show one line of text (or has
//      collapsed to its border);
//   R4 visible content with text has collapsed to no width or height.
//
// Only content shortened on purpose may be cut off, and only in the one short
// list below, matching only when the computed style proves the clamp/ellipsis
// and only on the clipped axis. Focus rings are drawn outside the box and are
// out of scope.

import { expect } from "playwright/test";
import type { Locator, Page } from "playwright";

export interface ShortenedRule {
  selector: string;
  axis: "x" | "y";
  lineClamp?: number;
  ellipsis?: boolean;
}

/**
 * The only content allowed to be cut off on purpose, and the computed style
 * that proves it. Any other overflow on these elements still fails, and any
 * other ellipsis or clamp fails too.
 */
export const SHORTENED_ON_PURPOSE: readonly ShortenedRule[] = [
  { selector: ".pr-row-name", axis: "y", lineClamp: 2 },
  { selector: ".pr-detail-title", axis: "y", lineClamp: 3 },
  { selector: ".signed-in-user", axis: "x", ellipsis: true },
];

export interface ScreenFitOptions {
  /** The screen's name in every failure message, for example "signed release". */
  screen: string;
  /** An element that is shown only once the screen's data has loaded. */
  loaded: Locator;
  /** How long to wait for loaded content; defaults to 15 seconds. */
  timeoutMs?: number;
}

interface InPageInput {
  screen: string;
  allowlist: readonly ShortenedRule[];
}

/**
 * Measures the current page and returns one readable message per violation.
 * Callers normally use expectScreenFits instead.
 */
export async function findOverflowViolations(
  page: Page,
  screen: string,
): Promise<string[]> {
  const input: InPageInput = { screen, allowlist: SHORTENED_ON_PURPOSE };
  // Returned from the page as plain strings.
  return page.evaluate((args) => {
    const round = (value: number): number => Math.round(value * 10) / 10;
    const viewport = `${window.innerWidth}x${window.innerHeight}`;
    const violations: string[] = [];

    const describe = (el: Element): string => {
      let out = el.tagName.toLowerCase();
      if (el.id) {
        out += `#${el.id}`;
      }
      const testid = el.getAttribute("data-testid");
      if (testid) {
        out += `[data-testid="${testid}"]`;
      }
      const classes = Array.from(el.classList).slice(0, 4);
      if (classes.length > 0) {
        out += `.${classes.join(".")}`;
      }
      let parent = el.parentElement;
      while (parent) {
        const pid = parent.getAttribute("data-testid");
        if (pid) {
          out += ` (inside [data-testid="${pid}"])`;
          break;
        }
        parent = parent.parentElement;
      }
      return out;
    };

    const isShortened = (
      el: Element,
      axis: "x" | "y",
      style: CSSStyleDeclaration,
    ): boolean => {
      for (const rule of args.allowlist) {
        if (rule.axis !== axis || !el.matches(rule.selector)) {
          continue;
        }
        if (rule.lineClamp !== undefined) {
          const clamp =
            style.getPropertyValue("-webkit-line-clamp").trim() ||
            style.getPropertyValue("line-clamp").trim();
          // WebKit reports the same clamp as "line-clamp: 3 ellipsis".
          if (clamp === String(rule.lineClamp) || clamp === `${rule.lineClamp} ellipsis`) {
            return true;
          }
        }
        if (rule.ellipsis === true) {
          if (
            style.textOverflow === "ellipsis" &&
            style.whiteSpace === "nowrap"
          ) {
            return true;
          }
        }
      }
      return false;
    };

    const scrollsOn = (
      style: CSSStyleDeclaration,
      axis: "x" | "y",
    ): boolean => {
      const value = axis === "x" ? style.overflowX : style.overflowY;
      return value === "auto" || value === "scroll" || value === "overlay";
    };

    const clipsOn = (style: CSSStyleDeclaration, axis: "x" | "y"): boolean => {
      const value = axis === "x" ? style.overflowX : style.overflowY;
      return value === "hidden" || value === "clip";
    };

    const skippedSubtree = (
      el: Element,
      style: CSSStyleDeclaration,
    ): boolean => {
      const tag = el.tagName.toLowerCase();
      if (
        tag === "svg" ||
        tag === "script" ||
        tag === "style" ||
        tag === "noscript" ||
        tag === "template"
      ) {
        return true;
      }
      if (
        el.classList.contains("visually-hidden") ||
        el.hasAttribute("data-visually-hidden")
      ) {
        return true;
      }
      const clip = style.clip;
      if (clip && clip !== "auto" && !/^rect\(auto,?\s*auto,?\s*auto,?\s*auto\)$/.test(clip)) {
        return true;
      }
      if (style.clipPath && style.clipPath !== "none") {
        return true;
      }
      return false;
    };

    const lineHeightOf = (style: CSSStyleDeclaration): number => {
      const lineHeight = parseFloat(style.lineHeight);
      if (Number.isFinite(lineHeight) && lineHeight > 0) {
        return lineHeight;
      }
      const fontSize = parseFloat(style.fontSize);
      if (Number.isFinite(fontSize) && fontSize > 0) {
        return fontSize;
      }
      return 16;
    };

    const controls = new Set([
      "input",
      "textarea",
      "select",
      "option",
      "optgroup",
      "dialog",
    ]);
    const voidish = new Set([
      "br",
      "wbr",
      "img",
      "hr",
      "canvas",
      "video",
      "audio",
      "iframe",
      "source",
      "track",
    ]);

    const insideScrollOn = (el: Element, axis: "x" | "y"): boolean => {
      let parent = el.parentElement;
      while (parent) {
        if (scrollsOn(getComputedStyle(parent), axis)) {
          return true;
        }
        parent = parent.parentElement;
      }
      return false;
    };

    const hasDirectText = (el: Element): boolean => {
      for (const node of Array.from(el.childNodes)) {
        if (
          node.nodeType === Node.TEXT_NODE &&
          (node.textContent ?? "").trim() !== ""
        ) {
          return true;
        }
      }
      return false;
    };

    const firstTextElement = (root: Element): Element | null => {
      const candidates: Element[] = [root];
      for (const node of Array.from(root.querySelectorAll("*"))) {
        candidates.push(node);
      }
      for (const node of candidates) {
        if (node.closest("svg")) {
          continue;
        }
        if (!hasDirectText(node)) {
          continue;
        }
        const style = getComputedStyle(node);
        if (
          style.display === "none" ||
          style.visibility === "hidden" ||
          style.visibility === "collapse"
        ) {
          continue;
        }
        if (node.getClientRects().length === 0) {
          continue;
        }
        return node;
      }
      return null;
    };

    const hasInnerEscape = (
      leaf: Element,
      clipper: Element,
      axis: "x" | "y",
    ): boolean => {
      let node: Element | null = leaf;
      while (node && node !== clipper) {
        const style = getComputedStyle(node);
        if (scrollsOn(style, axis) || isShortened(node, axis, style)) {
          return true;
        }
        node = node.parentElement;
      }
      return false;
    };

    const checkLeavesInside = (
      clipper: Element,
      checkX: boolean,
      checkY: boolean,
    ): void => {
      const box = clipper.getBoundingClientRect();
      const left = box.left + clipper.clientLeft;
      const top = box.top + clipper.clientTop;
      const right = left + clipper.clientWidth;
      const bottom = top + clipper.clientHeight;
      for (const leaf of Array.from(clipper.querySelectorAll("*"))) {
        const tag = leaf.tagName.toLowerCase();
        if (voidish.has(tag) || controls.has(tag)) {
          continue;
        }
        if (leaf.closest("svg, .visually-hidden, [data-visually-hidden]")) {
          continue;
        }
        if (!hasDirectText(leaf)) {
          continue;
        }
        // Text in a closed <details> has a box but is never drawn.
        if (!leaf.checkVisibility()) {
          continue;
        }
        const style = getComputedStyle(leaf);
        if (
          style.display === "none" ||
          style.visibility === "hidden" ||
          style.visibility === "collapse"
        ) {
          continue;
        }
        const rect = leaf.getBoundingClientRect();
        if (rect.width === 0 && rect.height === 0) {
          continue;
        }
        if (checkX && !hasInnerEscape(leaf, clipper, "x")) {
          if (rect.left < left - 1 || rect.right > right + 1) {
            violations.push(
              `screen "${args.screen}" at ${viewport}: ${describe(clipper)} clips its content horizontally; ${describe(leaf)} spans ${round(rect.left)}..${round(rect.right)} outside the box ${round(left)}..${round(right)} [R2]`,
            );
            return;
          }
        }
        if (checkY && !hasInnerEscape(leaf, clipper, "y")) {
          if (rect.top < top - 1 || rect.bottom > bottom + 1) {
            violations.push(
              `screen "${args.screen}" at ${viewport}: ${describe(clipper)} clips its content vertically; ${describe(leaf)} spans ${round(rect.top)}..${round(rect.bottom)} outside the box ${round(top)}..${round(bottom)} [R2]`,
            );
            return;
          }
        }
      }
    };

    interface PageCandidate {
      el: Element;
      overflow: number;
    }
    const pageCandidates: PageCandidate[] = [];

    const inspect = (el: Element, style: CSSStyleDeclaration): void => {
      const tag = el.tagName.toLowerCase();
      if (voidish.has(tag)) {
        return;
      }
      const rect = el.getBoundingClientRect();
      const vw = window.innerWidth;

      if (
        (style.position === "fixed" || style.position === "sticky") &&
        rect.width > 0 &&
        rect.height > 0 &&
        (rect.left < -1 || rect.right > vw + 1)
      ) {
        violations.push(
          `screen "${args.screen}" at ${viewport}: ${describe(el)} is ${style.position} and escapes the window (left ${round(rect.left)}, right ${round(rect.right)}, window width ${vw}) [R1]`,
        );
      }

      if (
        !insideScrollOn(el, "x") &&
        (rect.right > vw + 1 || rect.left < -1)
      ) {
        pageCandidates.push({
          el,
          overflow: Math.max(rect.right - vw, -rect.left),
        });
      }

      if (controls.has(tag)) {
        return;
      }

      const clipX = clipsOn(style, "x");
      const clipY = clipsOn(style, "y");
      if (clipX || clipY) {
        const allowX = clipX && isShortened(el, "x", style);
        const allowY = clipY && isShortened(el, "y", style);
        if (clipX && !allowX && el.scrollWidth > el.clientWidth + 1) {
          violations.push(
            `screen "${args.screen}" at ${viewport}: ${describe(el)} clips its content horizontally (scrollWidth ${el.scrollWidth} > clientWidth ${el.clientWidth}) [R2]`,
          );
        }
        if (clipY && !allowY && el.scrollHeight > el.clientHeight + 1) {
          violations.push(
            `screen "${args.screen}" at ${viewport}: ${describe(el)} clips its content vertically (scrollHeight ${el.scrollHeight} > clientHeight ${el.clientHeight}) [R2]`,
          );
        }
        if ((clipX && !allowX) || (clipY && !allowY)) {
          checkLeavesInside(el, clipX && !allowX, clipY && !allowY);
        }
      }

      if (scrollsOn(style, "y") && el.scrollHeight > el.clientHeight + 1) {
        const paddingTop = parseFloat(style.paddingTop) || 0;
        const paddingBottom = parseFloat(style.paddingBottom) || 0;
        const firstText = firstTextElement(el);
        let needed = 0;
        let lineHeight = 0;
        if (firstText) {
          lineHeight = lineHeightOf(getComputedStyle(firstText));
          needed = lineHeight + paddingTop + paddingBottom;
        }
        if (el.clientHeight < 2) {
          violations.push(
            `screen "${args.screen}" at ${viewport}: ${describe(el)} is a scrolling container ${el.clientHeight}px tall but its content needs ${round(needed)}px for one line [R3]`,
          );
        } else if (needed > 0 && el.clientHeight + 1 < needed) {
          violations.push(
            `screen "${args.screen}" at ${viewport}: ${describe(el)} is a scrolling container ${el.clientHeight}px tall but its content needs ${round(needed)}px for one line (line-height ${round(lineHeight)}, padding ${round(paddingTop + paddingBottom)}) [R3]`,
          );
        }
      }

      if (
        !voidish.has(tag) &&
        (el.textContent ?? "").trim() !== "" &&
        (rect.width < 1 || rect.height < 1)
      ) {
        violations.push(
          `screen "${args.screen}" at ${viewport}: ${describe(el)} is visible but collapsed to ${round(rect.width)}x${round(rect.height)} while it holds text [R4]`,
        );
      }
    };

    const walk = (el: Element): void => {
      const style = getComputedStyle(el);
      if (style.display === "none") {
        return;
      }
      if (skippedSubtree(el, style)) {
        return;
      }
      if (style.display === "contents") {
        for (const child of Array.from(el.children)) {
          walk(child);
        }
        return;
      }
      if (
        el.getClientRects().length > 0 &&
        style.visibility !== "hidden" &&
        style.visibility !== "collapse"
      ) {
        inspect(el, style);
      }
      for (const child of Array.from(el.children)) {
        walk(child);
      }
    };

    if (document.body) {
      walk(document.body);
    }

    const docWidth = document.documentElement.scrollWidth;
    const bodyWidth = document.body ? document.body.scrollWidth : 0;
    const pageWidth = Math.max(docWidth, bodyWidth);
    if (pageWidth > window.innerWidth + 1) {
      pageCandidates.sort((a, b) => b.overflow - a.overflow);
      const widest = pageCandidates[0];
      let where = "";
      if (widest) {
        const r = widest.el.getBoundingClientRect();
        where = `, widest element ${describe(widest.el)} (left ${round(r.left)}, right ${round(r.right)})`;
      }
      violations.push(
        `screen "${args.screen}" at ${viewport}: the page scrolls sideways (content width ${pageWidth} > window width ${window.innerWidth}${where}) [R1]`,
      );
    }

    return violations;
  }, input);
}

/**
 * Fails when the loaded screen does not fit the window. Waits for loaded
 * content, self-hosted fonts and layout to settle first, so a loading screen
 * can never pass.
 */
export async function expectScreenFits(
  page: Page,
  options: ScreenFitOptions,
): Promise<void> {
  const { screen, loaded, timeoutMs = 15_000 } = options;
  await expect(
    loaded,
    `screen "${screen}" loaded before measuring`,
  ).toBeVisible({ timeout: timeoutMs });
  await expect(
    page.locator('[data-testid$="-loading"]:visible'),
    `screen "${screen}" has no visible loading view`,
  ).toHaveCount(0, { timeout: timeoutMs });
  await page.evaluate(async () => {
    await document.fonts.ready;
    await new Promise<void>((resolve) => {
      requestAnimationFrame(() => requestAnimationFrame(() => resolve()));
    });
  });
  const violations = await findOverflowViolations(page, screen);
  expect(
    violations,
    `screen "${screen}" has cut-off content:\n${violations.join("\n")}`,
  ).toEqual([]);
}
