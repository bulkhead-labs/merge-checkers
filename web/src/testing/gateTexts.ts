/**
 * The texts that the gate's own code gives a refusal, read from the Go source. A page can show
 * one as it is, so a test takes it from here: a copy would hide a change of the gate's words.
 */
import { readFileSync } from "node:fs";

const source = (file: string) => readFileSync(new URL(`../../../internal/api/httpapi/${file}`, import.meta.url), "utf8");

/** The sentences of its own that a reject can get, by their names in reject.go. */
export const REJECT_TEXTS: Record<string, string> = Object.fromEntries(
  [...source("reject.go").matchAll(/^\s*(reject\w+Message)\s*=\s*("(?:[^"\\]|\\.)*")$/gm)].map(([, name, text]) => [name!, JSON.parse(text!) as string]),
);

/** Every general text that any call can get with the code `forbidden` or `invalid_state`. */
export const GENERAL_TEXTS: string[] = [
  ...new Set(
    ["sse.go", "server.go"].flatMap((file) =>
      [...source(file).matchAll(/ProblemCode(?:Forbidden|InvalidState), ("(?:[^"\\]|\\.)*")\)/g)].map(([, text]) => JSON.parse(text!) as string),
    ),
  ),
];

function textOf(name: string): string {
  const text = REJECT_TEXTS[name];
  if (!text) {
    throw new Error(`internal/api/httpapi/reject.go has no ${name}`);
  }
  return text;
}
export const RESTART = textOf("rejectRestartMessage");
export const KEY_WAITING = textOf("rejectKeyWaitingMessage");
export const OWN_REMOVAL = textOf("rejectOwnRemovalMessage");
