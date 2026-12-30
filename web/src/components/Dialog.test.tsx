/**
 * S-364: opening and closing the shared dialog. Real focus, Escape and the inert
 * page behind it are browser tests; here only that the calls are made.
 */
import { findAll, type MiniElement } from "../testing/miniDom";
import { FakeGate } from "../testing/gate";
import { afterEach, beforeEach, expect, it } from "vitest";
import { StrictMode, useState } from "react";
import { Dialog } from "./Dialog";

let gate: FakeGate;
let closes: number;
let returned: string[];
let set: (state: "open" | "closed" | "gone") => void;

function Probe() {
  const [state, setState] = useState<"open" | "closed" | "gone">("closed");
  set = setState;
  const returnFocus = () =>
    ({ focus: () => returned.push(dialog()?.open ? "still open" : state) }) as unknown as HTMLElement;
  return state === "gone" ? null : (
    <Dialog open={state === "open"} title="Sure?" onClose={() => (closes += 1)} returnFocus={returnFocus}>
      Body
    </Dialog>
  );
}

const dialog = () => findAll(gate.page, (el) => el.tagName === "DIALOG")[0] as MiniElement | undefined;

beforeEach(async () => {
  gate = new FakeGate();
  closes = 0;
  returned = [];
  // As the app does. It mounts every effect twice in development.
  await gate.mount(() => (
    <StrictMode>
      <Probe />
    </StrictMode>
  ));
});

afterEach(() => gate.close());

it("returns the focus once it has closed, and only then", async () => {
  await gate.act(() => set("open"));
  expect(dialog()!.open).toBe(true);
  expect(returned).toEqual([]);
  await gate.act(() => set("closed"));
  expect(dialog()!.open).toBe(false);
  expect(returned).toEqual(["closed"]);
  // The page closed it, so the page isn't told to close it.
  expect(closes).toBe(0);
});

it("closes itself and returns the focus when it is taken off the page while open", async () => {
  await gate.act(() => set("open"));
  const element = dialog()!;
  await gate.act(() => set("gone"));
  expect(element.open).toBe(false);
  expect(returned).toHaveLength(1);
  expect(closes).toBe(0);
});

it("tells the page when the browser closes it", async () => {
  await gate.act(() => set("open"));
  await gate.act(() => dialog()!.close());
  expect(closes).toBe(1);
});

it("stays open when it is put on the page already open", async () => {
  await gate.act(() => set("gone"));
  await gate.act(() => set("open"));
  expect(dialog()!.open).toBe(true);
  expect(closes).toBe(0);
});
