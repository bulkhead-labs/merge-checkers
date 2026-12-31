/**
 * A very small DOM for page tests: just enough of the browser for react-dom to
 * mount the real App in Vitest's node environment without a DOM dependency.
 * It stores text and attributes and dispatches bubbling events. It has no
 * layout, styles, HTML parsing or selectors; anything visual is a browser test.
 *
 * Import this module before react-dom/client, which looks for a DOM on import.
 */

type Listener = (event: MiniEvent) => void;

interface MiniEvent {
  type: string;
  target: unknown;
  defaultPrevented: boolean;
  preventDefault(): void;
  stopPropagation(): void;
  [key: string]: unknown;
}

function miniEvent(type: string, target: unknown, extra: Record<string, unknown> = {}): MiniEvent {
  const event: MiniEvent = {
    type,
    target,
    bubbles: true,
    cancelable: true,
    timeStamp: Date.now(),
    defaultPrevented: false,
    preventDefault() {
      event.defaultPrevented = true;
    },
    stopPropagation() {
      // React handles its own propagation; native propagation ends at the root.
    },
    ...extra,
  };
  return event;
}

class MiniEventTarget {
  private listeners: Array<{ type: string; listener: Listener; capture: boolean }> = [];

  addEventListener(type: string, listener: Listener, options?: boolean | { capture?: boolean }): void {
    const capture = typeof options === "object" ? Boolean(options.capture) : Boolean(options);
    if (!this.listeners.some((l) => l.type === type && l.listener === listener && l.capture === capture)) {
      this.listeners.push({ type, listener, capture });
    }
  }

  removeEventListener(type: string, listener: Listener, options?: boolean | { capture?: boolean }): void {
    const capture = typeof options === "object" ? Boolean(options.capture) : Boolean(options);
    this.listeners = this.listeners.filter(
      (l) => !(l.type === type && l.listener === listener && l.capture === capture),
    );
  }

  notify(event: MiniEvent, capture: boolean): void {
    for (const entry of [...this.listeners]) {
      if (entry.type === event.type && entry.capture === capture) {
        entry.listener(event);
      }
    }
  }

  dispatchEvent(event: MiniEvent): boolean {
    this.notify(event, true);
    this.notify(event, false);
    return !event.defaultPrevented;
  }
}

export class MiniNode extends MiniEventTarget {
  parentNode: MiniNode | null = null;
  childNodes: MiniNode[] = [];
  nodeValue: string | null = null;

  constructor(
    readonly nodeType: number,
    readonly nodeName: string,
    readonly ownerDocument: MiniDocument | null,
  ) {
    super();
  }

  get firstChild(): MiniNode | null {
    return this.childNodes[0] ?? null;
  }

  get lastChild(): MiniNode | null {
    return this.childNodes[this.childNodes.length - 1] ?? null;
  }

  get nextSibling(): MiniNode | null {
    const siblings = this.parentNode?.childNodes ?? [];
    return siblings[siblings.indexOf(this) + 1] ?? null;
  }

  get textContent(): string {
    return this.nodeType === 3
      ? (this.nodeValue ?? "")
      : this.childNodes.map((child) => child.textContent).join("");
  }

  set textContent(value: string) {
    for (const child of this.childNodes) {
      child.parentNode = null;
    }
    this.childNodes = [];
    if (value !== "" && this.ownerDocument) {
      this.appendChild(this.ownerDocument.createTextNode(value));
    }
  }

  insertBefore(child: MiniNode, before: MiniNode | null): MiniNode {
    child.parentNode?.removeChild(child);
    const at = before ? this.childNodes.indexOf(before) : this.childNodes.length;
    if (at < 0) {
      throw new Error("insertBefore: reference is not a child");
    }
    this.childNodes.splice(at, 0, child);
    child.parentNode = this;
    return child;
  }

  appendChild(child: MiniNode): MiniNode {
    return this.insertBefore(child, null);
  }

  removeChild(child: MiniNode): MiniNode {
    const at = this.childNodes.indexOf(child);
    if (at < 0) {
      throw new Error("removeChild: not a child");
    }
    this.childNodes.splice(at, 1);
    child.parentNode = null;
    return child;
  }

  contains(other: MiniNode | null): boolean {
    for (let node = other; node; node = node.parentNode) {
      if (node === this) {
        return true;
      }
    }
    return false;
  }
}

export class MiniElement extends MiniNode {
  readonly tagName: string;
  readonly attributes = new Map<string, string>();
  /** What a form field holds; React sets it as a property, not an attribute. */
  value = "";
  /** React only probes this for vendor prefixes; the app sets no inline styles. */
  get style(): object {
    return {};
  }

  constructor(
    tag: string,
    readonly namespaceURI: string,
    ownerDocument: MiniDocument,
  ) {
    super(1, tag, ownerDocument);
    this.tagName = tag;
  }

  setAttribute(name: string, value: string): void {
    this.attributes.set(name, String(value));
  }

  removeAttribute(name: string): void {
    this.attributes.delete(name);
  }

  getAttribute(name: string): string | null {
    return this.attributes.get(name) ?? null;
  }

  hasAttribute(name: string): boolean {
    return this.attributes.has(name);
  }

  /** A textarea keeps its starting text as its content, where React reads it back. */
  set defaultValue(value: string) {
    if (this.tagName === "TEXTAREA") {
      this.textContent = value;
    }
  }

  /** The choices of a <select>, which React reads to pick one. */
  get options(): MiniElement[] {
    return descendants(this).filter((el) => el.tagName === "OPTION");
  }

  focus(): void {
    // No focus model.
  }

  get open(): boolean {
    return this.hasAttribute("open");
  }

  /** Opens a <dialog>, without a top layer, focus or an inert page behind it. */
  showModal(): void {
    this.setAttribute("open", "");
  }

  /** Closes a <dialog>; like a browser, it tells the page a moment later. */
  close(): void {
    if (this.open) {
      this.removeAttribute("open");
      queueMicrotask(() => this.dispatchEvent(miniEvent("close", this)));
    }
  }
}

class MiniDocument extends MiniNode {
  readonly documentElement: MiniElement;
  readonly body: MiniElement;
  readonly hidden = false;
  readonly visibilityState = "visible";
  defaultView: unknown = null;
  /** React looks for this before it listens for typing. */
  readonly oninput = null;

  constructor() {
    super(9, "#document", null);
    this.documentElement = this.createElement("HTML");
    this.body = this.createElement("BODY");
    this.appendChild(this.documentElement);
    this.documentElement.appendChild(this.body);
  }

  get activeElement(): MiniElement {
    return this.body;
  }

  createElement(tag: string): MiniElement {
    return new MiniElement(tag.toUpperCase(), "http://www.w3.org/1999/xhtml", this);
  }

  createElementNS(namespace: string, tag: string): MiniElement {
    return new MiniElement(tag, namespace, this);
  }

  createTextNode(text: string): MiniNode {
    const node = new MiniNode(3, "#text", this);
    node.nodeValue = text;
    return node;
  }
}

class MiniWindow extends MiniEventTarget {
  readonly document = new MiniDocument();
  readonly navigator = { userAgent: "mini-dom" };
  readonly HTMLIFrameElement = class {};
  event: unknown = undefined;
  private entries = ["/"];
  private index = 0;

  readonly history = {
    pushState: (_state: unknown, _title: string, path: string): void => {
      this.entries = [...this.entries.slice(0, this.index + 1), path];
      this.index = this.entries.length - 1;
    },
    replaceState: (_state: unknown, _title: string, path: string): void => {
      this.entries[this.index] = path;
    },
    go: (delta: number): void => {
      this.index = Math.min(Math.max(0, this.index + delta), this.entries.length - 1);
      this.dispatchEvent(miniEvent("popstate", this));
    },
  };

  readonly location = {
    hostname: "gate.example",
    origin: "https://gate.example",
    search: "",
    hash: "",
  };

  constructor() {
    super();
    Object.defineProperty(this.location, "pathname", {
      get: () => this.entries[this.index],
      enumerable: true,
    });
    this.document.defaultView = this;
  }

  getSelection(): null {
    return null;
  }

  /** Starts over at one entry, as a freshly opened tab. */
  open(path: string): void {
    this.entries = [path];
    this.index = 0;
  }
}

export const miniWindow = new MiniWindow();
export const miniDocument = miniWindow.document;

class MiniPopStateEvent {
  constructor(type: string) {
    return miniEvent(type, miniWindow) as unknown as MiniPopStateEvent;
  }
}

for (const [name, value] of Object.entries({
  window: miniWindow,
  document: miniDocument,
  PopStateEvent: MiniPopStateEvent,
  HTMLElement: MiniElement,
  Node: MiniNode,
  IS_REACT_ACT_ENVIRONMENT: true,
})) {
  Object.defineProperty(globalThis, name, { value, configurable: true, writable: true });
}

export function descendants(node: MiniNode): MiniElement[] {
  return node.childNodes.flatMap((child) =>
    child instanceof MiniElement ? [child, ...descendants(child)] : descendants(child),
  );
}

export function findAll(root: MiniNode, match: (element: MiniElement) => boolean): MiniElement[] {
  return descendants(root).filter(match);
}

/** Tags that sit inside a line of text; every other element starts a new line. */
const INLINE_TAGS = new Set(["A", "ABBR", "B", "BUTTON", "CODE", "EM", "I", "LABEL", "SMALL", "SPAN", "STRONG", "TIME"]);

/** A <bdi> between words is part of their line; on its own it is a title or a name. */
function isInline(element: MiniElement): boolean {
  return element.tagName === "BDI"
    ? (element.parentNode?.childNodes ?? []).some((child) => child.nodeType === 3 && child.nodeValue?.trim())
    : INLINE_TAGS.has(element.tagName);
}

/**
 * Text a person can see, one line per block. It leaves out the body of a
 * closed <details>, a closed <dialog> and hidden elements. Styles don't exist
 * here, so text hidden only by CSS still counts as visible. `closed: true` also
 * reads the closed <details>, for a check of everything that the page says.
 */
export function visibleText(node: MiniNode, options: { buttons?: boolean; closed?: boolean } = {}): string {
  const read = (from: MiniNode): string => {
    if (from.nodeType === 3) {
      return from.nodeValue ?? "";
    }
    if (from instanceof MiniElement) {
      if (from.hasAttribute("hidden") || (from.tagName === "DIALOG" && !from.hasAttribute("open"))) {
        return "";
      }
      if (from.tagName === "BUTTON" && options.buttons === false) {
        return "\n";
      }
    }
    const closed =
      options.closed !== true &&
      from instanceof MiniElement &&
      from.tagName === "DETAILS" &&
      !from.hasAttribute("open");
    const text = from.childNodes
      .filter((child) => !closed || (child instanceof MiniElement && child.tagName === "SUMMARY"))
      .map(read)
      .join("");
    return from instanceof MiniElement && !isInline(from) ? `\n${text}\n` : text;
  };
  return read(node)
    .split("\n")
    .map((line) => line.replace(/\s+/g, " ").trim())
    .filter((line) => line !== "")
    .join("\n");
}

export function byTestId(root: MiniNode, testId: string): MiniElement | null {
  return findAll(root, (el) => el.getAttribute("data-testid") === testId)[0] ?? null;
}

export function buttonNamed(root: MiniNode, name: string): MiniElement | null {
  return findAll(root, (el) => el.tagName === "BUTTON" && el.textContent === name)[0] ?? null;
}

/** Clicks as a browser does: a disabled button gets no click event. */
export function click(element: MiniElement | null): void {
  if (!element) {
    throw new Error("click: element not found");
  }
  if (element.hasAttribute("disabled")) {
    return;
  }
  dispatch(element, miniEvent("click", element, { button: 0, detail: 1 }));
}

/** Replaces what a text field holds, as typing over it does. */
export function typeInto(element: MiniElement | null, text: string): void {
  if (!element || element.hasAttribute("disabled")) {
    throw new Error("typeInto: no enabled field");
  }
  element.value = text;
  dispatch(element, miniEvent("input", element));
}

/** Submits a form; the mini DOM has no default action for a submit button. */
export function submit(form: MiniElement | null): void {
  if (!form) {
    throw new Error("submit: form not found");
  }
  dispatch(form, miniEvent("submit", form));
}

function dispatch(element: MiniElement, event: MiniEvent): void {
  const path: MiniNode[] = [];
  for (let node: MiniNode | null = element; node; node = node.parentNode) {
    path.push(node);
  }
  for (const node of [...path].reverse()) {
    node.notify(event, true);
  }
  for (const node of path) {
    node.notify(event, false);
  }
}
