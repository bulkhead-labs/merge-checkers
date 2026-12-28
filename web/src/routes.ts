export type AppRoute =
  | { kind: "home" }
  | { kind: "sign-in" }
  | { kind: "enroll" }
  | { kind: "enroll-callback" }
  | { kind: "create-organization" }
  | { kind: "setup" }
  | { kind: "people" }
  | { kind: "keys" }
  | { kind: "prs" }
  | { kind: "holds" }
  | { kind: "policy" }
  | { kind: "policy-edit" }
  | { kind: "posture" }
  | { kind: "audit" }
  | { kind: "pr"; owner: string; repo: string; number: number }
  | { kind: "release-request"; id: string }
  | { kind: "proposal"; id: string }
  | { kind: "not-found" };

const OWNER_PATTERN = /^[A-Za-z0-9-]{1,39}$/;
const REPO_PATTERN = /^[A-Za-z0-9._-]{1,100}$/;
const ID_PATTERN = /^[A-Za-z0-9_-]{1,128}$/;

function decodeSegment(raw: string): string | null {
  try {
    const value = decodeURIComponent(raw);
    if (!value || value.includes("/") || value.includes("\\")) {
      return null;
    }
    return value;
  } catch {
    return null;
  }
}

export function parseRoute(pathname: string): AppRoute {
  if (!pathname.startsWith("/")) {
    return { kind: "not-found" };
  }
  if (pathname === "/") {
    return { kind: "home" };
  }
  const segments = pathname.slice(1).split("/");
  if (segments.some((s) => s === "")) {
    return { kind: "not-found" };
  }
  const [first, second, third, fourth] = segments;
  if (segments.length === 1) {
    switch (first) {
      case "sign-in":
        return { kind: "sign-in" };
      case "enroll":
        return { kind: "enroll" };
      case "create-organization":
        return { kind: "create-organization" };
      case "setup":
        return { kind: "setup" };
      case "people":
        return { kind: "people" };
      case "keys":
        return { kind: "keys" };
      case "prs":
        return { kind: "prs" };
      case "holds":
        return { kind: "holds" };
      case "policy":
        return { kind: "policy" };
      case "posture":
        return { kind: "posture" };
      case "audit":
        return { kind: "audit" };
      default:
        return { kind: "not-found" };
    }
  }
  if (segments.length === 3 && first === "enroll" && second === "github" && third === "callback") {
    return { kind: "enroll-callback" };
  }
  if (segments.length === 4 && first === "prs") {
    const owner = decodeSegment(second ?? "");
    const repo = decodeSegment(third ?? "");
    const numberRaw = fourth ?? "";
    if (
      owner &&
      repo &&
      OWNER_PATTERN.test(owner) &&
      REPO_PATTERN.test(repo) &&
      /^[1-9][0-9]*$/.test(numberRaw)
    ) {
      const number = Number(numberRaw);
      if (Number.isSafeInteger(number) && number > 0) {
        return { kind: "pr", owner, repo, number };
      }
    }
    return { kind: "not-found" };
  }
  if (segments.length === 2 && first === "policy" && second === "edit") {
    return { kind: "policy-edit" };
  }
  if (segments.length === 2 && first === "release-requests" && second && ID_PATTERN.test(second)) {
    return { kind: "release-request", id: second };
  }
  if (segments.length === 2 && first === "proposals" && second && ID_PATTERN.test(second)) {
    return { kind: "proposal", id: second };
  }
  return { kind: "not-found" };
}

export function isProtectedRoute(route: AppRoute): boolean {
  switch (route.kind) {
    case "setup":
    case "people":
    case "keys":
    case "prs":
    case "holds":
    case "policy":
    case "policy-edit":
    case "posture":
    case "audit":
    case "pr":
    case "release-request":
    case "proposal":
      return true;
    default:
      return false;
  }
}

export function isPublicRoute(route: AppRoute): boolean {
  return (
    route.kind === "sign-in" ||
    route.kind === "enroll" ||
    route.kind === "enroll-callback" ||
    route.kind === "create-organization"
  );
}

export function currentPathname(): string {
  if (typeof window === "undefined") {
    return "/";
  }
  return window.location.pathname || "/";
}

export function currentSearch(): string {
  if (typeof window === "undefined") {
    return "";
  }
  return window.location.search || "";
}

/** Leaves the SPA for an external http(s) navigation such as GitHub OAuth. */
export function navigateExternalUrl(url: string): void {
  if (typeof window !== "undefined") {
    window.location.assign(url);
  }
}

/** Accepts only same-origin absolute paths, never protocol-relative URLs. */
export function safeInternalPath(path: string | null | undefined): string | null {
  if (!path || !path.startsWith("/") || path.startsWith("//") || path.includes("\\")) {
    return null;
  }
  try {
    const url = new URL(path, "https://gate.invalid");
    if (url.origin !== "https://gate.invalid") {
      return null;
    }
    return url.pathname + url.search;
  } catch {
    return null;
  }
}

const APPROVE_PATH_PATTERN = /^\/(?:release-requests|proposals)\/[A-Za-z0-9_-]+$/;

/** Accepts a server approve_url only if it is a same-origin known UI path. */
export function resolveApproveUrl(raw: string, fallback: string, origin?: string): string {
  const base =
    origin ?? (typeof window !== "undefined" ? window.location.origin : "https://gate.invalid");
  const safeFallback = safeInternalPath(fallback) ?? "/";
  try {
    const url = new URL(raw, base);
    if (url.origin !== base) {
      return safeFallback;
    }
    if (url.search || url.hash || !APPROVE_PATH_PATTERN.test(url.pathname)) {
      return safeFallback;
    }
    return url.pathname;
  } catch {
    return safeFallback;
  }
}

export function releaseRequestPath(id: string): string {
  return `/release-requests/${encodeURIComponent(id)}`;
}

export function proposalPath(id: string): string {
  return `/proposals/${encodeURIComponent(id)}`;
}

export function navigate(path: string): void {
  const target = safeInternalPath(path);
  if (!target || typeof window === "undefined") {
    return;
  }
  window.history.pushState({}, "", target);
  window.dispatchEvent(new PopStateEvent("popstate"));
}

export function replacePath(path: string): void {
  const target = safeInternalPath(path);
  if (!target || typeof window === "undefined") {
    return;
  }
  window.history.replaceState({}, "", target);
  window.dispatchEvent(new PopStateEvent("popstate"));
}

export function replaceUrlSilently(path: string): void {
  const target = safeInternalPath(path);
  if (!target || typeof window === "undefined") {
    return;
  }
  try {
    window.history.replaceState({}, "", target);
  } catch {
    // Ignore history failures.
  }
}
