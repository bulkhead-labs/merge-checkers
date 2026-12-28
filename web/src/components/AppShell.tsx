import { useCallback, useEffect, useRef } from "react";
import type { ReactNode } from "react";
import type { Session } from "../api/client";
import { TEST_IDS } from "../testids";
import { Link } from "./Link";

/** Shown on locked shell controls while an enrollment invite request is in flight. */
export const INVITE_BUSY_SHELL_MESSAGE =
  "Enrollment invite creation is in progress. Navigation and sign out are locked until it finishes so the one-time invite URL is not lost.";

export interface AppShellProps {
  session: Session | null;
  children: ReactNode;
  onSignOut?: () => void;
  signOutBusy?: boolean;
  /** True while a page holds an in-flight one-time response (e.g. an invite); locks shell navigation/sign-out. */
  navigationLocked?: boolean;
  currentPath?: string;
  /** Optional test seam; defaults to window.location.hostname. */
  hostname?: string;
  /** "plain" hides the primary nav menu for Create organization and early Setup. */
  variant?: "full" | "plain";
}

export function isLocalHostname(hostname: string): boolean {
  return hostname === "localhost";
}

function isActivePath(currentPath: string | undefined, to: string): boolean {
  if (!currentPath) {
    return false;
  }
  if (to === "/policy") {
    return currentPath === "/policy" || currentPath === "/policy/edit";
  }
  if (to === "/holds") {
    return (
      currentPath === "/holds" ||
      currentPath === "/prs" ||
      currentPath.startsWith("/prs/") ||
      currentPath.startsWith("/release-requests/")
    );
  }
  return currentPath === to;
}

export function AppShell({
  session,
  children,
  onSignOut,
  signOutBusy = false,
  navigationLocked = false,
  currentPath,
  hostname,
  variant = "full",
}: AppShellProps) {
  const login = session?.person.github_login || session?.person.person_id || "";
  const initial = login.trim().slice(0, 1).toUpperCase() || "?";
  const org = session?.org ?? "";
  const isAdmin = (session?.person.roles as string[] | undefined ?? []).includes("admin");
  const showMenu = variant !== "plain";
  const host =
    hostname ?? (typeof window !== "undefined" ? window.location.hostname : "");
  const local = isLocalHostname(host);
  const lockTitle = navigationLocked ? INVITE_BUSY_SHELL_MESSAGE : undefined;
  const menuRef = useRef<HTMLDetailsElement>(null);

  const closeMenu = useCallback(() => {
    if (menuRef.current?.open) {
      menuRef.current.open = false;
    }
  }, []);

  useEffect(() => {
    closeMenu();
  }, [currentPath, closeMenu]);

  useEffect(() => {
    const onPointerDown = (event: Event) => {
      const menu = menuRef.current;
      if (!menu?.open) {
        return;
      }
      const target = event.target;
      if (target instanceof Node && !menu.contains(target)) {
        menu.open = false;
      }
    };
    document.addEventListener("pointerdown", onPointerDown);
    return () => document.removeEventListener("pointerdown", onPointerDown);
  }, []);

  return (
    <div className="app-shell">
      <header className="app-rail">
        <div className="app-brand">
          <h1>Merge Checkers</h1>
          {local ? (
            <span className="local-badge" data-testid={TEST_IDS.localBadge}>
              Local
            </span>
          ) : null}
        </div>
        {session && showMenu ? (
          <nav className="app-nav" aria-label="Primary" data-testid={TEST_IDS.appNav}>
            <Link
              to="/"
              className="nav-link"
              current={isActivePath(currentPath, "/")}
              disabled={navigationLocked}
              title={lockTitle}
            >
              Overview
            </Link>
            <Link
              to="/holds"
              className="nav-link"
              current={isActivePath(currentPath, "/holds")}
              disabled={navigationLocked}
              title={lockTitle}
            >
              Pull requests
            </Link>
            <Link
              to="/people"
              current={isActivePath(currentPath, "/people")}
              disabled={navigationLocked}
              title={lockTitle}
            >
              People
            </Link>
            <Link
              to="/policy"
              current={isActivePath(currentPath, "/policy")}
              disabled={navigationLocked}
              title={lockTitle}
            >
              Policy
            </Link>
            <Link
              to="/posture"
              current={isActivePath(currentPath, "/posture")}
              disabled={navigationLocked}
              title={lockTitle}
            >
              Posture
            </Link>
            <Link
              to="/audit"
              current={isActivePath(currentPath, "/audit")}
              disabled={navigationLocked}
              title={lockTitle}
            >
              Audit
            </Link>
          </nav>
        ) : null}
        {session ? (
          <div className="app-account">
            {org ? (
              <div className="app-org" data-testid={TEST_IDS.signedInOrg}>
                {org}
              </div>
            ) : null}
            <details
              ref={menuRef}
              className="person-menu"
              data-testid={TEST_IDS.personMenu}
              onKeyDown={(event) => {
                if (event.key === "Escape" && menuRef.current?.open) {
                  event.preventDefault();
                  closeMenu();
                  menuRef.current.querySelector("summary")?.focus();
                }
              }}
            >
              <summary className="person-menu-summary">
                <span className="avatar" aria-hidden="true">
                  {initial}
                </span>
                <span className="signed-in-user" data-testid={TEST_IDS.signedInUser}>
                  {login}
                </span>
              </summary>
              <div className="person-menu-list" onClick={closeMenu}>
                <Link
                  to="/keys"
                  className="person-menu-link"
                  data-testid={TEST_IDS.myKeysLink}
                  current={isActivePath(currentPath, "/keys")}
                  disabled={navigationLocked}
                  title={lockTitle}
                >
                  My keys
                </Link>
                {isAdmin ? (
                  <Link
                    to="/setup"
                    className="person-menu-link"
                    data-testid={TEST_IDS.setupLink}
                    current={isActivePath(currentPath, "/setup")}
                    disabled={navigationLocked}
                    title={lockTitle}
                  >
                    Setup
                  </Link>
                ) : null}
              </div>
            </details>
            {onSignOut ? (
              <button
                type="button"
                className="button button-secondary"
                data-testid={TEST_IDS.signOutButton}
                onClick={onSignOut}
                disabled={signOutBusy || navigationLocked}
                aria-disabled={navigationLocked ? "true" : undefined}
                title={lockTitle}
              >
                {signOutBusy ? "Signing out…" : "Sign out"}
              </button>
            ) : null}
          </div>
        ) : null}
      </header>
      <main className="app-main">{children}</main>
    </div>
  );
}
