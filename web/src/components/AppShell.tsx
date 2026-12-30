import type { ReactNode } from "react";
import type { Session } from "../api/client";
import { TEST_IDS } from "../testids";
import { Link } from "./Link";
import { NavIcon, type NavIconName } from "./NavIcon";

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

interface NavItem {
  to: string;
  label: string;
  icon: NavIconName;
}

const MAIN_ITEMS: NavItem[] = [
  { to: "/", label: "Home", icon: "home" },
  { to: "/holds", label: "Pull requests", icon: "pull-requests" },
  { to: "/policy", label: "Rules", icon: "rules" },
  { to: "/people", label: "People", icon: "people" },
];

const GATE_ITEMS: NavItem[] = [
  { to: "/posture", label: "Status", icon: "status" },
  { to: "/audit", label: "Activity log", icon: "activity" },
];

export function isLocalHostname(hostname: string): boolean {
  return hostname === "localhost";
}

function isActivePath(currentPath: string | undefined, to: string): boolean {
  if (!currentPath) {
    return false;
  }
  if (to === "/policy") {
    return (
      currentPath === "/policy" ||
      currentPath === "/policy/edit" ||
      currentPath.startsWith("/proposals/")
    );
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
  // Every link in the shell goes through here, so none can miss the invite lock.
  const shellLink = (to: string) => ({
    to,
    current: isActivePath(currentPath, to),
    disabled: navigationLocked,
    title: lockTitle,
  });
  const navItem = ({ to, label, icon }: NavItem) => (
    <Link key={to} {...shellLink(to)}>
      <NavIcon name={icon} />
      {label}
    </Link>
  );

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
            {MAIN_ITEMS.map(navItem)}
            <div className="nav-group" role="group" aria-labelledby="nav-gate-label">
              <span id="nav-gate-label" className="nav-group-label">
                Gate
              </span>
              {GATE_ITEMS.map(navItem)}
            </div>
          </nav>
        ) : null}
        {session ? (
          <div className="app-account">
            {org ? (
              <div className="app-org" data-testid={TEST_IDS.signedInOrg}>
                {org}
              </div>
            ) : null}
            <div className="app-person">
              <span className="avatar" aria-hidden="true">
                {initial}
              </span>
              <span className="signed-in-user" data-testid={TEST_IDS.signedInUser}>
                {login}
              </span>
            </div>
            <nav className="account-links" aria-label="Account" data-testid={TEST_IDS.accountMenu}>
              <Link {...shellLink("/keys")} data-testid={TEST_IDS.myKeysLink}>
                My keys
              </Link>
              {isAdmin ? (
                <Link {...shellLink("/setup")} data-testid={TEST_IDS.setupLink}>
                  Setup
                </Link>
              ) : null}
            </nav>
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
