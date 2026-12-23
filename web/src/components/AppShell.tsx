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
}

export function AppShell({
  session,
  children,
  onSignOut,
  signOutBusy = false,
  navigationLocked = false,
}: AppShellProps) {
  const login = session?.person.github_login || session?.person.person_id || "";
  const lockTitle = navigationLocked ? INVITE_BUSY_SHELL_MESSAGE : undefined;
  return (
    <div className="app-shell">
      <header className="app-header">
        <div className="app-brand">
          <h1>Merge Checkers</h1>
        </div>
        {session ? (
          <nav className="app-nav" aria-label="Primary">
            <Link to="/holds" disabled={navigationLocked} title={lockTitle}>
              Holds
            </Link>
            <Link to="/prs" disabled={navigationLocked} title={lockTitle}>
              PRs
            </Link>
            <Link to="/policy" disabled={navigationLocked} title={lockTitle}>
              Policy
            </Link>
            <Link to="/posture" disabled={navigationLocked} title={lockTitle}>
              Posture
            </Link>
            <Link to="/audit" disabled={navigationLocked} title={lockTitle}>
              Audit
            </Link>
            <Link to="/keys" disabled={navigationLocked} title={lockTitle}>
              My keys
            </Link>
            <span className="signed-in-user" data-testid={TEST_IDS.signedInUser}>
              {login}
            </span>
            {onSignOut ? (
              <button
                type="button"
                className="button-secondary"
                data-testid={TEST_IDS.signOutButton}
                onClick={onSignOut}
                disabled={signOutBusy || navigationLocked}
                aria-disabled={navigationLocked ? "true" : undefined}
                title={lockTitle}
              >
                {signOutBusy ? "Signing out…" : "Sign out"}
              </button>
            ) : null}
          </nav>
        ) : null}
      </header>
      <main className="app-main">{children}</main>
    </div>
  );
}
