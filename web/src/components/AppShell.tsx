import type { ReactNode } from "react";
import type { Session } from "../api/client";
import { TEST_IDS } from "../testids";
import { Link } from "./Link";

export interface AppShellProps {
  session: Session | null;
  children: ReactNode;
  onSignOut?: () => void;
  signOutBusy?: boolean;
}

export function AppShell({ session, children, onSignOut, signOutBusy = false }: AppShellProps) {
  const login = session?.person.github_login || session?.person.person_id || "";
  return (
    <div className="app-shell">
      <header className="app-header">
        <div className="app-brand">
          <h1>Merge Checkers</h1>
        </div>
        {session ? (
          <nav className="app-nav" aria-label="Primary">
            <Link to="/holds">Holds</Link>
            <Link to="/prs">PRs</Link>
            <Link to="/policy">Policy</Link>
            <Link to="/posture">Posture</Link>
            <Link to="/audit">Audit</Link>
            <Link to="/keys">My keys</Link>
            <span className="signed-in-user" data-testid={TEST_IDS.signedInUser}>
              {login}
            </span>
            {onSignOut ? (
              <button
                type="button"
                className="button-secondary"
                data-testid={TEST_IDS.signOutButton}
                onClick={onSignOut}
                disabled={signOutBusy}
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
