import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ApiClient, type Session } from "./api/client";
import { errorMessage, type StorageLike } from "./auth/flows";
import { browserWebAuthn, type WebAuthnClient } from "./auth/webauthn";
import { AppShell } from "./components/AppShell";
import { ProblemBanner } from "./components/ProblemBanner";
import {
  currentPathname,
  isProtectedRoute,
  parseRoute,
  replacePath,
  safeInternalPath,
  type AppRoute,
} from "./routes";
import { AuditPage } from "./screens/Audit";
import { EnrollPage } from "./screens/Enroll";
import { HoldsPage } from "./screens/Holds";
import { KeysPage } from "./screens/Keys";
import { PolicyPage } from "./screens/Policy";
import { PolicyEditPage } from "./screens/PolicyEdit";
import { PosturePage } from "./screens/Posture";
import { PRDetailPage } from "./screens/PRDetail";
import { PRsPage } from "./screens/PRs";
import { ProposalPage } from "./screens/Proposal";
import { ReleaseRequestPage } from "./screens/ReleaseRequest";
import { SignInScreen } from "./screens/SignIn";
import { useSessionManager } from "./session";
import { TEST_IDS } from "./testids";

/** True when shell navigation and sign-out must be ignored (one-time invite response in flight). */
export function shellLocked(inviteBusy: boolean): boolean {
  return inviteBusy;
}

export interface AppProps {
  client?: ApiClient;
  webauthn?: WebAuthnClient;
  storage?: StorageLike | null;
  initialPath?: string;
  initialSession?: Session | null;
  hash?: string;
  search?: string;
  now?: () => number;
}

function Notice({ testId, title, message }: { testId: string; title: string; message: string }) {
  return (
    <section className="screen" data-testid={testId}>
      <h2>{title}</h2>
      <p>{message}</p>
    </section>
  );
}

function routeContent(
  route: AppRoute,
  pathname: string,
  props: AppProps,
  client: ApiClient,
  webauthn: WebAuthnClient,
  session: Session | null,
  sessionStatus: "loading" | "ready" | "error",
  bootError: string | null,
  signInBusy: boolean,
  signInError: string | null,
  onSignIn: () => void,
  onUnauthorized: () => void,
  onRetrySession: () => void,
  onSwitchKey: () => void,
  navigate: (to: string) => void,
  onInviteBusyChange: (busy: boolean) => void,
) {
  if (route.kind === "not-found") {
    return (
      <Notice
        testId={TEST_IDS.notFound}
        title="Not found"
        message="This page does not exist."
      />
    );
  }
  if (route.kind === "home") {
    return (
      <p className="status-text" role="status">
        Redirecting…
      </p>
    );
  }
  if (route.kind === "enroll" || route.kind === "enroll-callback" || route.kind === "create-organization") {
    return (
      <EnrollPage
        client={client}
        webauthn={webauthn}
        route={route.kind}
        storage={props.storage}
        hash={props.hash}
        search={props.search}
      />
    );
  }
  const sessionNotice =
    sessionStatus === "error" ? (
      <section className="screen" data-testid={TEST_IDS.sessionError}>
        <h2>Could not check your session</h2>
        <ProblemBanner message={bootError} />
        <button
          type="button"
          className="button-secondary"
          data-testid={TEST_IDS.sessionRetryButton}
          onClick={onRetrySession}
        >
          Try again
        </button>
      </section>
    ) : sessionStatus === "loading" ? (
      <p className="status-text" role="status" data-testid={TEST_IDS.statusBanner}>
        Checking your session…
      </p>
    ) : null;
  if (route.kind === "sign-in") {
    if (sessionNotice) {
      return sessionNotice;
    }
    if (session) {
      return (
        <p className="status-text" role="status" data-testid={TEST_IDS.statusBanner}>
          Already signed in. Redirecting…
        </p>
      );
    }
    return <SignInScreen busy={signInBusy} error={signInError} onSignIn={onSignIn} />;
  }
  if (isProtectedRoute(route)) {
    if (sessionNotice) {
      return sessionNotice;
    }
    if (!session) {
      return <SignInScreen busy={signInBusy} error={signInError} onSignIn={onSignIn} />;
    }
    if (route.kind === "keys") {
      return (
        <KeysPage
          client={client}
          session={session}
          onUnauthorized={onUnauthorized}
          navigate={navigate}
          now={props.now}
        />
      );
    }
    if (route.kind === "prs") {
      return <PRsPage client={client} onUnauthorized={onUnauthorized} />;
    }
    if (route.kind === "holds") {
      return <HoldsPage client={client} onUnauthorized={onUnauthorized} />;
    }
    if (route.kind === "policy") {
      return <PolicyPage client={client} onUnauthorized={onUnauthorized} />;
    }
    if (route.kind === "policy-edit") {
      return (
        <PolicyEditPage
          client={client}
          onUnauthorized={onUnauthorized}
          navigate={navigate}
        />
      );
    }
    if (route.kind === "posture") {
      return <PosturePage client={client} onUnauthorized={onUnauthorized} />;
    }
    if (route.kind === "audit") {
      return <AuditPage client={client} onUnauthorized={onUnauthorized} />;
    }
    if (route.kind === "pr") {
      return (
        <PRDetailPage
          client={client}
          owner={route.owner}
          repo={route.repo}
          number={route.number}
          onUnauthorized={onUnauthorized}
          navigate={navigate}
        />
      );
    }
    if (route.kind === "release-request") {
      return (
        <ReleaseRequestPage
          client={client}
          webauthn={webauthn}
          storage={props.storage}
          session={session}
          requestId={route.id}
          onUnauthorized={onUnauthorized}
        />
      );
    }
    if (route.kind === "proposal") {
      return (
        <ProposalPage
          client={client}
          webauthn={webauthn}
          storage={props.storage}
          session={session}
          proposalId={route.id}
          onUnauthorized={onUnauthorized}
          onSignOut={onSwitchKey}
          onInviteBusyChange={onInviteBusyChange}
        />
      );
    }
    return (
      <Notice
        testId={TEST_IDS.notBuilt}
        title="Not available yet"
        message={`This screen is not built in this milestone (${pathname.split("/")[1] ?? ""}).`}
      />
    );
  }
  return (
    <Notice testId={TEST_IDS.notFound} title="Not found" message="This page does not exist." />
  );
}

export default function App(props: AppProps) {
  const client = useMemo(() => props.client ?? new ApiClient(), [props.client]);
  const webauthn = props.webauthn ?? browserWebAuthn;
  const [pathname, setPathname] = useState(() => props.initialPath ?? currentPathname());
  const [signInBusy, setSignInBusy] = useState(false);
  const [signInError, setSignInError] = useState<string | null>(null);
  const [signOutBusy, setSignOutBusy] = useState(false);
  const [signOutError, setSignOutError] = useState<string | null>(null);
  const [inviteBusy, setInviteBusy] = useState(false);
  const inviteBusyRef = useRef(false);
  const pathnameRef = useRef(pathname);
  pathnameRef.current = pathname;

  // Shell controls and route changes stay locked while a one-time invite
  // response is in flight so it cannot resolve into an unmounted page.
  const onInviteBusyChange = useCallback((busy: boolean) => {
    inviteBusyRef.current = busy;
    setInviteBusy(busy);
  }, []);

  const {
    status: sessionStatus,
    session,
    returnTo,
    bootError,
    retrySession,
    signIn,
    signOut,
    handleUnauthorized: markUnauthorized,
    clearReturnTo,
  } = useSessionManager({
    client,
    webauthn,
    storage: props.storage,
    initialSession: props.initialSession,
  });
  const route = parseRoute(pathname);
  const routeKind = route.kind;
  const protectedRoute = isProtectedRoute(route);

  const go = useCallback(
    (to: string) => {
      if (shellLocked(inviteBusyRef.current)) {
        return;
      }
      const target = safeInternalPath(to);
      if (!target) {
        return;
      }
      if (props.initialPath === undefined && typeof window !== "undefined") {
        // history push + popstate so the app stays in sync with back/forward.
        window.history.pushState({}, "", target);
      }
      setPathname(target);
    },
    [props.initialPath],
  );

  useEffect(() => {
    if (props.initialPath !== undefined || typeof window === "undefined") {
      return;
    }
    const onPop = () => {
      if (shellLocked(inviteBusyRef.current)) {
        // Keep the proposal mounted and restore its URL instead of dropping an
        // in-flight invite response and its one-time URL.
        try {
          window.history.pushState({}, "", pathnameRef.current);
        } catch {
          // Ignore history failures; the route state stays on the proposal.
        }
        return;
      }
      setPathname(currentPathname());
    };
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, [props.initialPath]);

  useEffect(() => {
    if (pathname === "/") {
      if (props.initialPath === undefined && typeof window !== "undefined") {
        replacePath("/holds");
      }
      setPathname("/holds");
    }
  }, [pathname, props.initialPath]);

  useEffect(() => {
    if (routeKind === "sign-in" && session) {
      const target = safeInternalPath(returnTo) ?? "/holds";
      clearReturnTo();
      go(target);
    }
  }, [routeKind, session, returnTo, clearReturnTo, go]);

  const onSignIn = useCallback(async () => {
    setSignInBusy(true);
    setSignInError(null);
    try {
      await signIn();
      const target = safeInternalPath(returnTo) ?? (protectedRoute ? pathname : "/holds");
      clearReturnTo();
      go(target);
    } catch (error) {
      setSignInError(errorMessage(error));
    } finally {
      setSignInBusy(false);
    }
  }, [signIn, returnTo, protectedRoute, pathname, clearReturnTo, go]);

  const onSignOut = useCallback(async () => {
    if (shellLocked(inviteBusyRef.current)) {
      return;
    }
    setSignOutBusy(true);
    setSignOutError(null);
    try {
      await signOut();
      go("/sign-in");
    } catch (error) {
      setSignOutError(errorMessage(error));
    } finally {
      setSignOutBusy(false);
    }
  }, [signOut, go]);

  const handleUnauthorized = useCallback(() => {
    markUnauthorized(pathname);
    setSignInError(null);
  }, [markUnauthorized, pathname]);

  const onSwitchKey = useCallback(async () => {
    if (shellLocked(inviteBusyRef.current)) {
      return;
    }
    setSignOutBusy(true);
    setSignOutError(null);
    try {
      await signOut();
      // Stay on the current protected route: it now renders sign-in, and a
      // successful sign-in returns to this same path.
    } catch (error) {
      setSignOutError(errorMessage(error));
    } finally {
      setSignOutBusy(false);
    }
  }, [signOut]);

  const content = routeContent(
    route,
    pathname,
    props,
    client,
    webauthn,
    session,
    sessionStatus,
    bootError,
    signInBusy,
    signInError,
    () => void onSignIn(),
    handleUnauthorized,
    retrySession,
    () => void onSwitchKey(),
    go,
    onInviteBusyChange,
  );

  return (
    <AppShell
      session={session}
      onSignOut={session ? () => void onSignOut() : undefined}
      signOutBusy={signOutBusy}
      navigationLocked={inviteBusy}
      currentPath={pathname}
    >
      <ProblemBanner message={signOutError} />
      {content}
    </AppShell>
  );
}
