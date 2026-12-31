import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ApiClient, type Session } from "./api/client";
import {
  defaultStorage,
  errorMessage,
  isSetupCodeInvite,
  loadPolicy,
  loadSetupStatus,
  loadStoredInviteToken,
  type StorageLike,
} from "./auth/flows";
import { browserWebAuthn, type WebAuthnClient } from "./auth/webauthn";
import { AppShell } from "./components/AppShell";
import { ProblemBanner } from "./components/ProblemBanner";
import {
  currentPathname,
  isProtectedRoute,
  parseRoute,
  replacePath,
  replaceUrlSilently,
  safeInternalPath,
  type AppRoute,
} from "./routes";
import { AuditPage } from "./screens/Audit";
import { CreateOrganizationPage } from "./screens/CreateOrganization";
import { EnrollPage } from "./screens/Enroll";
import { PullRequestsPage } from "./screens/PullRequests";
import { prDetailPath } from "./lib/prpaths";
import { KeysPage } from "./screens/Keys";
import { PeoplePage } from "./screens/People";
import { PolicyPage } from "./screens/Policy";
import { PolicyEditPage } from "./screens/PolicyEdit";
import { OverviewPage } from "./screens/Overview";
import { PosturePage } from "./screens/Posture";
import { PRDetailPage } from "./screens/PRDetail";
import { ProposalPage } from "./screens/Proposal";
import { ReleaseRequestPage } from "./screens/ReleaseRequest";
import { SetupPage } from "./screens/Setup";
import { SignInScreen } from "./screens/SignIn";
import { useSessionManager } from "./session";
import { firstGatedRepo, isAdminSession } from "./setup/steps";
import { TEST_IDS } from "./testids";

/** True when shell navigation and sign-out must be ignored (one-time invite response in flight). */
export function shellLocked(inviteBusy: boolean): boolean {
  return inviteBusy;
}

/**
 * Whether the public setup status must be fetched for this route. The
 * create-organization screen needs it even while signed in so an already
 * claimed gate shows "This gate is already set up." instead of the code form,
 * and so does the GitHub callback when it is finishing a setup code.
 */
export function needsSetupStatus(
  routeKind: AppRoute["kind"],
  protectedRoute: boolean,
  signedIn: boolean,
  setupCallback = false,
): boolean {
  if (routeKind === "create-organization" || (routeKind === "enroll-callback" && setupCallback)) {
    return true;
  }
  if (signedIn) {
    return false;
  }
  return routeKind === "home" || routeKind === "sign-in" || protectedRoute;
}

/**
 * Only a definite false from the server means the gate is claimed. null (not
 * asked yet, or the check failed) is unknown and must not claim it.
 */
export function isGateClaimed(setupRequired: boolean | null): boolean {
  return setupRequired === false;
}

/**
 * What the home route shows for the session/setup state. A signed-in reader
 * sees Overview, unless a sign-in is still finishing (then the sign-in screen
 * stays up so Overview never flashes or starts its reads).
 */
export function homeRouteKind(
  sessionStatus: "loading" | "ready" | "error",
  hasSession: boolean,
  setupGate: boolean,
  signInFinishing = false,
): "session-error" | "create-organization" | "sign-in" | "overview" | "redirecting" {
  if (sessionStatus === "error") {
    return "session-error";
  }
  if (setupGate) {
    return "create-organization";
  }
  if (sessionStatus === "ready" && hasSession) {
    return signInFinishing ? "sign-in" : "overview";
  }
  if (sessionStatus === "ready" && !hasSession) {
    return "sign-in";
  }
  return "redirecting";
}

/** Signed-in landing without an explicit returnTo: admins with no repo go to Setup, everyone else to Overview. */
export async function postSignInTarget(session: Session, client: ApiClient): Promise<string> {
  if (!isAdminSession(session)) {
    return "/";
  }
  try {
    const view = await loadPolicy(client);
    if (!view || firstGatedRepo(view.policy) === null) {
      return "/setup";
    }
  } catch {
    // Fall back to the normal landing if the policy cannot be read now.
  }
  return "/";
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

interface RouteContext {
  route: AppRoute;
  pathname: string;
  props: AppProps;
  client: ApiClient;
  webauthn: WebAuthnClient;
  storage: StorageLike | null;
  session: Session | null;
  sessionStatus: "loading" | "ready" | "error";
  bootError: string | null;
  signInBusy: boolean;
  signInError: string | null;
  setupRequired: boolean | null;
  setupGate: boolean;
  setupCallback: boolean;
  onSignIn: () => void;
  onSignedInToSetup: (isLatest: () => boolean) => Promise<void>;
  onUnauthorized: () => void;
  onRetrySession: () => void;
  onSwitchKey: () => void;
  navigate: (to: string) => void;
  onInviteBusyChange: (busy: boolean) => void;
  onRepoListedChange: (hasRepo: boolean) => void;
}

function routeContent(ctx: RouteContext) {
  const {
    route,
    pathname,
    props,
    client,
    webauthn,
    storage,
    session,
    sessionStatus,
    bootError,
    signInBusy,
    signInError,
    setupRequired,
    setupGate,
    setupCallback,
    onSignIn,
    onSignedInToSetup,
    onUnauthorized,
    onRetrySession,
    onSwitchKey,
    navigate,
    onInviteBusyChange,
    onRepoListedChange,
  } = ctx;

  const createOrgPage = (gateClaimed: boolean, callbackMode = false) => (
    <CreateOrganizationPage
      client={client}
      webauthn={webauthn}
      storage={props.storage}
      hash={props.hash}
      search={props.search}
      pathname={pathname}
      gateClaimed={gateClaimed}
      callbackMode={callbackMode}
      onSignedIn={onSignedInToSetup}
      navigate={navigate}
    />
  );

  if (route.kind === "not-found") {
    return (
      <Notice
        testId={TEST_IDS.notFound}
        title="Not found"
        message="This page does not exist."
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
  if (route.kind === "home") {
    const home = homeRouteKind(sessionStatus, Boolean(session), setupGate, signInBusy);
    if (home === "session-error") {
      return sessionNotice;
    }
    if (home === "create-organization") {
      return createOrgPage(false);
    }
    if (home === "sign-in") {
      return <SignInScreen busy={signInBusy} error={signInError} onSignIn={onSignIn} />;
    }
    if (home === "overview" && session) {
      return (
        <OverviewPage
          client={client}
          session={session}
          onUnauthorized={onUnauthorized}
          now={props.now}
        />
      );
    }
    return (
      <p className="status-text" role="status">
        Redirecting…
      </p>
    );
  }
  if (route.kind === "create-organization") {
    return createOrgPage(isGateClaimed(setupRequired));
  }
  if (route.kind === "enroll") {
    return (
      <EnrollPage
        client={client}
        webauthn={webauthn}
        route="enroll"
        storage={props.storage}
        hash={props.hash}
        search={props.search}
      />
    );
  }
  if (route.kind === "enroll-callback") {
    if (setupCallback) {
      return createOrgPage(isGateClaimed(setupRequired), true);
    }
    return (
      <EnrollPage
        client={client}
        webauthn={webauthn}
        route="enroll-callback"
        storage={props.storage}
        hash={props.hash}
        search={props.search}
      />
    );
  }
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
    if (setupGate) {
      return createOrgPage(false);
    }
    return <SignInScreen busy={signInBusy} error={signInError} onSignIn={onSignIn} />;
  }
  if (isProtectedRoute(route)) {
    if (sessionNotice) {
      return sessionNotice;
    }
    if (!session) {
      if (setupGate) {
        return createOrgPage(false);
      }
      return <SignInScreen busy={signInBusy} error={signInError} onSignIn={onSignIn} />;
    }
    if (route.kind === "setup") {
      return (
        <SetupPage
          client={client}
          session={session}
          onUnauthorized={onUnauthorized}
          navigate={navigate}
          onRepoListedChange={onRepoListedChange}
          now={props.now}
        />
      );
    }
    if (route.kind === "people") {
      return (
        <PeoplePage
          client={client}
          session={session}
          onUnauthorized={onUnauthorized}
          navigate={navigate}
          now={props.now}
        />
      );
    }
    if (route.kind === "keys") {
      return (
        <KeysPage
          client={client}
          webauthn={webauthn}
          session={session}
          onUnauthorized={onUnauthorized}
          navigate={navigate}
          now={props.now}
        />
      );
    }
    if (route.kind === "prs") {
      return <PullRequestsPage client={client} onUnauthorized={onUnauthorized} />;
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
          key={prDetailPath(route.owner, route.repo, route.number)}
          client={client}
          webauthn={webauthn}
          storage={props.storage}
          session={session}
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
          key={route.id}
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
          key={route.id}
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
  const [setupRequired, setSetupRequired] = useState<boolean | null>(null);
  const [setupRepoListed, setSetupRepoListed] = useState(false);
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
  // /holds is the old list address; it opens /prs and its URL is replaced.
  const canonicalPath = pathname === "/holds" ? "/prs" : pathname;
  const route = parseRoute(canonicalPath);
  const routeKind = route.kind;
  const protectedRoute = isProtectedRoute(route);
  const storage = props.storage === undefined ? defaultStorage() : props.storage;

  useEffect(() => {
    if (pathname === "/holds") {
      replaceUrlSilently("/prs");
      setPathname("/prs");
    }
  }, [pathname]);

  // Finishing a setup code clears it from storage, so remember that this
  // callback started with one; otherwise the next render would swap in Enroll.
  const setupCallbackRef = useRef(false);
  if (routeKind !== "enroll-callback") {
    setupCallbackRef.current = false;
  } else if (!session) {
    const storedToken = loadStoredInviteToken(storage);
    if (storedToken !== null && isSetupCodeInvite(storedToken)) {
      setupCallbackRef.current = true;
    }
  }
  const setupCallback = setupCallbackRef.current;

  const go = useCallback(
    (to: string) => {
      if (shellLocked(inviteBusyRef.current)) {
        return;
      }
      const raw = safeInternalPath(to);
      if (!raw) {
        return;
      }
      const target = raw === "/holds" ? "/prs" : raw;
      if (props.initialPath === undefined && typeof window !== "undefined") {
        // history push + popstate so the app stays in sync with back/forward.
        window.history.pushState({}, "", target);
      }
      setPathname(target);
    },
    [props.initialPath],
  );

  // A page may navigate when a request it started answers. If the reader has
  // moved on by then, that answer must not pull them to another page.
  const navigateFromPage = useCallback(
    (to: string) => {
      if (pathnameRef.current === pathname) {
        go(to);
      }
    },
    [go, pathname],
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

  // Gates ask the server whether the gate still needs setup. The
  // create-organization screen also asks while signed in so it can show the
  // already-set-up state instead of the code form.
  useEffect(() => {
    if (props.initialSession !== undefined) {
      return;
    }
    if (sessionStatus !== "ready") {
      return;
    }
    const needsStatus = needsSetupStatus(
      routeKind,
      isProtectedRoute(parseRoute(pathname)),
      Boolean(session),
      setupCallback,
    );
    if (!needsStatus) {
      return;
    }
    let cancelled = false;
    void loadSetupStatus(client).then((required) => {
      if (!cancelled) {
        setSetupRequired(required);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [client, pathname, props.initialSession, routeKind, session, sessionStatus, setupCallback]);

  useEffect(() => {
    if (routeKind !== "setup") {
      setSetupRepoListed(false);
    }
  }, [routeKind]);

  useEffect(() => {
    if (routeKind !== "sign-in" || !session) {
      return;
    }
    let cancelled = false;
    const explicit = safeInternalPath(returnTo);
    clearReturnTo();
    if (explicit) {
      go(explicit);
      return;
    }
    void postSignInTarget(session, client).then((target) => {
      if (!cancelled) {
        go(target);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [routeKind, session, returnTo, clearReturnTo, go, client]);

  const onSignIn = useCallback(async () => {
    setSignInBusy(true);
    setSignInError(null);
    try {
      const next = await signIn();
      const explicit = safeInternalPath(returnTo);
      clearReturnTo();
      let target: string;
      if (explicit) {
        target = explicit;
      } else if (protectedRoute && pathname !== "/sign-in") {
        target = pathname;
      } else {
        target = await postSignInTarget(next, client);
      }
      go(target);
    } catch (error) {
      setSignInError(errorMessage(error));
    } finally {
      setSignInBusy(false);
    }
  }, [signIn, returnTo, protectedRoute, pathname, clearReturnTo, go, client]);

  // Lands on Setup only if the person is still where they clicked: not on another
  // page, and not on another link opened on the same one.
  const onSignedInToSetup = useCallback(
    async (isLatest: () => boolean) => {
      await signIn();
      if (pathnameRef.current !== pathname || !isLatest()) {
        return;
      }
      clearReturnTo();
      go("/setup");
    },
    [signIn, clearReturnTo, go, pathname],
  );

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
    markUnauthorized(pathnameRef.current);
    setSignInError(null);
  }, [markUnauthorized]);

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

  const setupGate =
    !session &&
    setupRequired === true &&
    (routeKind === "home" || routeKind === "sign-in" || protectedRoute);

  const plainShell =
    routeKind === "create-organization" ||
    setupGate ||
    setupCallback ||
    (routeKind === "setup" && !setupRepoListed);

  const content = routeContent({
    route,
    pathname,
    props,
    client,
    webauthn,
    storage,
    session,
    sessionStatus,
    bootError,
    signInBusy,
    signInError,
    setupRequired,
    setupGate,
    setupCallback,
    onSignIn: () => void onSignIn(),
    onSignedInToSetup,
    onUnauthorized: handleUnauthorized,
    onRetrySession: retrySession,
    onSwitchKey: () => void onSwitchKey(),
    navigate: navigateFromPage,
    onInviteBusyChange,
    onRepoListedChange: setSetupRepoListed,
  });

  return (
    <AppShell
      session={session}
      onSignOut={session ? () => void onSignOut() : undefined}
      signOutBusy={signOutBusy}
      navigationLocked={inviteBusy}
      currentPath={canonicalPath}
      variant={plainShell ? "plain" : "full"}
    >
      <ProblemBanner message={signOutError} />
      {content}
    </AppShell>
  );
}
