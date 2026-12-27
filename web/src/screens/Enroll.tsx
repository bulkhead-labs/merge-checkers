import { useCallback, useEffect, useRef, useState } from "react";
import type {
  ApiClient,
  EnrollRedeemResponse,
  EnrollRegisterResponse,
  PersonSummary,
} from "../api/client";
import {
  classifyEnrollmentFragment,
  clearInviteToken,
  defaultStorage,
  finishGitHubLink,
  inspectEnrollInviteFlow,
  isSetupCodeInvite,
  loadStoredInviteToken,
  parseGitHubCallback,
  parseInviteTokenFromHash,
  parseSetupCodeFromHash,
  redeemEnrollInvite,
  registerWithPasskey,
  startGitHubLink,
  storeInviteToken,
  toFlowError,
  watchEnrollmentHash,
  type StorageLike,
} from "../auth/flows";
import type { WebAuthnClient } from "../auth/webauthn";
import { Button } from "../components/Button";
import { Callout } from "../components/Callout";
import { Card } from "../components/Card";
import { KeyType } from "../components/KeyType";
import { Link } from "../components/Link";
import { PageHeader } from "../components/PageHeader";
import { ProblemBanner } from "../components/ProblemBanner";
import { Stepper } from "../components/Stepper";
import { replaceUrlSilently } from "../routes";
import { TEST_IDS } from "../testids";
import { formatTimestamp } from "./Keys";

export type EnrollView =
  | { kind: "invalid"; message?: string }
  | { kind: "callback-loading" }
  | { kind: "github"; error?: string | null; busy?: boolean; busyLabel?: string }
  | {
      kind: "key";
      person: PersonSummary | null;
      redeem: EnrollRedeemResponse | null;
      redeemLoading?: boolean;
      redeemError?: string | null;
      error?: string | null;
      refused?: boolean;
      busy?: boolean;
    }
  | { kind: "success"; result: EnrollRegisterResponse };

export interface EnrollScreenProps {
  view: EnrollView;
  joinOrg?: string | null;
  onStartGitHub?: () => void;
  onCreateKey?: () => void;
  onRetryRedeem?: () => void;
}

/** True when the server refused a synced passkey at enrollment. */
export function isKeyTypeRefused(flowErr: { status?: number; message: string }): boolean {
  return flowErr.status === 403 && /synced passkey/i.test(flowErr.message);
}

export const KEY_TYPE_REFUSED_TITLE = "This key type isn't accepted";

export const ENROLL_LINK_UNAVAILABLE_MESSAGE =
  "This link has expired, was already used or isn't valid. Ask an admin for a new link.";
export const ENROLL_SIGNIN_FAILED_MESSAGE =
  "GitHub sign-in didn't finish. Open the invite link again. If it still fails, ask for a new one.";

const INVALID_MESSAGE = ENROLL_LINK_UNAVAILABLE_MESSAGE;

export function enrollFailureMessage(flowErr: { status?: number; message: string }): string {
  if (flowErr.status === 401) {
    return flowErr.message === ENROLL_SIGNIN_FAILED_MESSAGE
      ? ENROLL_SIGNIN_FAILED_MESSAGE
      : INVALID_MESSAGE;
  }
  return flowErr.message;
}

export function EnrollScreen({
  view,
  joinOrg,
  onStartGitHub,
  onCreateKey,
  onRetryRedeem,
}: EnrollScreenProps) {
  const title = joinOrg ? `Join ${joinOrg}` : "Enroll a key";
  if (view.kind === "invalid") {
    return (
      <section className="screen enroll-screen" aria-labelledby="enroll-title">
        <PageHeader id="enroll-title" title={title} />
        <Callout tone="bad" testId={TEST_IDS.enrollInvalid}>
          {view.message ?? INVALID_MESSAGE}
        </Callout>
      </section>
    );
  }
  if (view.kind === "callback-loading") {
    return (
      <section className="screen enroll-screen" aria-labelledby="enroll-title">
        <PageHeader id="enroll-title" title={title} />
        <Card className="enroll-card">
          <p className="status-text" role="status" data-testid={TEST_IDS.statusBanner}>
            Linking your GitHub account…
          </p>
        </Card>
      </section>
    );
  }
  if (view.kind === "github") {
    return (
      <section className="screen enroll-screen" aria-labelledby="enroll-title">
        <PageHeader
          id="enroll-title"
          title={title}
          description="Two steps: link your GitHub account, then create a passkey or hardware key for this gate."
        />
        <Card className="enroll-card">
          <Stepper
            steps={[
              { label: "Link your GitHub account.", state: "current" },
              { label: "Create your key.", state: "upcoming" },
            ]}
          />
          <ProblemBanner message={view.error} />
          <div className="enroll-actions">
            <Button
              type="button"
              variant="primary"
              data-testid={TEST_IDS.enrollGitHubButton}
              onClick={onStartGitHub}
              disabled={Boolean(view.busy)}
            >
              {view.busy ? (view.busyLabel ?? "Opening GitHub…") : "Continue with GitHub"}
            </Button>
          </div>
        </Card>
      </section>
    );
  }
  if (view.kind === "key") {
    const login = view.person?.github_login || view.person?.person_id || "";
    return (
      <section className="screen enroll-screen" aria-labelledby="enroll-title">
        <PageHeader id="enroll-title" title="Create your key" />
        <Card className="enroll-card">
          <Stepper
            steps={[
              { label: "Link your GitHub account.", state: "done" },
              { label: "Create your key.", state: "current" },
            ]}
          />
          {login ? (
            <p className="enroll-identity">
              GitHub account linked: <strong>{login}</strong>
            </p>
          ) : null}
          <p>Create a passkey or hardware key. It will be a discoverable credential with user verification required.</p>
          {view.refused ? (
            <Callout tone="bad" title={KEY_TYPE_REFUSED_TITLE}>
              {view.error}
            </Callout>
          ) : (
            <ProblemBanner message={view.error} />
          )}
          {view.redeem ? (
            <div className="enroll-actions">
              <Button
                type="button"
                variant="primary"
                data-testid={TEST_IDS.enrollCreateKeyButton}
                onClick={onCreateKey}
                disabled={Boolean(view.busy)}
              >
                {view.busy ? "Waiting for your authenticator…" : "Create key"}
              </Button>
            </div>
          ) : view.redeemLoading ? (
            <p className="status-text" role="status" data-testid={TEST_IDS.statusBanner}>
              Preparing key registration…
            </p>
          ) : (
            <div>
              <ProblemBanner message={view.redeemError} />
              {onRetryRedeem ? (
                <Button type="button" variant="secondary" onClick={onRetryRedeem}>
                  Try again
                </Button>
              ) : null}
            </div>
          )}
        </Card>
      </section>
    );
  }
  const result = view.result;
  const usableAfterMs = Date.parse(result.credential.usable_after);
  const enrolledAtMs = Date.parse(result.credential.enrolled_at);
  const delayed = !Number.isNaN(usableAfterMs) && !Number.isNaN(enrolledAtMs) && usableAfterMs > enrolledAtMs;
  return (
    <section className="screen enroll-screen" aria-labelledby="enroll-title">
      <PageHeader id="enroll-title" title="Key enrolled" />
      <Card tone="good" className="success-panel" testId={TEST_IDS.enrollSuccess}>
        <p>
          <strong>{result.person.github_login || result.person.person_id}</strong> now has a key for this gate.
        </p>
        <dl className="field-list">
          <div className="field-row">
            <dt>Person</dt>
            <dd>{result.person.person_id}</dd>
          </div>
          <div className="field-row">
            <dt>Credential ID</dt>
            <dd className="mono break-all">{result.credential.credential_id}</dd>
          </div>
          <div className="field-row">
            <dt>Key type</dt>
            <dd>
              <KeyType backupEligible={result.credential.backup_eligible} />
            </dd>
          </div>
          <div className="field-row">
            <dt>Algorithm</dt>
            <dd>{result.credential.algorithm}</dd>
          </div>
          <div className="field-row">
            <dt>AAGUID</dt>
            <dd className="mono break-all">{result.credential.aaguid}</dd>
          </div>
          <div className="field-row">
            <dt>Enrolled</dt>
            <dd>{formatTimestamp(result.credential.enrolled_at)}</dd>
          </div>
          <div className="field-row">
            <dt>Usable after</dt>
            <dd>{formatTimestamp(result.credential.usable_after)}</dd>
          </div>
        </dl>
        <p className="hint">
          {delayed
            ? "Later keys wait out the team's enrollment delay before they can release. This key can act after the usable-after time above."
            : "This key is usable immediately; it is not subject to an enrollment delay."}
        </p>
      </Card>
      <p>
        <Link to="/sign-in" data-testid={TEST_IDS.enrollSignInLink}>
          Sign in with your new key
        </Link>
      </p>
    </section>
  );
}

type PageStage =
  | { kind: "invalid"; message?: string }
  | { kind: "callback-loading" }
  | { kind: "github"; error?: string | null; busy?: boolean }
  | {
      kind: "key";
      person: PersonSummary | null;
      redeem: EnrollRedeemResponse | null;
      redeemLoading: boolean;
      redeemError: string | null;
      error: string | null;
      refused: boolean;
      busy: boolean;
    }
  | { kind: "success"; result: EnrollRegisterResponse };

interface PageState {
  token: string | null;
  stage: PageStage;
}

export interface EnrollPageProps {
  client: ApiClient;
  webauthn: WebAuthnClient;
  route: "enroll" | "enroll-callback" | "create-organization";
  storage?: StorageLike | null;
  hash?: string;
  search?: string;
  replaceUrl?: (path: string) => void;
  navigateExternal?: (url: string) => void;
}

export type EnrollFragmentPlan =
  | { kind: "none" }
  | { kind: "invalid" }
  | { kind: "token"; token: string };

/** What a later hashchange means on an existing enrollment page. */
export function enrollFragmentPlan(rawHash: string): EnrollFragmentPlan {
  const fragment = classifyEnrollmentFragment(rawHash);
  switch (fragment.kind) {
    case "none":
      return { kind: "none" };
    case "invite-token":
      return { kind: "token", token: fragment.token };
    default:
      return { kind: "invalid" };
  }
}

/** Ordinary invites keep their "Join ORG" heading through the GitHub redirect. */
export function shouldInspectJoinOrg(
  route: EnrollPageProps["route"],
  token: string | null,
): boolean {
  return route !== "create-organization" && token !== null && !isSetupCodeInvite(token);
}

function initialPageState(
  route: "enroll" | "enroll-callback" | "create-organization",
  hash: string,
  storage: StorageLike | null,
): PageState {
  if (route === "enroll" || route === "create-organization") {
    const hashToken =
      route === "create-organization" ? parseSetupCodeFromHash(hash) : parseInviteTokenFromHash(hash);
    if (hash !== "" && !hashToken) {
      return { token: null, stage: { kind: "invalid" } };
    }
    const token = hashToken ?? loadStoredInviteToken(storage);
    if (!token) {
      return { token: null, stage: { kind: "invalid" } };
    }
    return { token, stage: { kind: "github", error: null, busy: false } };
  }
  const token = loadStoredInviteToken(storage);
  if (!token) {
    return { token: null, stage: { kind: "invalid" } };
  }
  return { token, stage: { kind: "callback-loading" } };
}

export function EnrollPage({
  client,
  webauthn,
  route,
  storage: storageProp,
  hash: hashProp,
  search: searchProp,
  replaceUrl,
  navigateExternal,
}: EnrollPageProps) {
  const storage = storageProp === undefined ? defaultStorage() : storageProp;
  const hash = hashProp ?? (typeof window !== "undefined" ? window.location.hash : "");
  const search = searchProp ?? (typeof window !== "undefined" ? window.location.search : "");
  const replace = replaceUrl ?? replaceUrlSilently;
  const navigate = navigateExternal ?? ((url: string) => {
    if (typeof window !== "undefined") {
      window.location.assign(url);
    }
  });

  const [state, setState] = useState<PageState>(() => initialPageState(route, hash, storage));
  const [joinOrg, setJoinOrg] = useState<string | null>(null);
  const deps = { client, webauthn, storage };
  const cleanedHashRef = useRef(false);
  const callbackStartedRef = useRef(false);

  // Keep any enrollment fragment out of the address bar after reading it,
  // valid or not (N5).
  useEffect(() => {
    if ((route !== "enroll" && route !== "create-organization") || cleanedHashRef.current) {
      return;
    }
    if (!hash.startsWith("#code=") && !hash.startsWith("#token=")) {
      return;
    }
    if (route === "create-organization") {
      const code = parseSetupCodeFromHash(hash);
      if (code) {
        storeInviteToken(code, storage);
      }
      cleanedHashRef.current = true;
      replace("/create-organization");
      return;
    }
    const hashToken = parseInviteTokenFromHash(hash);
    if (hashToken) {
      storeInviteToken(hashToken, storage);
    }
    cleanedHashRef.current = true;
    replace("/enroll");
  }, [route, hash, storage, replace]);

  // Strip every enrollment fragment on later hash changes too (N5): pasting a
  // new invite link into a tab already on /enroll cleans the address bar and
  // starts the new invite (or shows the invalid-link state).
  useEffect(() => {
    if (route !== "enroll") {
      return;
    }
    return watchEnrollmentHash((nextHash) => {
      const plan = enrollFragmentPlan(nextHash);
      if (plan.kind === "none") {
        return;
      }
      replace("/enroll");
      setJoinOrg(null);
      if (plan.kind === "token") {
        storeInviteToken(plan.token, storage);
        setState({ token: plan.token, stage: { kind: "github", error: null, busy: false } });
        return;
      }
      clearInviteToken(storage);
      setState({ token: null, stage: { kind: "invalid" } });
    });
  }, [route, replace, storage]);

  // Ordinary invites say "Join <org>" on the Enroll screen, including after
  // the GitHub redirect back to the callback route. Best effort: a failed
  // inspect never blocks the existing enrollment flow.
  useEffect(() => {
    if (!shouldInspectJoinOrg(route, state.token)) {
      return;
    }
    const currentToken = state.token;
    if (!currentToken) {
      return;
    }
    let cancelled = false;
    void inspectEnrollInviteFlow(currentToken, { client }).then(
      (inspection) => {
        if (!cancelled && inspection.kind === "join") {
          setJoinOrg(inspection.org);
        }
      },
      () => undefined,
    );
    return () => {
      cancelled = true;
    };
  }, [route, state.token, client]);

  const runRedeem = useCallback(
    async (currentToken: string, person: PersonSummary | null) => {
      setState((prev) => ({
        token: currentToken,
        stage: {
          kind: "key",
          person,
          redeem: null,
          redeemLoading: true,
          redeemError: null,
          error: null,
          refused: false,
          busy: false,
        },
      }));
      try {
        const redeem = await redeemEnrollInvite(currentToken, deps);
        setState((prev) => {
          if (prev.stage.kind !== "key") {
            return prev;
          }
          return {
            ...prev,
            stage: { ...prev.stage, redeem, redeemLoading: false, redeemError: null },
          };
        });
      } catch (error) {
        const flowErr = toFlowError(error, "Could not open the enrollment invite.", currentToken);
        if (flowErr.status === 401) {
          const message = enrollFailureMessage(flowErr);
          if (message === ENROLL_SIGNIN_FAILED_MESSAGE) {
            setState({
              token: currentToken,
              stage: { kind: "github", error: ENROLL_SIGNIN_FAILED_MESSAGE, busy: false },
            });
            return;
          }
          clearInviteToken(storage);
          setState({ token: null, stage: { kind: "invalid", message } });
          return;
        }
        setState((prev) => {
          if (prev.stage.kind !== "key") {
            return prev;
          }
          return {
            ...prev,
            stage: {
              ...prev.stage,
              redeem: null,
              redeemLoading: false,
              redeemError: flowErr.message,
            },
          };
        });
      }
    },
    [client, webauthn, storage],
  );

  // Complete the GitHub OAuth callback once.
  useEffect(() => {
    if (route !== "enroll-callback" || callbackStartedRef.current) {
      return;
    }
    const currentToken = state.token;
    if (!currentToken) {
      callbackStartedRef.current = true;
      setState({ token: null, stage: { kind: "invalid" } });
      return;
    }
    const callback = parseGitHubCallback(search);
    if (!callback) {
      callbackStartedRef.current = true;
      setState({
        token: currentToken,
        stage: { kind: "github", error: ENROLL_SIGNIN_FAILED_MESSAGE, busy: false },
      });
      return;
    }
    callbackStartedRef.current = true;
    const requestDeps = { client, webauthn, storage };
    void (async () => {
      try {
        const resp = await finishGitHubLink(currentToken, callback.code, callback.state, requestDeps);
        replace("/enroll");
        await runRedeem(currentToken, {
          person_id: resp.person.person_id,
          github_login: resp.person.github_login,
        });
      } catch (error) {
        const flowErr = toFlowError(error, "GitHub linking did not complete.", currentToken);
        if (flowErr.status === 401) {
          clearInviteToken(storage);
          setState({ token: null, stage: { kind: "invalid", message: enrollFailureMessage(flowErr) } });
          return;
        }
        setState({
          token: currentToken,
          stage: {
            kind: "github",
            error: enrollFailureMessage(flowErr),
            busy: false,
          },
        });
      }
    })();
  }, [route, search, state.token, client, webauthn, storage, replace, runRedeem]);

  const onStartGitHub = async () => {
    const currentToken = state.token;
    if (!currentToken) {
      return;
    }
    setState((prev) =>
      prev.stage.kind === "github"
        ? { ...prev, stage: { ...prev.stage, busy: true, error: null } }
        : prev,
    );
    try {
      await startGitHubLink(currentToken, { ...deps, navigate });
    } catch (error) {
      const flowErr = toFlowError(error, "Could not start GitHub linking.", currentToken);
      if (flowErr.status === 401) {
        clearInviteToken(storage);
        setState({ token: null, stage: { kind: "invalid", message: enrollFailureMessage(flowErr) } });
        return;
      }
      setState({
        token: currentToken,
        stage: {
          kind: "github",
          error: enrollFailureMessage(flowErr),
          busy: false,
        },
      });
    }
  };

  const onRetryRedeem = () => {
    if (state.token && state.stage.kind === "key") {
      void runRedeem(state.token, state.stage.person);
    }
  };

  const onCreateKey = async () => {
    const currentToken = state.token;
    if (!currentToken || state.stage.kind !== "key" || !state.stage.redeem || state.stage.busy) {
      return;
    }
    const redeem = state.stage.redeem;
    setState((prev) =>
      prev.stage.kind === "key"
        ? { ...prev, stage: { ...prev.stage, busy: true, error: null } }
        : prev,
    );
    try {
      const result = await registerWithPasskey(currentToken, redeem, deps);
      clearInviteToken(storage);
      setState({ token: null, stage: { kind: "success", result } });
    } catch (error) {
      const flowErr = toFlowError(error, "Could not create the key.", currentToken);
      let nextRedeem: EnrollRedeemResponse | null = null;
      try {
        nextRedeem = await redeemEnrollInvite(currentToken, deps);
      } catch (redeemErr) {
        const redeemFlow = toFlowError(redeemErr, "Could not open the enrollment invite.", currentToken);
        if (redeemFlow.status === 401) {
          const message = enrollFailureMessage(redeemFlow);
          if (message === ENROLL_SIGNIN_FAILED_MESSAGE) {
            setState({
              token: currentToken,
              stage: { kind: "github", error: ENROLL_SIGNIN_FAILED_MESSAGE, busy: false },
            });
            return;
          }
          clearInviteToken(storage);
          setState({ token: null, stage: { kind: "invalid", message } });
          return;
        }
      }
      setState((prev) => {
        if (prev.stage.kind !== "key") {
          return prev;
        }
        return {
          ...prev,
          stage: {
            ...prev.stage,
            busy: false,
            error: flowErr.message,
            refused: isKeyTypeRefused(flowErr),
            redeem: nextRedeem ?? prev.stage.redeem ?? redeem,
            redeemLoading: false,
          },
        };
      });
    }
  };

  return (
    <EnrollScreen
      view={state.stage}
      joinOrg={joinOrg}
      onStartGitHub={() => void onStartGitHub()}
      onCreateKey={() => void onCreateKey()}
      onRetryRedeem={onRetryRedeem}
    />
  );
}
