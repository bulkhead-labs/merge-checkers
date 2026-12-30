import { useCallback, useEffect, useRef, useState } from "react";
import type { FormEvent, ReactNode } from "react";
import type {
  ApiClient,
  EnrollRedeemResponse,
  EnrollRegisterResponse,
  PersonSummary,
} from "../api/client";
import { useAttempts, type Attempt } from "../auth/attempt";
import {
  classifyEnrollmentFragment,
  clearEnrollmentState,
  clearGitHubDone,
  currentEnrollmentHash,
  defaultStorage,
  ENROLL_LOST_MESSAGE,
  errorMessage,
  finishGitHubLink,
  forgetInviteToken,
  inspectEnrollInviteFlow,
  isGitHubStartBlocked,
  isSetupCodeInvite,
  loadGitHubDone,
  loadStoredInviteToken,
  parseGitHubCallback,
  redeemEnrollInvite,
  registerWithPasskey,
  signInWithPasskey,
  startGitHubLink,
  storeGitHubDone,
  storeInviteToken,
  toFlowError,
  watchEnrollmentHash,
  type StorageLike,
} from "../auth/flows";
import type { WebAuthnClient } from "../auth/webauthn";
import { Button } from "../components/Button";
import { Callout } from "../components/Callout";
import { Card } from "../components/Card";
import { FieldList } from "../components/FieldList";
import { KeyType } from "../components/KeyType";
import { Link } from "../components/Link";
import { PageHeader } from "../components/PageHeader";
import { ProblemBanner } from "../components/ProblemBanner";
import { Stepper } from "../components/Stepper";
import { TechnicalDetails } from "../components/TechnicalDetails";
import { normalizeSetupCode } from "../lib/base64url";
import {
  currentPathname,
  currentSearch,
  navigate as internalNavigate,
  navigateExternalUrl,
  replaceUrlSilently,
} from "../routes";
import { setupSteps } from "../setup/steps";
import { screenTestId, TEST_IDS } from "../testids";
import {
  ENROLL_SIGNIN_FAILED_MESSAGE,
  KEY_TYPE_REFUSED_TITLE,
  isKeyTypeRefused,
} from "./Enroll";
import { formatTimestamp } from "./Keys";

export const CREATE_ORG_COPY = {
  malformedCode: "A setup code has 20 letters and numbers, like XXXX-XXXX-XXXX-XXXX-XXXX.",
  malformedLink:
    "This setup link is incomplete. Enter the code from the server, or run the command again.",
  invalidCode:
    "That code isn't valid. It may have expired or been used already. Run mc init keys on the server again to get a new one.",
  wrongAccount:
    "This setup code was made for a different GitHub account. Switch accounts on GitHub and try again, or run the server command again with the right login.",
  githubDown: "GitHub didn't answer. Try again.",
  signInFailed: "GitHub sign-in didn't finish. Try again.",
  signingCancelled: "Nothing was signed. Try again when you're ready.",
  alreadySetUp: "This gate is already set up.",
  checkFailed: "Couldn't check this code. Try again.",
} as const;

export type CreateOrgStage =
  | { kind: "claimed" }
  | { kind: "code"; error: string | null; busy: boolean }
  | { kind: "confirm"; error: string | null; busy: boolean }
  | { kind: "callback-loading" }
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
  | {
      kind: "success";
      result: EnrollRegisterResponse;
      error: string | null;
      signingBusy: boolean;
    };

export type CreateOrgBootPlan =
  | { kind: "claimed" }
  | { kind: "code" }
  | { kind: "inspect"; token: string }
  | { kind: "redeem"; token: string };

/**
 * Initial Create organization state from storage and setup status. A claimed
 * gate always shows "This gate is already set up."; an ordinary 43-character
 * invite stored in the tab is left alone (neither inspected nor cleared).
 */
export function createOrgBootPlan(
  stored: string | null,
  gateClaimed: boolean,
  githubDone: boolean,
): CreateOrgBootPlan {
  if (gateClaimed) {
    return { kind: "claimed" };
  }
  if (stored && isSetupCodeInvite(stored)) {
    return githubDone ? { kind: "redeem", token: stored } : { kind: "inspect", token: stored };
  }
  return { kind: "code" };
}

/** An invalid setup code on a claimed gate shows the already-set-up state. */
export function invalidSetupStage(gateClaimed: boolean, message: string): CreateOrgStage {
  if (gateClaimed) {
    return { kind: "claimed" };
  }
  return { kind: "code", error: message, busy: false };
}

/**
 * Only a stale setup code is cleared when a claimed gate is opened; an
 * ordinary 43-character invite stored in the tab is left alone.
 */
export function clearsStaleSetupCode(stored: string | null, gateClaimed: boolean): boolean {
  return gateClaimed && stored !== null && isSetupCodeInvite(stored);
}

export interface CreateOrganizationPageProps {
  client: ApiClient;
  webauthn: WebAuthnClient;
  storage?: StorageLike | null;
  hash?: string;
  search?: string;
  pathname?: string;
  /** True only when the server said the gate is claimed; unknown is false. */
  gateClaimed?: boolean;
  /** True when mounted for the GitHub OAuth callback route. */
  callbackMode?: boolean;
  replaceUrl?: (path: string) => void;
  navigateExternal?: (url: string) => void;
  navigate?: (path: string) => void;
  /**
   * Signs in with the new key and lands on /setup, unless isLatest says another
   * link was opened meanwhile.
   */
  onSignedIn?: (isLatest: () => boolean) => Promise<void>;
}

function cancellationMessage(error: unknown): string | null {
  const text = errorMessage(error);
  return /cancel|abort|no passkey/i.test(text) ? CREATE_ORG_COPY.signingCancelled : null;
}

export function CreateOrganizationPage({
  client,
  webauthn,
  storage: storageProp,
  hash: hashProp,
  search: searchProp,
  pathname: pathnameProp,
  gateClaimed = false,
  callbackMode = false,
  replaceUrl,
  navigateExternal,
  navigate: navigateProp,
  onSignedIn,
}: CreateOrganizationPageProps) {
  const storage = storageProp === undefined ? defaultStorage() : storageProp;
  const hash = hashProp ?? currentEnrollmentHash();
  const search = searchProp ?? currentSearch();
  const pathname = pathnameProp ?? currentPathname();
  const replace = replaceUrl ?? replaceUrlSilently;
  const goExternal = navigateExternal ?? navigateExternalUrl;
  const go = navigateProp ?? internalNavigate;

  const [stage, setStage] = useState<CreateOrgStage>(() =>
    gateClaimed ? { kind: "claimed" } : { kind: "code", error: null, busy: false },
  );
  const [codeInput, setCodeInput] = useState("");
  const [token, setToken] = useState<string | null>(null);
  const [org, setOrg] = useState<string | null>(null);
  const [inviteKind, setInviteKind] = useState<"create_organization" | "join">(
    "create_organization",
  );
  const tokenRef = useRef<string | null>(null);
  tokenRef.current = token;
  const gateClaimedRef = useRef(gateClaimed);
  gateClaimedRef.current = gateClaimed;
  const startedRef = useRef(false);
  const attempts = useAttempts();
  const deps = { client, webauthn, storage };

  const showCodeError = useCallback((message: string) => {
    setToken(null);
    setOrg(null);
    setStage(invalidSetupStage(gateClaimedRef.current, message));
  }, []);

  /** The server refused this code, so it is no longer worth keeping. */
  const rejectCode = useCallback(
    (code: string) => {
      forgetInviteToken(code, storage);
      showCodeError(CREATE_ORG_COPY.invalidCode);
    },
    [showCodeError, storage],
  );

  const runRedeem = useCallback(
    async (currentToken: string, person: PersonSummary | null, attempt: Attempt) => {
      setStage({
        kind: "key",
        person,
        redeem: null,
        redeemLoading: true,
        redeemError: null,
        error: null,
        refused: false,
        busy: false,
      });
      try {
        const redeem = await redeemEnrollInvite(currentToken, deps);
        if (!attempt.isCurrent()) {
          return;
        }
        setStage((prev) =>
          prev.kind === "key"
            ? {
                ...prev,
                person: redeem.person,
                redeem,
                redeemLoading: false,
                redeemError: null,
              }
            : prev,
        );
      } catch (error) {
        if (!attempt.isCurrent()) {
          return;
        }
        const flowErr = toFlowError(error, "Could not open enrollment.", currentToken);
        if (flowErr.status === 401) {
          // Proof cookie missing or expired (for example after a reload):
          // fall back to the GitHub step on the same code.
          clearGitHubDone(storage);
          setStage({ kind: "callback-loading" });
          try {
            const inspection = await inspectEnrollInviteFlow(currentToken, { client });
            if (!attempt.isCurrent()) {
              return;
            }
            setOrg(inspection.org);
            setInviteKind(inspection.kind);
            setStage({ kind: "confirm", error: null, busy: false });
          } catch (inspectError) {
            if (!attempt.isCurrent()) {
              return;
            }
            const inspectFlow = toFlowError(
              inspectError,
              "Could not check this code.",
              currentToken,
            );
            if (inspectFlow.status === 401) {
              rejectCode(currentToken);
              return;
            }
            setStage({ kind: "code", error: CREATE_ORG_COPY.checkFailed, busy: false });
          }
          return;
        }
        setStage((prev) =>
          prev.kind === "key"
            ? {
                ...prev,
                redeem: null,
                redeemLoading: false,
                redeemError: flowErr.message,
              }
            : prev,
        );
      }
    },
    [client, rejectCode, storage, webauthn],
  );

  const inspectCode = useCallback(
    async (rawCode: string, options: { typed?: boolean; error?: string | null } = {}) => {
      const attempt = attempts.begin();
      const normalized = normalizeSetupCode(rawCode);
      if (!normalized) {
        if (options.typed) {
          setStage({ kind: "code", error: CREATE_ORG_COPY.malformedCode, busy: false });
        } else {
          showCodeError(CREATE_ORG_COPY.malformedLink);
        }
        return;
      }
      const keepCode = () => {
        clearGitHubDone(storage);
        storeInviteToken(normalized, storage);
      };
      // Another invite already in the slot may still be valid: replace it only
      // once the server has accepted this code.
      const stored = loadStoredInviteToken(storage);
      if (stored === null || stored === normalized) {
        keepCode();
      }
      setToken(normalized);
      setStage({ kind: "code", error: null, busy: true });
      try {
        const inspection = await inspectEnrollInviteFlow(normalized, { client });
        if (!attempt.isCurrent()) {
          return;
        }
        keepCode();
        setOrg(inspection.org);
        setInviteKind(inspection.kind);
        setStage({ kind: "confirm", error: options.error ?? null, busy: false });
      } catch (error) {
        if (!attempt.isCurrent()) {
          return;
        }
        const flowErr = toFlowError(error, "Could not check this code.", normalized);
        // Setup codes stop working once a gate is claimed.
        if (flowErr.status === 401 || gateClaimedRef.current) {
          rejectCode(normalized);
          return;
        }
        setStage({ kind: "code", error: CREATE_ORG_COPY.checkFailed, busy: false });
      }
    },
    [attempts, client, rejectCode, showCodeError, storage],
  );

  const restoreConfirm = useCallback(
    async (currentToken: string, error: string | null, attempt: Attempt) => {
      try {
        const inspection = await inspectEnrollInviteFlow(currentToken, { client });
        if (!attempt.isCurrent()) {
          return;
        }
        setOrg(inspection.org);
        setInviteKind(inspection.kind);
        setStage({ kind: "confirm", error, busy: false });
      } catch (inspectError) {
        if (!attempt.isCurrent()) {
          return;
        }
        const inspectFlow = toFlowError(inspectError, "Could not check this code.", currentToken);
        if (inspectFlow.status === 401) {
          rejectCode(currentToken);
          return;
        }
        setStage({ kind: "confirm", error, busy: false });
      }
    },
    [client, rejectCode],
  );

  const runCallback = useCallback(
    async (currentToken: string, cb: { code: string; state: string }, attempt: Attempt) => {
      try {
        const resp = await finishGitHubLink(currentToken, cb.code, cb.state, { ...deps, attempt });
        if (!attempt.isCurrent()) {
          return;
        }
        storeGitHubDone(storage);
        await runRedeem(
          currentToken,
          { person_id: resp.person.person_id, github_login: resp.person.github_login },
          attempt,
        );
      } catch (error) {
        if (!attempt.isCurrent()) {
          return;
        }
        const flowErr = toFlowError(error, "GitHub linking did not complete.", currentToken);
        clearGitHubDone(storage);
        if (flowErr.status === 401) {
          if (flowErr.message === ENROLL_SIGNIN_FAILED_MESSAGE) {
            await restoreConfirm(currentToken, CREATE_ORG_COPY.signInFailed, attempt);
            return;
          }
          rejectCode(currentToken);
          return;
        }
        if (flowErr.status === 403) {
          const message = /GitHub account/i.test(flowErr.message)
            ? CREATE_ORG_COPY.wrongAccount
            : flowErr.message;
          await restoreConfirm(currentToken, message, attempt);
          return;
        }
        if (flowErr.status === undefined || flowErr.status === 0 || flowErr.status >= 500) {
          await restoreConfirm(currentToken, CREATE_ORG_COPY.githubDown, attempt);
          return;
        }
        await restoreConfirm(currentToken, flowErr.message, attempt);
      }
    },
    [rejectCode, restoreConfirm, runRedeem, storage, webauthn],
  );

  const handleFragment = useCallback(
    (rawHash: string): boolean => {
      const fragment = classifyEnrollmentFragment(rawHash);
      if (fragment.kind === "none") {
        return false;
      }
      replace(pathname);
      if (fragment.kind === "invalid" || fragment.kind === "invite-token") {
        // Says nothing about an invite already stored in this tab: keep it.
        attempts.begin();
        showCodeError(CREATE_ORG_COPY.malformedLink);
        return true;
      }
      void inspectCode(fragment.code, { typed: false });
      return true;
    },
    [attempts, inspectCode, pathname, replace, showCodeError],
  );

  // Initial load: fragment code, GitHub callback, stored code/state, or typed entry.
  useEffect(() => {
    if (startedRef.current) {
      return;
    }
    startedRef.current = true;
    if (handleFragment(hash)) {
      return;
    }
    const stored = loadStoredInviteToken(storage);
    if (callbackMode) {
      const cb = parseGitHubCallback(search);
      replace("/create-organization");
      if (!stored || !isSetupCodeInvite(stored)) {
        if (!stored) {
          setStage({
            kind: "code",
            error: ENROLL_LOST_MESSAGE,
            busy: false,
          });
          return;
        }
      }
      if (!cb) {
        setToken(stored);
        void restoreConfirm(stored, CREATE_ORG_COPY.signInFailed, attempts.current());
        return;
      }
      setToken(stored);
      setStage({ kind: "callback-loading" });
      void runCallback(stored, cb, attempts.current());
      return;
    }
    const plan = createOrgBootPlan(stored, gateClaimed, loadGitHubDone(storage));
    if (plan.kind === "redeem") {
      setToken(plan.token);
      setStage({ kind: "callback-loading" });
      void runRedeem(plan.token, null, attempts.current());
      return;
    }
    if (plan.kind === "inspect") {
      setToken(plan.token);
      void inspectCode(plan.token, { typed: false });
      return;
    }
    if (plan.kind === "claimed") {
      if (clearsStaleSetupCode(stored, gateClaimed)) {
        clearEnrollmentState(storage);
      }
      setStage({ kind: "claimed" });
      return;
    }
    setStage({ kind: "code", error: null, busy: false });
  }, [
    attempts,
    callbackMode,
    gateClaimed,
    handleFragment,
    hash,
    inspectCode,
    replace,
    restoreConfirm,
    runCallback,
    runRedeem,
    search,
    storage,
  ]);

  // Strip every enrollment fragment on later hash changes too (N5).
  useEffect(() => {
    return watchEnrollmentHash((nextHash) => {
      handleFragment(nextHash);
    });
  }, [handleFragment]);

  // A claimed gate with no code in progress shows "This gate is already set
  // up." even if the setup status arrived after mount, including after a
  // used/invalid code error.
  useEffect(() => {
    if (!gateClaimed) {
      return;
    }
    if (tokenRef.current) {
      return;
    }
    setStage((prev) => {
      if (prev.kind !== "code" || prev.busy) {
        return prev;
      }
      return { kind: "claimed" };
    });
  }, [gateClaimed]);

  const onCodeSubmit = (event: FormEvent) => {
    event.preventDefault();
    if (stage.kind !== "code" || stage.busy) {
      return;
    }
    const raw = codeInput;
    setCodeInput("");
    if (!normalizeSetupCode(raw)) {
      setStage(invalidSetupStage(gateClaimedRef.current, CREATE_ORG_COPY.malformedCode));
      return;
    }
    setToken(null);
    void inspectCode(raw, { typed: true });
  };

  const onStartGitHub = async () => {
    const currentToken = tokenRef.current;
    if (!currentToken || stage.kind !== "confirm" || stage.busy) {
      return;
    }
    const attempt = attempts.current();
    setStage({ ...stage, busy: true, error: null });
    try {
      await startGitHubLink(currentToken, { ...deps, navigate: goExternal, attempt });
    } catch (error) {
      if (!attempt.isCurrent()) {
        return;
      }
      const flowErr = toFlowError(error, "Could not start GitHub linking.", currentToken);
      if (flowErr.status === 401) {
        rejectCode(currentToken);
        return;
      }
      const message = isGitHubStartBlocked(flowErr)
        ? flowErr.message
        : flowErr.status === undefined || flowErr.status === 0 || flowErr.status >= 500
          ? CREATE_ORG_COPY.githubDown
          : flowErr.message;
      setStage((prev) =>
        prev.kind === "confirm" ? { ...prev, busy: false, error: message } : prev,
      );
    }
  };

  const onRetryRedeem = () => {
    const currentToken = tokenRef.current;
    if (currentToken && stage.kind === "key") {
      void runRedeem(currentToken, stage.person, attempts.current());
    }
  };

  const onCreateKey = async () => {
    const currentToken = tokenRef.current;
    if (!currentToken || stage.kind !== "key" || !stage.redeem || stage.busy) {
      return;
    }
    const redeem = stage.redeem;
    const attempt = attempts.current();
    setStage((prev) =>
      prev.kind === "key" ? { ...prev, busy: true, error: null, refused: false } : prev,
    );
    try {
      const result = await registerWithPasskey(currentToken, redeem, deps);
      // Used up either way, and this drops no other code.
      forgetInviteToken(currentToken, storage);
      if (!attempt.isCurrent()) {
        if (tokenRef.current !== currentToken) {
          return;
        }
        // The same link was opened again meanwhile: it is the one that finished.
        attempts.begin();
      }
      setToken(null);
      setStage({ kind: "success", result, error: null, signingBusy: false });
    } catch (error) {
      if (!attempt.isCurrent()) {
        return;
      }
      const flowErr = toFlowError(error, "Could not create the key.", currentToken);
      let nextRedeem: EnrollRedeemResponse | null = null;
      try {
        nextRedeem = await redeemEnrollInvite(currentToken, deps);
      } catch (redeemErr) {
        if (!attempt.isCurrent()) {
          return;
        }
        const redeemFlow = toFlowError(redeemErr, "Could not open enrollment.", currentToken);
        if (redeemFlow.status === 401) {
          clearGitHubDone(storage);
          await restoreConfirm(currentToken, CREATE_ORG_COPY.signInFailed, attempt);
          return;
        }
      }
      if (!attempt.isCurrent()) {
        return;
      }
      setStage((prev) =>
        prev.kind === "key"
          ? {
              ...prev,
              busy: false,
              error: flowErr.message,
              refused: isKeyTypeRefused(flowErr),
              redeem: nextRedeem ?? prev.redeem ?? redeem,
              redeemLoading: false,
            }
          : prev,
      );
    }
  };

  const onContinueToSetup = async () => {
    if (stage.kind !== "success" || stage.signingBusy) {
      return;
    }
    // Signing in can itself replace this page, so only another link stops it here;
    // leaving for another page is checked where the page changes.
    const attempt = attempts.current();
    setStage({ ...stage, signingBusy: true, error: null });
    try {
      if (onSignedIn) {
        await onSignedIn(attempt.isLatest);
      } else {
        await signInWithPasskey(deps);
        if (attempt.isLatest()) {
          go("/setup");
        }
      }
    } catch (error) {
      if (!attempt.isCurrent()) {
        return;
      }
      const message = cancellationMessage(error) ?? errorMessage(error);
      setStage((prev) =>
        prev.kind === "success" ? { ...prev, signingBusy: false, error: message } : prev,
      );
    }
  };

  const steps = setupSteps({ signedIn: false, hasRepo: false, checkDone: false });
  const stepsBlock = (
    <div data-testid={TEST_IDS.setupSteps}>
      <Stepper steps={steps} />
    </div>
  );
  const shell = (content: ReactNode) => (
    <section
      className="screen create-org-screen"
      data-testid={screenTestId(TEST_IDS.createOrg, stage.kind !== "callback-loading")}
      aria-labelledby="create-org-title"
    >
      <PageHeader
        id="create-org-title"
        title="Create your organization"
        description="Set up this gate for your GitHub organization."
      />
      {stepsBlock}
      {content}
    </section>
  );

  if (stage.kind === "claimed") {
    return shell(
      <Card>
        <p>
          <strong>{CREATE_ORG_COPY.alreadySetUp}</strong>
        </p>
        <p>
          <Link to="/sign-in" data-testid={TEST_IDS.createOrgSignInButton}>
            Sign in
          </Link>
        </p>
      </Card>,
    );
  }

  if (stage.kind === "code") {
    return shell(
      <Card>
        <ProblemBanner message={stage.error} testId={TEST_IDS.createOrgError} />
        <form onSubmit={onCodeSubmit} noValidate>
          <div className="form-field">
            <label htmlFor="create-org-code" className="field-label">
              Setup code
            </label>
            <input
              id="create-org-code"
              type="text"
              autoComplete="off"
              autoCapitalize="characters"
              spellCheck={false}
              placeholder="XXXX-XXXX-XXXX-XXXX-XXXX"
              data-testid={TEST_IDS.createOrgCodeInput}
              value={codeInput}
              onChange={(event) => setCodeInput(event.target.value)}
              disabled={stage.busy}
            />
          </div>
          <div className="form-actions">
            <Button
              type="submit"
              variant="primary"
              data-testid={TEST_IDS.createOrgCodeSubmit}
              disabled={stage.busy}
            >
              {stage.busy ? "Checking code…" : "Continue"}
            </Button>
          </div>
        </form>
        <p className="hint">
          The setup code is printed by the server command. It works once, for 15 minutes.
        </p>
      </Card>,
    );
  }

  if (stage.kind === "confirm") {
    return shell(
      <Card testId={TEST_IDS.createOrgConfirm}>
        <ProblemBanner message={stage.error} testId={TEST_IDS.createOrgError} />
        <p>
          {inviteKind === "join" ? (
            <>
              Join <strong>{org ?? ""}</strong> on GitHub.
            </>
          ) : (
            <>
              This gate will protect <strong>{org ?? ""}</strong> on GitHub.
            </>
          )}
        </p>
        <p className="hint">
          Sign in with the GitHub account named in the server command. Nothing is shared with GitHub
          beyond signing you in.
        </p>
        <div className="enroll-actions">
          <Button
            type="button"
            variant="primary"
            data-testid={TEST_IDS.enrollGitHubButton}
            onClick={() => void onStartGitHub()}
            disabled={stage.busy}
          >
            {stage.busy ? "Opening GitHub…" : "Continue with GitHub"}
          </Button>
        </div>
      </Card>,
    );
  }

  if (stage.kind === "callback-loading") {
    return shell(
      <Card>
        <p className="status-text" role="status" data-testid={TEST_IDS.createOrgLoading}>
          Linking your GitHub account…
        </p>
      </Card>,
    );
  }

  if (stage.kind === "key") {
    const login = stage.person?.github_login || stage.person?.person_id || "";
    return shell(
      <Card>
        {login ? (
          <p className="enroll-identity">
            GitHub account linked: <strong>{login}</strong>
          </p>
        ) : null}
        <p>
          Create the first key for this gate. It will be a discoverable credential with user
          verification required.
        </p>
        {stage.refused ? (
          <Callout tone="bad" title={KEY_TYPE_REFUSED_TITLE}>
            {stage.error}
          </Callout>
        ) : (
          <ProblemBanner message={stage.error} testId={TEST_IDS.createOrgError} />
        )}
        {stage.redeem ? (
          <div className="enroll-actions">
            <Button
              type="button"
              variant="primary"
              data-testid={TEST_IDS.enrollCreateKeyButton}
              onClick={() => void onCreateKey()}
              disabled={Boolean(stage.busy)}
            >
              {stage.busy ? "Waiting for your authenticator…" : "Create key"}
            </Button>
          </div>
        ) : stage.redeemLoading ? (
          <p className="status-text" role="status" data-testid={TEST_IDS.statusBanner}>
            Preparing key registration…
          </p>
        ) : (
          <div>
            <ProblemBanner message={stage.redeemError} />
            <Button type="button" variant="secondary" onClick={onRetryRedeem}>
              Try again
            </Button>
          </div>
        )}
      </Card>,
    );
  }

  const result = stage.result;
  return shell(
    <>
      <Card tone="good" className="success-panel" testId={TEST_IDS.enrollSuccess}>
        <p>
          <strong>{result.person.github_login || result.person.person_id}</strong> now has a key for
          this gate.
        </p>
        <dl className="field-list">
          <div className="field-row">
            <dt>Key type</dt>
            <dd>
              <KeyType backupEligible={result.credential.backup_eligible} />
            </dd>
          </div>
          <div className="field-row">
            <dt>Enrolled</dt>
            <dd>{formatTimestamp(result.credential.enrolled_at)}</dd>
          </div>
        </dl>
        <TechnicalDetails>
          <FieldList
            fields={[
              { label: "Person ID", value: result.person.person_id, mono: true },
              { label: "Credential ID", value: result.credential.credential_id, mono: true },
            ]}
          />
        </TechnicalDetails>
      </Card>
      <ProblemBanner message={stage.error} testId={TEST_IDS.createOrgError} />
      <div className="enroll-actions">
        <Button
          type="button"
          variant="primary"
          data-testid={TEST_IDS.enrollSignInLink}
          onClick={() => void onContinueToSetup()}
          disabled={stage.signingBusy}
        >
          {stage.signingBusy ? "Waiting for your key…" : "Continue to setup"}
        </Button>
      </div>
    </>,
  );
}
