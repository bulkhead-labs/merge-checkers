import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode, type Ref } from "react";
import {
  ApiClient,
  type CredentialSummary,
  type PersonEntry,
  type PolicyView,
  type Session,
} from "../api/client";
import {
  errorMessage,
  FlowError,
  keyRevokeStartPath,
  loadPeople,
  loadPolicy,
  requestKeyRevokeFlow,
} from "../auth/flows";
import type { WebAuthnClient } from "../auth/webauthn";
import { AddKeyDialog } from "../components/AddKeyDialog";
import { AddKeyStatus } from "../components/AddKeyStatus";
import { Button } from "../components/Button";
import { backupKind, keyLabel } from "../components/KeyType";
import { KeyTechnicalDetails } from "../components/KeyTechnicalDetails";
import { ProblemBanner } from "../components/ProblemBanner";
import { RevokeKeyDialog, type RevokeQuestion } from "../components/RevokeKeyDialog";
import { StatusBadge } from "../components/StatusBadge";
import { newKeyWaitText } from "../lib/addkey";
import { formatTimestamp, keyIsRefused, keyState, lastKeyWarning } from "../lib/keystate";
import { useAddKey } from "../lib/useAddKey";
import { useKeyList } from "../lib/useKeyList";
import { LIVE_REQUEST_TIMEOUT_MS } from "../lib/useEvents";
import { isAdminSession } from "../setup/steps";
import { screenTestId, TEST_IDS } from "../testids";

export type KeyRevokeFailure =
  | "unauthorized"
  | "refused"
  | "not-found"
  | "invalid-state"
  | "error";

export function classifyKeyRevokeFailure(error: unknown): KeyRevokeFailure {
  if (error instanceof FlowError) {
    if (error.status === 401) {
      return "unauthorized";
    }
    if (error.status === 403) {
      return "refused";
    }
    if (error.status === 404) {
      return "not-found";
    }
    if (error.status === 409) {
      return "invalid-state";
    }
  }
  return "error";
}

export { backupKind, formatTimestamp };

export interface KeysScreenProps {
  items: CredentialSummary[] | null;
  loading: boolean;
  /** The last failed read of the keys, until one succeeds. The page then says nothing about what a key can do now. */
  error: string | null;
  actionError?: string | null;
  now?: number;
  revokeBusyId?: string | null;
  onRefresh?: () => void;
  onRevoke?: (credentialId: string) => void;
  /** The current rules; undefined until they load. */
  policy?: PolicyView | null;
  /** True while the policy read for the hints has not settled. */
  checkingRules?: boolean;
  /** The first step of adding a key is being asked for. */
  addOpening?: boolean;
  addBusy?: boolean;
  onAddKey?: () => void;
  addButtonRef?: Ref<HTMLButtonElement>;
  /** How adding a key is going. */
  addStatus?: ReactNode;
}

/** What to know before adding a key; null items means they aren't known now. */
export function addKeyHint(
  items: CredentialSummary[] | null,
  policy: PolicyView | null | undefined,
  now: number,
): string {
  const release = policy?.policy.release ?? null;
  const usable = items?.filter((item) => keyState(item, release, now) === "usable").length;
  return [
    usable !== undefined && usable < 2
      ? "Keep at least two keys, so losing one doesn't lock you out."
      : null,
    "You confirm with the key you signed in with, then add the new one on this page. If your rules need someone else to approve, that comes first.",
    newKeyWaitText(policy?.policy ?? null),
  ]
    .filter(Boolean)
    .join(" ");
}

export function KeysScreen({
  items,
  loading,
  error,
  actionError = null,
  now = Date.now(),
  revokeBusyId = null,
  onRefresh,
  onRevoke,
  policy,
  checkingRules = false,
  addOpening = false,
  addBusy = false,
  onAddKey,
  addButtonRef,
  addStatus,
}: KeysScreenProps) {
  const canRevoke = Boolean(onRevoke);
  return (
    <section className="screen keys-screen" data-testid={screenTestId(TEST_IDS.keys, items !== null)} aria-labelledby="keys-title">
      <div className="screen-heading">
        <div>
          <h2 id="keys-title">My keys</h2>
          <p>Passkeys and hardware keys enrolled for your account on this gate.</p>
        </div>
        <div className="screen-actions">
          {onRefresh ? (
            <button
              type="button"
              className="button-secondary"
              data-testid={TEST_IDS.keysRefreshButton}
              onClick={onRefresh}
              disabled={loading}
            >
              {loading ? "Refreshing…" : "Refresh"}
            </button>
          ) : null}
          {onAddKey ? (
            // Not `disabled` while busy: that would drop the focus.
            <Button
              ref={addButtonRef}
              variant="primary"
              data-testid={TEST_IDS.keysAddButton}
              aria-disabled={addBusy ? true : undefined}
              onClick={addBusy ? undefined : onAddKey}
              disabled={revokeBusyId !== null}
            >
              {addOpening ? "Opening…" : "Add another key"}
            </Button>
          ) : null}
        </div>
      </div>
      <ProblemBanner message={error} />
      <ProblemBanner message={actionError} />
      {addStatus}
      {onAddKey && items !== null ? (
        <p className="hint">
          {addKeyHint(error === null ? items : null, policy, now)}
          {checkingRules
            ? " Checking the release rules…"
            : policy === undefined
              ? " Couldn't check the release rules."
              : ""}
        </p>
      ) : null}
      {canRevoke ? (
        <p className="hint">
          Revoking a key starts a key.revoke proposal. The key stays active until admins approve the proposal with
          fresh key assertions; the status then changes to revoked.
        </p>
      ) : null}
      {items === null ? (
        loading ? (
          <p className="status-text" role="status" data-testid={TEST_IDS.keysLoading}>
            Loading keys…
          </p>
        ) : null
      ) : items.length === 0 ? (
        error ? null : (
          <div className="empty-state" data-testid={TEST_IDS.keysEmpty}>
            No keys are enrolled for your account yet.
          </div>
        )
      ) : (
        <>
          <div className="table-wrap">
            <table className="data-table" data-testid={TEST_IDS.keysTable}>
              <thead>
                <tr>
                  <th scope="col">Status</th>
                  <th scope="col">Key type</th>
                  <th scope="col">Enrolled</th>
                  <th scope="col">Usable after</th>
                  <th scope="col">Revoked</th>
                  {canRevoke ? <th scope="col">Action</th> : null}
                </tr>
              </thead>
              <tbody>
                {items.map((item) => {
                  const usableAfterMs = Date.parse(item.usable_after);
                  // After a failed read the key may have been revoked since.
                  const known = error === null && item.status === "active";
                  const refused =
                    known && keyIsRefused(item, policy?.policy.release ?? null);
                  const notYetUsable =
                    known &&
                    !Number.isNaN(usableAfterMs) &&
                    usableAfterMs > now;
                  return (
                    <tr key={item.credential_id}>
                      <td>
                        <StatusBadge status={item.status} />
                        {notYetUsable ? (
                          <div className="hint">Not yet usable until {formatTimestamp(item.usable_after)}</div>
                        ) : null}
                        {refused ? (
                          <div className="hint">Refused by the release rules</div>
                        ) : null}
                      </td>
                      <td>{backupKind(item.backup_eligible)}</td>
                      <td>{formatTimestamp(item.enrolled_at)}</td>
                      <td>
                        {formatTimestamp(item.usable_after)}
                        {policy !== undefined &&
                        known &&
                        !refused &&
                        !notYetUsable &&
                        usableAfterMs <= now ? (
                          <div className="hint">Usable now</div>
                        ) : null}
                      </td>
                      <td>{item.revoked_at ? formatTimestamp(item.revoked_at) : "Not revoked"}</td>
                      {canRevoke ? (
                        <td>
                          {item.status === "active" ? (
                            <button
                              type="button"
                              className="button-secondary"
                              data-testid={TEST_IDS.keysRevokeButton}
                              aria-label={`Revoke key: ${keyLabel(item)}`}
                              onClick={() => onRevoke?.(item.credential_id)}
                              disabled={revokeBusyId !== null || error !== null}
                            >
                              {revokeBusyId === item.credential_id ? "Requesting revocation…" : "Revoke key"}
                            </button>
                          ) : (
                            <span className="hint">—</span>
                          )}
                        </td>
                      ) : null}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <KeyTechnicalDetails keys={items} />
        </>
      )}
    </section>
  );
}

export interface KeysPageProps {
  client: ApiClient;
  webauthn: WebAuthnClient;
  session: Session;
  onUnauthorized: () => void;
  navigate: (path: string) => void;
  now?: () => number;
}

export function KeysPage({
  client,
  webauthn,
  session,
  onUnauthorized,
  navigate,
  now = Date.now,
}: KeysPageProps) {
  const list = useKeyList(client, onUnauthorized);
  const { loading, readKeys, latestKeys } = list;
  const { items: keys, error } = list.keys;
  const [people, setPeople] = useState<PersonEntry[] | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [revokingId, setRevokingId] = useState<string | null>(null);
  const [policy, setPolicy] = useState<PolicyView | null | undefined>(undefined);
  const [checkingRules, setCheckingRules] = useState(true);
  const addButton = useRef<HTMLButtonElement>(null);
  const [question, setQuestion] = useState<RevokeQuestion | null>(null);
  const items = useMemo(
    () => keys?.filter((item) => item.person.person_id === session.person.person_id) ?? null,
    [keys, session.person.person_id],
  );

  const liveClient = useMemo(() => client.withTimeout(LIVE_REQUEST_TIMEOUT_MS), [client]);

  const load = useCallback(async () => {
    setActionError(null);
    await readKeys();
  }, [readKeys]);

  // An open question used facts that may be old by now.
  useEffect(() => {
    if (error !== null) {
      setQuestion(null);
    }
  }, [error]);

  // The rules and people only add hints here, so the keys never wait for them.
  const rulesSeq = useRef(0);
  const readRules = useCallback(() => {
    const seq = ++rulesSeq.current;
    const show = (value: PolicyView | null | undefined) => {
      if (seq === rulesSeq.current) {
        setPolicy(value);
        setCheckingRules(false);
      }
    };
    setCheckingRules(true);
    loadPolicy(liveClient).then(show, () => show(undefined));
  }, [liveClient]);
  const readHints = useCallback(() => {
    readRules();
    loadPeople(client).then(setPeople, () => setPeople(null));
  }, [client, readRules]);

  useEffect(() => {
    void load();
    readHints();
  }, [load, readHints]);

  const add = useAddKey({
    client,
    webauthn,
    session,
    list,
    // The page may be old: say what the rules are now.
    onStart: readRules,
    onUnauthorized,
    now,
  });
  const onRevoke = useCallback(
    async (credentialId: string) => {
      if (revokingId !== null) {
        return;
      }
      setRevokingId(credentialId);
      setActionError(null);
      try {
        const proposal = await requestKeyRevokeFlow(credentialId, { client });
        navigate(keyRevokeStartPath(proposal));
      } catch (err) {
        const failure = classifyKeyRevokeFailure(err);
        if (failure === "unauthorized") {
          onUnauthorized();
          return;
        }
        const message = errorMessage(err);
        if (failure === "not-found" || failure === "invalid-state") {
          const prefix =
            failure === "not-found"
              ? "This key was not found; the list was refreshed."
              : "This key is already revoked or cannot be revoked; the list was refreshed.";
          await readKeys();
          if (latestKeys().error === null) {
            setActionError(`${prefix} ${message}`);
          }
        } else if (failure === "refused") {
          setActionError(
            `Your account is not allowed to revoke this key or the request was refused. ${message}`,
          );
        } else {
          setActionError(message);
        }
      } finally {
        setRevokingId(null);
      }
    },
    [client, navigate, onUnauthorized, readKeys, latestKeys, revokingId],
  );

  const warningFor = (credentialId: string) =>
    lastKeyWarning(credentialId, { keys: keys ?? [], policy: policy?.policy ?? null, people }, now());

  /**
   * What the open question says now: a read that fails or answers can change it.
   * One that was asked only because the rules were missing ends when they arrive
   * and leave nothing to warn about.
   */
  const openQuestion = (asked: RevokeQuestion): RevokeQuestion | null => {
    const warning = warningFor(asked.credentialId);
    if (warning) {
      return { ...asked, warning };
    }
    return asked.warning.kind === "unknown" ? null : asked;
  };

  const askOrRevoke = (credentialId: string) => {
    const warning = warningFor(credentialId);
    if (warning) {
      setQuestion({ credentialId, owner: null, warning });
      return;
    }
    void onRevoke(credentialId);
  };

  return (
    <>
      <KeysScreen
        items={items}
        loading={loading}
        error={error}
        actionError={actionError}
        now={now()}
        revokeBusyId={revokingId}
        onRefresh={() => {
          void load();
          readHints();
          void add.refresh();
        }}
        onRevoke={askOrRevoke}
        policy={policy}
        checkingRules={checkingRules}
        addOpening={add.opening}
        addBusy={add.busy}
        addButtonRef={addButton}
        onAddKey={() => {
          setActionError(null);
          void add.start();
        }}
        addStatus={
          <AddKeyStatus
            add={add}
            session={session}
            isAdmin={isAdminSession(session)}
            people={people}
            now={now()}
          />
        }
      />
      <AddKeyDialog
        add={add}
        policy={checkingRules ? null : (policy?.policy ?? null)}
        returnFocus={() => addButton.current}
      />
      <RevokeKeyDialog
        question={question && openQuestion(question)}
        busy={revokingId !== null}
        onClose={() => setQuestion(null)}
        onConfirm={() => {
          if (question) {
            void onRevoke(question.credentialId).finally(() => setQuestion(null));
          }
        }}
      />
    </>
  );
}
