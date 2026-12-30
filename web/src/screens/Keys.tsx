import { useCallback, useEffect, useMemo, useState } from "react";
import {
  ApiClient,
  ProblemError,
  type CredentialSummary,
  type PersonEntry,
  type PolicyView,
  type Session,
} from "../api/client";
import {
  createKeyEnrollProposalFlow,
  errorMessage,
  FlowError,
  keyRevokeStartPath,
  loadPeople,
  loadPolicy,
  proposalStartPath,
  requestKeyRevokeFlow,
} from "../auth/flows";
import { Button } from "../components/Button";
import { backupKind } from "../components/KeyType";
import { ProblemBanner } from "../components/ProblemBanner";
import { RevokeKeyDialog, type RevokeQuestion } from "../components/RevokeKeyDialog";
import { StatusBadge } from "../components/StatusBadge";
import { keyIsRefused, keyState, lastKeyWarning } from "../lib/keystate";
import { formatWait } from "../policy/setup";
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

export function formatTimestamp(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value;
  }
  return date.toISOString().replace(".000Z", "Z");
}

export { backupKind };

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
  isAdmin?: boolean;
  addBusy?: boolean;
  onAddKey?: () => void;
}

/** What to know before adding a key; null items means they aren't known now. */
export function addKeyHint(
  items: CredentialSummary[] | null,
  policy: PolicyView | null | undefined,
  isAdmin: boolean,
  now: number,
): string {
  const release = policy?.policy.release ?? null;
  const usable = items?.filter((item) => keyState(item, release, now) === "usable").length;
  const lead =
    usable !== undefined && usable < 2
      ? "Keep at least two keys, so losing one doesn't lock you out. "
      : "";
  const how = isAdmin
    ? "Adding a key starts a change that admins sign. Then the approval page gives you an invite link for the new key."
    : "Adding a key starts a change that an admin must approve. The admin then sends you an invite link for the new key.";
  const seconds = policy ? (policy.policy.governance?.enrollment_delay_seconds ?? 86400) : 0;
  const wait = seconds > 0 ? ` The new key can release or approve ${formatWait(seconds)} after you create it.` : "";
  return `${lead}${how}${wait}`;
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
  isAdmin = false,
  addBusy = false,
  onAddKey,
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
            <Button
              variant="primary"
              data-testid={TEST_IDS.keysAddButton}
              onClick={onAddKey}
              disabled={addBusy || revokeBusyId !== null}
            >
              {addBusy ? "Opening…" : "Add another key"}
            </Button>
          ) : null}
        </div>
      </div>
      <ProblemBanner message={error} />
      <ProblemBanner message={actionError} />
      {onAddKey && items !== null ? (
        <p className="hint">
          {addKeyHint(error === null ? items : null, policy, isAdmin, now)}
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
        <div className="table-wrap">
          <table className="data-table" data-testid={TEST_IDS.keysTable}>
            <thead>
              <tr>
                <th scope="col">Status</th>
                <th scope="col">Key type</th>
                <th scope="col">Algorithm</th>
                <th scope="col">AAGUID</th>
                <th scope="col">Sign count</th>
                <th scope="col">Enrolled</th>
                <th scope="col">Usable after</th>
                <th scope="col">Revoked</th>
                <th scope="col">Credential ID</th>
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
                    <td>{item.algorithm}</td>
                    <td className="mono break-all">{item.aaguid}</td>
                    <td>{item.sign_count}</td>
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
                    <td className="mono break-all">{item.credential_id}</td>
                    {canRevoke ? (
                      <td>
                        {item.status === "active" ? (
                          <button
                            type="button"
                            className="button-secondary"
                            data-testid={TEST_IDS.keysRevokeButton}
                            aria-label={`Revoke key ${item.credential_id}`}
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
      )}
    </section>
  );
}

export interface KeysPageProps {
  client: ApiClient;
  session: Session;
  onUnauthorized: () => void;
  navigate: (path: string) => void;
  now?: () => number;
}

export function KeysPage({
  client,
  session,
  onUnauthorized,
  navigate,
  now = Date.now,
}: KeysPageProps) {
  // Every key on the gate: whether others can help depends on theirs.
  const [keys, setKeys] = useState<CredentialSummary[] | null>(null);
  const [people, setPeople] = useState<PersonEntry[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [revokingId, setRevokingId] = useState<string | null>(null);
  const [policy, setPolicy] = useState<PolicyView | null | undefined>(undefined);
  const [checkingRules, setCheckingRules] = useState(true);
  const [adding, setAdding] = useState(false);
  const [question, setQuestion] = useState<RevokeQuestion | null>(null);
  const items = useMemo(
    () => keys?.filter((item) => item.person.person_id === session.person.person_id) ?? null,
    [keys, session.person.person_id],
  );

  const load = useCallback(async () => {
    setLoading(true);
    setActionError(null);
    try {
      const list = await client.get("/keys");
      setKeys(list.items);
      setError(null);
    } catch (err) {
      if (err instanceof ProblemError && err.status === 401) {
        setKeys(null);
        onUnauthorized();
        return;
      }
      setError(errorMessage(err));
      setQuestion(null);
    } finally {
      setLoading(false);
    }
  }, [client, onUnauthorized]);

  // The rules and people only add hints here, so the keys never wait for them.
  const readHints = useCallback(() => {
    setCheckingRules(true);
    loadPolicy(client).then(
      (value) => {
        setPolicy(value);
        setCheckingRules(false);
      },
      () => {
        setPolicy(undefined);
        setCheckingRules(false);
      },
    );
    loadPeople(client).then(setPeople, () => setPeople(null));
  }, [client]);

  useEffect(() => {
    void load();
    readHints();
  }, [load, readHints]);

  const reloadAfterRevokeConflict = useCallback(async (): Promise<boolean> => {
    try {
      const list = await client.get("/keys");
      setKeys(list.items);
      setError(null);
      return true;
    } catch (err) {
      if (err instanceof ProblemError && err.status === 401) {
        setKeys(null);
        onUnauthorized();
        return false;
      }
      setError(errorMessage(err));
      return false;
    }
  }, [client, onUnauthorized]);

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
          setKeys(null);
          onUnauthorized();
          return;
        }
        const message = errorMessage(err);
        if (failure === "not-found" || failure === "invalid-state") {
          const prefix =
            failure === "not-found"
              ? "This key was not found; the list was refreshed."
              : "This key is already revoked or cannot be revoked; the list was refreshed.";
          const refreshed = await reloadAfterRevokeConflict();
          if (refreshed) {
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
    [client, navigate, onUnauthorized, reloadAfterRevokeConflict, revokingId],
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

  const onAddKey = async () => {
    if (adding) {
      return;
    }
    setAdding(true);
    setActionError(null);
    try {
      const proposal = await createKeyEnrollProposalFlow(session.person.person_id, { client });
      navigate(proposalStartPath(proposal));
    } catch (err) {
      if (err instanceof FlowError && err.status === 401) {
        setKeys(null);
        onUnauthorized();
        return;
      }
      setActionError(errorMessage(err));
    } finally {
      setAdding(false);
    }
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
        }}
        onRevoke={askOrRevoke}
        policy={policy}
        checkingRules={checkingRules}
        isAdmin={isAdminSession(session)}
        addBusy={adding}
        onAddKey={() => void onAddKey()}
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
