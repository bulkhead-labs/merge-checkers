import { useCallback, useEffect, useState } from "react";
import { ApiClient, ProblemError, type CredentialSummary, type Session } from "../api/client";
import {
  errorMessage,
  FlowError,
  keyRevokeStartPath,
  requestKeyRevokeFlow,
} from "../auth/flows";
import { ProblemBanner } from "../components/ProblemBanner";
import { StatusBadge } from "../components/StatusBadge";
import { TEST_IDS } from "../testids";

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

export function backupKind(backupEligible: boolean): string {
  return backupEligible ? "Synced passkey" : "Hardware or device key";
}

export interface KeysScreenProps {
  items: CredentialSummary[] | null;
  loading: boolean;
  error: string | null;
  now?: number;
  revokeBusyId?: string | null;
  onRefresh?: () => void;
  onRevoke?: (credentialId: string) => void;
}

export function KeysScreen({
  items,
  loading,
  error,
  now = Date.now(),
  revokeBusyId = null,
  onRefresh,
  onRevoke,
}: KeysScreenProps) {
  const canRevoke = Boolean(onRevoke);
  return (
    <section className="screen keys-screen" aria-labelledby="keys-title">
      <div className="screen-heading">
        <div>
          <h2 id="keys-title">My keys</h2>
          <p>Passkeys and hardware keys enrolled for your account on this gate.</p>
        </div>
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
      </div>
      <ProblemBanner message={error} />
      {canRevoke ? (
        <p className="hint">
          Revoking a key starts a key.revoke proposal. The key stays active until admins approve the proposal with
          fresh key assertions; the status then changes to revoked.
        </p>
      ) : null}
      {items === null ? (
        loading ? (
          <p className="status-text" role="status" data-testid={TEST_IDS.statusBanner}>
            Loading keys…
          </p>
        ) : null
      ) : items.length === 0 ? (
        <div className="empty-state" data-testid={TEST_IDS.keysEmpty}>
          No keys are enrolled for your account yet.
        </div>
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
                const notYetUsable =
                  item.status === "active" &&
                  !Number.isNaN(usableAfterMs) &&
                  usableAfterMs > now;
                return (
                  <tr key={item.credential_id}>
                    <td>
                      <StatusBadge status={item.status} />
                      {notYetUsable ? (
                        <div className="hint">Not yet usable until {formatTimestamp(item.usable_after)}</div>
                      ) : null}
                    </td>
                    <td>{backupKind(item.backup_eligible)}</td>
                    <td>{item.algorithm}</td>
                    <td className="mono break-all">{item.aaguid}</td>
                    <td>{item.sign_count}</td>
                    <td>{formatTimestamp(item.enrolled_at)}</td>
                    <td>
                      {formatTimestamp(item.usable_after)}
                      {item.status === "active" && !notYetUsable && usableAfterMs <= now ? (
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
                            disabled={revokeBusyId !== null}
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
  const [items, setItems] = useState<CredentialSummary[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [revokingId, setRevokingId] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const list = await client.get("/keys");
      setItems(list.items.filter((item) => item.person.person_id === session.person.person_id));
    } catch (err) {
      if (err instanceof ProblemError && err.status === 401) {
        setItems(null);
        onUnauthorized();
        return;
      }
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [client, onUnauthorized, session.person.person_id]);

  useEffect(() => {
    void load();
  }, [load]);

  const reloadAfterRevokeConflict = useCallback(async (): Promise<boolean> => {
    try {
      const list = await client.get("/keys");
      setItems(list.items.filter((item) => item.person.person_id === session.person.person_id));
      return true;
    } catch (err) {
      if (err instanceof ProblemError && err.status === 401) {
        setItems(null);
        onUnauthorized();
        return false;
      }
      setError(errorMessage(err));
      return false;
    }
  }, [client, onUnauthorized, session.person.person_id]);

  const onRevoke = useCallback(
    async (credentialId: string) => {
      if (revokingId !== null) {
        return;
      }
      setRevokingId(credentialId);
      setError(null);
      try {
        const proposal = await requestKeyRevokeFlow(credentialId, { client });
        navigate(keyRevokeStartPath(proposal));
      } catch (err) {
        const failure = classifyKeyRevokeFailure(err);
        if (failure === "unauthorized") {
          setItems(null);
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
            setError(`${prefix} ${message}`);
          }
        } else if (failure === "refused") {
          setError(
            `Your account is not allowed to revoke this key or the request was refused. ${message}`,
          );
        } else {
          setError(message);
        }
      } finally {
        setRevokingId(null);
      }
    },
    [client, navigate, onUnauthorized, reloadAfterRevokeConflict, revokingId],
  );

  return (
    <KeysScreen
      items={items}
      loading={loading}
      error={error}
      now={now()}
      revokeBusyId={revokingId}
      onRefresh={() => void load()}
      onRevoke={(credentialId) => void onRevoke(credentialId)}
    />
  );
}
