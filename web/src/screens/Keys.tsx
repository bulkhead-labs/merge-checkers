import { useCallback, useEffect, useState } from "react";
import { ApiClient, ProblemError, type CredentialSummary, type Session } from "../api/client";
import { errorMessage } from "../auth/flows";
import { ProblemBanner } from "../components/ProblemBanner";
import { StatusBadge } from "../components/StatusBadge";
import { TEST_IDS } from "../testids";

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
  onRefresh?: () => void;
}

export function KeysScreen({
  items,
  loading,
  error,
  now = Date.now(),
  onRefresh,
}: KeysScreenProps) {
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
  now?: () => number;
}

export function KeysPage({ client, session, onUnauthorized, now = Date.now }: KeysPageProps) {
  const [items, setItems] = useState<CredentialSummary[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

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

  return (
    <KeysScreen
      items={items}
      loading={loading}
      error={error}
      now={now()}
      onRefresh={() => void load()}
    />
  );
}
