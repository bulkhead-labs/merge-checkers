import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ReactNode } from "react";
import type { ApiClient, CredentialSummary, PersonEntry, PolicyView, Session } from "../api/client";
import {
  createKeyEnrollProposalFlow,
  createPersonAddProposalFlow,
  errorMessage,
  FlowError,
  gateErrorMessage,
  loadKeys,
  loadPeople,
  loadPolicy,
  proposalStartPath,
  requestKeyRevokeFlow,
} from "../auth/flows";
import { Button } from "../components/Button";
import { Callout } from "../components/Callout";
import { Card } from "../components/Card";
import { EmptyState } from "../components/EmptyState";
import { KeyTechnicalDetails } from "../components/KeyTechnicalDetails";
import { keyLabel, KeyType } from "../components/KeyType";
import { Link } from "../components/Link";
import { LiveStatus } from "../components/LiveStatus";
import { PageHeader } from "../components/PageHeader";
import { ProblemBanner } from "../components/ProblemBanner";
import { RevokeKeyDialog, type RevokeQuestion } from "../components/RevokeKeyDialog";
import { StatusBadge } from "../components/StatusBadge";
import { formatWhen, keyState, lastKeyWarning } from "../lib/keystate";
import { personName } from "../lib/prwords";
import { LIVE_REQUEST_TIMEOUT_MS, useEvents } from "../lib/useEvents";
import { allowToRelease, hasAdminRole, isEffectiveAdmin } from "../policy/people";
import { isAdminSession } from "../setup/steps";
import { proposalPath } from "../routes";
import { screenTestId, TEST_IDS } from "../testids";
import { describePolicySubmitFailure, submitPolicyChange } from "./PolicyEdit";

export type NewPersonRole = "member" | "admin";

export interface PersonForm {
  login: string;
  role: NewPersonRole;
  issue: string | null;
}

const EMPTY_FORM: PersonForm = { login: "", role: "member", issue: null };

/** Checks a GitHub username the way the gate does, and that it isn't here yet. */
export function newLoginIssue(login: string, people: PersonEntry[]): string | null {
  if (login === "") {
    return "Enter a GitHub username.";
  }
  if (login.length > 39 || !/^[A-Za-z0-9]+(-[A-Za-z0-9]+)*$/.test(login)) {
    return "That isn't a GitHub username. Use letters, numbers and single hyphens, up to 39 characters, without the @.";
  }
  const known = people.find((person) => person.github_login.toLowerCase() === login.toLowerCase());
  return known ? `${known.github_login} is already on the People list.` : null;
}

/** What the page knows; undefined means it isn't loaded, null means no rules yet. */
export interface GateFacts {
  keys: CredentialSummary[] | undefined;
  policy: PolicyView | null | undefined;
}

export interface PersonStatus {
  kind: "active" | "waiting" | "invited" | "no-link" | "no-key" | "unknown";
  badge: string;
  label: string;
}

function keysOf(person: PersonEntry, keys: CredentialSummary[]): CredentialSummary[] {
  return keys.filter((key) => key.person.person_id === person.person_id);
}

export function personStatus(person: PersonEntry, facts: GateFacts, now: number): PersonStatus {
  const release = facts.policy?.policy.release ?? null;
  const own = keysOf(person, facts.keys ?? []);
  if (facts.policy === undefined && own.some((key) => key.status === "active")) {
    // The rules may refuse this key, so nothing about it is known yet.
    return { kind: "unknown", badge: "unknown", label: "Rules not loaded" };
  }
  if (own.some((key) => keyState(key, release, now) === "usable")) {
    return { kind: "active", badge: "active", label: "Active" };
  }
  const waits = own
    .filter((key) => keyState(key, release, now) === "waiting")
    .map((key) => key.usable_after)
    .sort((a, b) => Date.parse(a) - Date.parse(b));
  if (waits[0]) {
    return { kind: "waiting", badge: "pending", label: `Key waiting until ${formatWhen(waits[0])}` };
  }
  const invite = person.open_invite_expires_at;
  if (invite && Date.parse(invite) > now) {
    return { kind: "invited", badge: "open", label: `Invite open until ${formatWhen(invite)}` };
  }
  if (person.link_status === "awaiting_link") {
    return { kind: "no-link", badge: "no-link", label: "No open invite link" };
  }
  if (facts.keys === undefined) {
    return { kind: "unknown", badge: "unknown", label: "Keys not loaded" };
  }
  return { kind: "no-key", badge: "warning", label: "No usable key" };
}

export type ReleaseStanding = "yes" | "listed" | "after-key" | "no" | "unknown";

/** Whether the rules let this person release, as far as the page knows. */
export function releaseStanding(person: PersonEntry, facts: GateFacts, now: number): ReleaseStanding {
  if (!facts.policy || facts.keys === undefined) {
    return "unknown";
  }
  const release = facts.policy.policy.release;
  const usable = keysOf(person, facts.keys).some(
    (key) => keyState(key, release, now) === "usable",
  );
  if (release.approvers.includes(person.person_id)) {
    return usable ? "yes" : "listed";
  }
  return usable ? "no" : "after-key";
}

const STANDING_WORDS: Record<ReleaseStanding, string> = {
  yes: "Yes",
  listed: "On the list, waiting for a key",
  "after-key": "After they have a key",
  no: "No",
  unknown: "Not known",
};

/** The next time an open invite ends or a waiting key becomes usable. */
export function nextChangeAt(
  people: PersonEntry[],
  keys: CredentialSummary[] | undefined,
  now: number,
): number | null {
  const times = [
    ...people.map((person) => Date.parse(person.open_invite_expires_at ?? "")),
    ...(keys ?? [])
      .filter((key) => key.status === "active")
      .map((key) => Date.parse(key.usable_after)),
  ].filter((time) => time > now);
  return times.length > 0 ? Math.min(...times) : null;
}

function keyWords(key: CredentialSummary, facts: GateFacts, now: number): string {
  if (facts.policy === undefined && key.status === "active") {
    return "Rules not loaded";
  }
  switch (keyState(key, facts.policy?.policy.release ?? null, now)) {
    case "usable":
      return "Usable now";
    case "waiting":
      return `Waiting until ${formatWhen(key.usable_after)}`;
    case "refused":
      return "Refused by the release rules";
    default:
      return key.revoked_at ? `Revoked ${formatWhen(key.revoked_at)}` : "Revoked";
  }
}

export interface PeopleScreenProps {
  session: Session;
  people: PersonEntry[] | null;
  facts: GateFacts;
  loading: boolean;
  error: string | null;
  /** Set when the list loaded but the keys or rules didn't. */
  factsError?: string | null;
  actionError?: string | null;
  now: number;
  /** An action is on its way to the approval page. */
  busy?: boolean;
  form?: PersonForm | null;
  expanded?: ReadonlySet<string>;
  liveSlot?: ReactNode;
  onRefresh?: () => void;
  onOpenForm?: () => void;
  onFormChange?: (form: PersonForm) => void;
  onSubmitForm?: () => void;
  onCloseForm?: () => void;
  onToggleKeys?: (personId: string) => void;
  onRevoke?: (person: PersonEntry, key: CredentialSummary) => void;
  onGetInviteLink?: (person: PersonEntry) => void;
  onNewInviteLink?: (person: PersonEntry) => void;
  onAllow?: (person: PersonEntry) => void;
}

function AddPersonForm({
  form,
  rounds,
  busy,
  canSubmit,
  onChange,
  onSubmit,
  onClose,
}: {
  form: PersonForm;
  /** Signed changes it takes to add someone; null while the rules aren't loaded. */
  rounds: number | null;
  busy: boolean;
  canSubmit: boolean;
  onChange?: (form: PersonForm) => void;
  onSubmit?: () => void;
  onClose?: () => void;
}) {
  const loginRef = useRef<HTMLInputElement>(null);
  useEffect(() => {
    loginRef.current?.focus();
  }, []);
  const roles: Array<{ role: NewPersonRole; name: string; help: string }> = [
    {
      role: "member",
      name: "Member",
      help: "Sees pull requests and rules, and can release once you allow it.",
    },
    {
      role: "admin",
      name: "Admin",
      help: "Can also sign changes to people, keys and rules, unless the rules name specific admins.",
    },
  ];
  return (
    <Card title="Add a person" className="people-form">
      <form
        data-testid={TEST_IDS.peopleForm}
        noValidate
        onSubmit={(event) => {
          event.preventDefault();
          if (canSubmit) {
            onSubmit?.();
          }
        }}
      >
        <div className="form-field">
          <label className="field-label" htmlFor="people-login">
            GitHub username
          </label>
          <input
            id="people-login"
            ref={loginRef}
            type="text"
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            value={form.login}
            disabled={busy}
            data-testid={TEST_IDS.peopleFormLogin}
            aria-invalid={form.issue ? true : undefined}
            aria-describedby={form.issue ? "people-login-issue" : undefined}
            onChange={(event) => onChange?.({ ...form, login: event.target.value, issue: null })}
          />
          {form.issue ? (
            <div className="field-errors" id="people-login-issue" role="alert">
              <p className="field-error" data-testid={TEST_IDS.peopleFormError}>
                {form.issue}
              </p>
            </div>
          ) : null}
        </div>
        <fieldset className="choice-group">
          <legend>Role</legend>
          {roles.map((option) => (
            <div className="choice-card" key={option.role}>
              <label className="choice-label">
                <input
                  type="radio"
                  name="people-role"
                  value={option.role}
                  checked={form.role === option.role}
                  disabled={busy}
                  onChange={() => onChange?.({ ...form, role: option.role })}
                />
                <span>
                  <strong>{option.name}.</strong> {option.help}
                </span>
              </label>
            </div>
          ))}
        </fieldset>
        <p className="hint">
          {rounds === null
            ? "Next you sign this change with your key. The rules aren't loaded, so this page can't say when there is an invite link."
            : rounds === 2
              ? "Next you sign this change. Your rules then ask for a second signed change before there is an invite link."
              : "Next you sign this change with your key. Then you get an invite link to send them. It works once, for 15 minutes."}
        </p>
        <div className="enroll-actions">
          <Button
            type="submit"
            variant="primary"
            disabled={busy || !canSubmit}
            data-testid={TEST_IDS.peopleFormSubmit}
          >
            {busy ? "Opening…" : "Review and sign"}
          </Button>
          <Button onClick={onClose} disabled={busy}>
            Cancel
          </Button>
        </div>
      </form>
    </Card>
  );
}

function Cell({ label, children }: { label: string; children: ReactNode }) {
  return (
    <td>
      <span className="cell-label">{label}</span>
      <div className="cell-value">{children}</div>
    </td>
  );
}

export function PeopleScreen({
  session,
  people,
  facts,
  loading,
  error,
  factsError = null,
  actionError = null,
  now,
  busy = false,
  form = null,
  expanded = new Set(),
  liveSlot,
  onRefresh,
  onOpenForm,
  onFormChange,
  onSubmitForm,
  onCloseForm,
  onToggleKeys,
  onRevoke,
  onGetInviteLink,
  onNewInviteLink,
  onAllow,
}: PeopleScreenProps) {
  const isAdmin = isAdminSession(session);
  const ready = people !== null && facts.keys !== undefined && facts.policy !== undefined;
  const canAct = isAdmin && ready;
  // One round is the default of rules that loaded, not of rules that didn't.
  const rounds =
    facts.policy === undefined ? null : (facts.policy?.policy.governance?.person_add_rounds ?? 1);
  const names: Record<string, string> = {};
  for (const person of people ?? []) {
    names[person.person_id] = person.github_login;
  }
  const nameOf = (person: PersonEntry) => personName(person.person_id, names);
  const rows = [...(people ?? [])].sort((a, b) => nameOf(a).localeCompare(nameOf(b), "en"));
  const addButton = (
    <Button
      variant="primary"
      onClick={onOpenForm}
      disabled={!canAct || busy}
      data-testid={TEST_IDS.peopleAddButton}
    >
      Add person
    </Button>
  );

  const inviteActions = (person: PersonEntry, status: PersonStatus) => {
    if (!canAct || (status.kind !== "no-link" && status.kind !== "no-key")) {
      return null;
    }
    const first =
      status.kind === "no-link" && person.added_by_proposal_id !== null && rounds !== 2;
    return (
      <div className="cell-actions">
        {first ? (
          <Button
            onClick={() => onGetInviteLink?.(person)}
            disabled={busy}
            aria-label={`Get invite link for ${nameOf(person)}`}
            data-testid={TEST_IDS.peopleGetInviteLink}
          >
            Get invite link
          </Button>
        ) : null}
        <Button
          variant={first ? "ghost" : "secondary"}
          onClick={() => onNewInviteLink?.(person)}
          disabled={busy}
          aria-label={`New invite link for ${nameOf(person)}`}
          data-testid={TEST_IDS.peopleNewInviteLink}
        >
          New invite link
        </Button>
        <p className="hint">
          {first
            ? "If their first link was used or ran out, start a new one. It needs a signature."
            : "A new link needs a signature first."}
        </p>
      </div>
    );
  };

  const keyRow = (person: PersonEntry, own: CredentialSummary[]) => (
    <tr className="people-keys-row">
      <td colSpan={5}>
        <ul className="people-keys" data-testid={TEST_IDS.peopleKeys}>
          {own.map((key) => (
            <li key={key.credential_id} className="people-key">
              <div className="people-key-text">
                <strong>
                  <KeyType
                    backupEligible={key.backup_eligible}
                    aaguid={key.aaguid}
                    approvedAaguids={facts.policy?.policy.release.aaguids}
                  />
                </strong>
                <span>{keyWords(key, facts, now)}</span>
                <span className="hint">Added {formatWhen(key.enrolled_at)}</span>
              </div>
              {canAct && key.status === "active" ? (
                <Button
                  onClick={() => onRevoke?.(person, key)}
                  disabled={busy}
                  aria-label={`Revoke key of ${nameOf(person)}: ${keyLabel(key)}`}
                  data-testid={TEST_IDS.peopleRevokeButton}
                >
                  Revoke
                </Button>
              ) : null}
            </li>
          ))}
        </ul>
        <KeyTechnicalDetails keys={own} />
      </td>
    </tr>
  );

  const row = (person: PersonEntry) => {
    const own = keysOf(person, facts.keys ?? []);
    const active = own.filter((key) => key.status === "active").length;
    const found = personStatus(person, facts, now);
    // Someone may have made a link since the list was last read.
    const status: PersonStatus =
      error && found.kind === "no-link"
        ? { kind: "unknown", badge: "unknown", label: "Invite link not loaded" }
        : found;
    const standing = releaseStanding(person, facts, now);
    const open = expanded.has(person.person_id) && own.length > 0;
    const cannotApprove =
      Boolean(facts.policy) &&
      hasAdminRole(person) &&
      !isEffectiveAdmin(facts.policy!.policy, person);
    return (
      <Fragment key={person.person_id}>
        <tr data-person={person.person_id}>
          <Cell label="GitHub login">
            <strong className="people-login">
              {personName(person.person_id, names, session.person.person_id)}
            </strong>
          </Cell>
          <Cell label="Role">
            {hasAdminRole(person) ? "Admin" : "Member"}
            {cannotApprove ? (
              <p className="hint">
                Can&apos;t approve changes yet. Add them under <Link to="/policy/edit">Rules</Link>.
              </p>
            ) : null}
          </Cell>
          <Cell label="Status">
            <StatusBadge status={status.badge} label={status.label} />
            {inviteActions(person, status)}
          </Cell>
          <Cell label="Keys">
            {facts.keys === undefined ? (
              "Not loaded"
            ) : own.length === 0 ? (
              "None"
            ) : (
              <button
                type="button"
                className="link-button"
                aria-expanded={open}
                aria-label={`${open ? "Hide" : "Show"} keys of ${nameOf(person)}`}
                onClick={() => onToggleKeys?.(person.person_id)}
                data-testid={TEST_IDS.peopleKeysButton}
              >
                {open ? "Hide" : "Show"} {active} {active === 1 ? "key" : "keys"}
                {own.length > active ? `, ${own.length - active} revoked` : ""}
              </button>
            )}
          </Cell>
          <Cell label="Can release">
            {STANDING_WORDS[standing]}
            {canAct && standing === "no" ? (
              <div className="cell-actions">
                <Button
                  onClick={() => onAllow?.(person)}
                  disabled={busy}
                  aria-label={`Allow ${nameOf(person)} to release`}
                  data-testid={TEST_IDS.peopleAllowButton}
                >
                  Allow to release
                </Button>
              </div>
            ) : null}
          </Cell>
        </tr>
        {open ? keyRow(person, own) : null}
      </Fragment>
    );
  };

  return (
    <section className="screen people-screen" data-testid={screenTestId(TEST_IDS.people, people !== null)} aria-labelledby="people-title">
      <PageHeader
        id="people-title"
        title="People"
        description="Everyone on this gate, their keys, and who can release pull requests."
        actions={
          <>
            {liveSlot}
            {onRefresh ? (
              <Button onClick={onRefresh} disabled={loading} data-testid={TEST_IDS.peopleRefreshButton}>
                {loading ? "Refreshing…" : "Refresh"}
              </Button>
            ) : null}
            {isAdmin && !form ? addButton : null}
          </>
        }
      />
      <ProblemBanner message={error} />
      <ProblemBanner message={actionError} />
      {people !== null && factsError ? (
        <Callout tone="warning" role="status" testId={TEST_IDS.peopleNotice}>
          {factsError}
          {isAdmin ? " You can't make changes here until it loads. Use Refresh." : " Use Refresh."}
        </Callout>
      ) : null}
      {form ? (
        <AddPersonForm
          form={form}
          rounds={rounds}
          busy={busy}
          canSubmit={canAct}
          onChange={onFormChange}
          onSubmit={onSubmitForm}
          onClose={onCloseForm}
        />
      ) : null}
      {people === null ? (
        loading ? (
          <p className="status-text" role="status" data-testid={TEST_IDS.peopleLoading}>
            Loading people…
          </p>
        ) : onRefresh ? (
          <Button onClick={onRefresh}>Try again</Button>
        ) : null
      ) : (
        <>
          <div className="table-wrap people-wrap">
            <table className="data-table people-table" data-testid={TEST_IDS.peopleTable}>
              <thead>
                <tr>
                  <th scope="col">GitHub login</th>
                  <th scope="col">Role</th>
                  <th scope="col">Status</th>
                  <th scope="col">Keys</th>
                  <th scope="col">Can release</th>
                </tr>
              </thead>
              <tbody>{rows.map(row)}</tbody>
            </table>
          </div>
          {people.length === 1 && !form && !error ? (
            <EmptyState title="It's only you so far">
              {isAdmin
                ? "Add a teammate so someone else can release your pull requests."
                : "An admin can add more people."}
            </EmptyState>
          ) : null}
          {isAdmin ? (
            <p className="hint">
              Every change here is signed on the next page. Allowing someone to release changes the
              rules, so open pull requests are checked again under the new ones.
            </p>
          ) : (
            <p className="hint">Only admins can add people, make invite links or revoke keys here.</p>
          )}
          <p className="hint">
            People can&apos;t be removed and roles can&apos;t be changed yet. To stop someone, revoke
            their keys. An open invite link can&apos;t be cancelled and works until it is used or runs
            out.
          </p>
        </>
      )}
    </section>
  );
}

export interface PeoplePageProps {
  client: ApiClient;
  session: Session;
  onUnauthorized: () => void;
  navigate: (path: string) => void;
  now?: () => number;
}

const MAX_TIMER_MS = 2_147_483_647;

export function PeoplePage({
  client,
  session,
  onUnauthorized,
  navigate,
  now = Date.now,
}: PeoplePageProps) {
  const [people, setPeople] = useState<PersonEntry[] | null>(null);
  const [facts, setFacts] = useState<GateFacts>({ keys: undefined, policy: undefined });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [failed, setFailed] = useState({ keys: false, policy: false });
  const [actionError, setActionError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [form, setForm] = useState<PersonForm | null>(null);
  const [expanded, setExpanded] = useState<ReadonlySet<string>>(new Set());
  const [question, setQuestion] = useState<RevokeQuestion | null>(null);
  const [tick, setTick] = useState(0);
  const seqRef = useRef(0);
  const loadingRef = useRef(false);
  const missedRef = useRef(false);
  const busyRef = useRef(false);
  const quietRef = useRef<() => Promise<void>>(async () => undefined);
  const liveClient = useMemo(() => client.withTimeout(LIVE_REQUEST_TIMEOUT_MS), [client]);

  // The list, the keys and the rules each show as soon as they arrive. Only
  // the newest read may change the page. A quiet read keeps what is shown when
  // it fails. After a failed first load or Refresh the keys or rules are not
  // loaded, which turns every action off and closes an open question. Only a
  // refused list means the session ended.
  const read = useCallback(
    async (from: ApiClient, quiet: boolean) => {
      const seq = ++seqRef.current;
      const current = () => seq === seqRef.current;
      const list = loadPeople(from).then(
        (items) => {
          if (current()) {
            setPeople(items);
            setError(null);
          }
        },
        (err: unknown) => {
          if (!current()) {
            return;
          }
          if (err instanceof FlowError && err.status === 401) {
            onUnauthorized();
          } else if (!quiet) {
            setError(gateErrorMessage(err));
          }
        },
      );
      const fact = <K extends keyof GateFacts>(name: K, loaded: Promise<GateFacts[K]>) =>
        loaded.then(
          (value) => {
            if (current()) {
              setFacts((prev) => ({ ...prev, [name]: value }));
              setFailed((prev) => ({ ...prev, [name]: false }));
            }
          },
          () => {
            if (current() && !quiet) {
              setFacts((prev) => ({ ...prev, [name]: undefined }));
              setFailed((prev) => ({ ...prev, [name]: true }));
              setQuestion(null);
            }
          },
        );
      await Promise.all([list, fact("keys", loadKeys(from)), fact("policy", loadPolicy(from))]);
      return current();
    },
    [onUnauthorized],
  );

  const load = useCallback(async () => {
    loadingRef.current = true;
    setLoading(true);
    if (await read(client, false)) {
      loadingRef.current = false;
      setLoading(false);
      if (missedRef.current) {
        missedRef.current = false;
        void quietRef.current();
      }
    }
  }, [client, read]);

  quietRef.current = async () => {
    if (loadingRef.current) {
      // The read in progress may already have seen older state.
      missedRef.current = true;
      return;
    }
    await read(liveClient, true);
  };

  useEffect(() => {
    void load();
  }, [load]);

  const liveStatus = useEvents({
    client,
    eventTypes: [
      "person.*",
      "credential.enrolled",
      "credential.revoked",
      "proposal.applied",
      "policy.version",
    ],
    onRefresh: () => quietRef.current(),
  });

  // Invites run out and keys stop waiting without an event.
  useEffect(() => {
    const at = nextChangeAt(people ?? [], facts.keys, now());
    if (at === null) {
      return;
    }
    const timer = setTimeout(
      () => {
        setTick((n) => n + 1);
        void quietRef.current();
      },
      Math.min(Math.max(at - now(), 0) + 50, MAX_TIMER_MS),
    );
    return () => clearTimeout(timer);
  }, [people, facts.keys, now, tick]);

  /** Runs one action at a time; it ends on another page or with a message. */
  const act = useCallback(
    async (start: () => Promise<string | null>, explain: (err: unknown) => string) => {
      if (busyRef.current) {
        return;
      }
      busyRef.current = true;
      setBusy(true);
      setActionError(null);
      try {
        const path = await start();
        if (path !== null) {
          navigate(path);
        }
      } catch (err) {
        if (err instanceof FlowError && err.status === 401) {
          onUnauthorized();
          return;
        }
        setActionError(explain(err));
        if (err instanceof FlowError && (err.status === 404 || err.status === 409)) {
          void quietRef.current();
        }
      } finally {
        busyRef.current = false;
        setBusy(false);
      }
    },
    [navigate, onUnauthorized],
  );

  const onSubmitForm = () => {
    if (!form || busyRef.current) {
      return;
    }
    const login = form.login.trim();
    const issue = newLoginIssue(login, people ?? []);
    if (issue) {
      setForm({ ...form, issue });
      return;
    }
    void act(
      async () =>
        proposalStartPath(
          await createPersonAddProposalFlow({ githubLogin: login, role: form.role }, { client }),
        ),
      (err) =>
        err instanceof FlowError && err.status === 409
          ? `${login} can't be added: they may already be on this gate. The list is being reloaded.`
          : errorMessage(err),
    );
  };

  const revoke = (credentialId: string) =>
    act(
      async () => proposalStartPath(await requestKeyRevokeFlow(credentialId, { client })),
      (err) =>
        err instanceof FlowError && (err.status === 404 || err.status === 409)
          ? "This key is already revoked or can't be revoked. The list is being reloaded."
          : errorMessage(err),
    );

  const warningFor = (credentialId: string) =>
    lastKeyWarning(
      credentialId,
      { keys: facts.keys ?? [], policy: facts.policy?.policy ?? null, people: error ? null : people },
      now(),
    );

  const onRevoke = (person: PersonEntry, key: CredentialSummary) => {
    const warning = warningFor(key.credential_id);
    if (!warning) {
      void revoke(key.credential_id);
      return;
    }
    const isSelf = person.person_id === session.person.person_id;
    setQuestion({
      credentialId: key.credential_id,
      owner: isSelf
        ? null
        : personName(person.person_id, { [person.person_id]: person.github_login }),
      warning,
    });
  };

  const onAllow = (person: PersonEntry) => {
    const base = facts.policy;
    const policy = base ? allowToRelease(base.policy, person.person_id) : null;
    if (!base || !policy) {
      return;
    }
    void act(async () => {
      const outcome = await submitPolicyChange(policy, base, { client, navigate });
      if (outcome.kind === "unauthorized") {
        onUnauthorized();
      } else if (outcome.kind === "stale") {
        setActionError(
          "The rules changed since this page loaded them, so nothing was started. The page is reloading; check it and try again.",
        );
        void load();
      } else if (outcome.kind === "failed") {
        setActionError(describePolicySubmitFailure(outcome.failure, outcome.message));
        void quietRef.current();
      }
      return null;
    }, errorMessage);
  };

  return (
    <>
      <PeopleScreen
        session={session}
        people={people}
        facts={facts}
        loading={loading}
        error={error}
        factsError={failed.keys || failed.policy ? "The keys or the rules didn't load, so some of this is missing." : null}
        actionError={actionError}
        now={now()}
        busy={busy}
        form={form}
        expanded={expanded}
        liveSlot={<LiveStatus status={liveStatus} />}
        onRefresh={() => void load()}
        onOpenForm={() => {
          setActionError(null);
          setForm(EMPTY_FORM);
        }}
        onFormChange={setForm}
        onSubmitForm={onSubmitForm}
        onCloseForm={() => setForm(null)}
        onToggleKeys={(personId) =>
          setExpanded((prev) => {
            const next = new Set(prev);
            if (!next.delete(personId)) {
              next.add(personId);
            }
            return next;
          })
        }
        onRevoke={onRevoke}
        onGetInviteLink={(person) => {
          if (person.added_by_proposal_id) {
            navigate(proposalPath(person.added_by_proposal_id));
          }
        }}
        onNewInviteLink={(person) =>
          void act(
            async () =>
              proposalStartPath(await createKeyEnrollProposalFlow(person.person_id, { client })),
            errorMessage,
          )
        }
        onAllow={onAllow}
      />
      <RevokeKeyDialog
        // A live update can change what the open question should say.
        question={
          question && {
            ...question,
            warning: warningFor(question.credentialId) ?? question.warning,
          }
        }
        busy={busy}
        onClose={() => setQuestion(null)}
        onConfirm={() => {
          if (question) {
            void revoke(question.credentialId).finally(() => setQuestion(null));
          }
        }}
      />
    </>
  );
}
