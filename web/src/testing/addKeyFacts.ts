/** Good answers for adding a key on My keys, for the #369 tests. */
import type {
  AddKeyBeginResponse,
  AddKeyConfirmResponse,
  CredentialSummary,
  EnrollRegisterResponse,
  PolicyDocument,
  PolicyView,
  Proposal,
  ProposalSummary,
} from "../api/client";
import { firstInstallPolicy } from "../policy/setup";
import { PERSON_ID, SESSION } from "./gate";

/** The time and person of readFactRows.ts, which uses this file. */
export const NOW = Date.UTC(2026, 11, 28, 12);
const BOB = "per_" + "b".repeat(32);
export const REQUEST_ID = "prp_" + "e".repeat(32);
export const at = (minutes: number) => new Date(NOW + minutes * 60_000).toISOString();

export const KEY: CredentialSummary = {
  credential_id: "KeyOne",
  person: { person_id: PERSON_ID, github_login: "alice" },
  algorithm: "ES256",
  aaguid: "01020304050607080102030405060708",
  backup_eligible: false,
  sign_count: 1,
  enrolled_at: "2026-12-20T12:00:00Z",
  usable_after: "2026-12-20T12:00:00Z",
  status: "active",
  revoked_at: null,
};
/** The key the prompts make by default, as the gate stores it. */
export const NEW_KEY: CredentialSummary = {
  ...KEY,
  credential_id: "NewKey",
  enrolled_at: at(0),
  usable_after: at(0),
};

export function rules(
  governance: PolicyDocument["governance"] = {},
  release: Partial<PolicyDocument["release"]> = {},
): PolicyView {
  const base = firstInstallPolicy(PERSON_ID);
  return {
    policy: { ...base, governance, release: { ...base.release, ...release } },
    policy_hash: "a".repeat(64),
    policy_seq: 3,
  };
}

/** The request as begin gives it: without `approvals`, which only getProposal has. */
export function request(change: Partial<ProposalSummary> = {}): ProposalSummary {
  return {
    proposal_id: REQUEST_ID,
    action: {
      action: "key.enroll",
      org: SESSION.org,
      base_policy_hash: "a".repeat(64),
      applies_at: NOW / 1000,
      nonce: "bm9uY2U",
      expires: NOW / 1000 + 86400,
      person_id: PERSON_ID,
    },
    digest: "RequestDigest",
    display: "key.enroll alice",
    base_policy_hash: "a".repeat(64),
    applies_at: at(0),
    expires_at: at(24 * 60),
    created_at: at(0),
    status: "applied",
    quorum: { required_people: 1, approved_people: 1, satisfied: true },
    approve_url: `/proposals/${REQUEST_ID}`,
    effect: { kind: "neutral", egress: false, waits: false, delay_seconds: 0 },
    ...change,
  };
}

export const PENDING = {
  status: "pending",
  quorum: { required_people: 1, approved_people: 0, satisfied: false },
} as const;

const signedBy = (person_id: string, minutes: number) => ({
  person_id,
  credential_id: "KeyOne",
  signed_at: at(minutes),
  seq: 40,
});
/** What getProposal says about the request. */
export function fullRequest(change: Partial<Proposal> = {}, approvers: string[] = []): Proposal {
  return {
    ...request(),
    approvals: approvers.map((person) => signedBy(person, -5)),
    ...change,
  };
}
export const REJECTION = signedBy(BOB, -10);

/** The step that signs `key.add`, or the request itself when it is still pending. */
export function beginAnswer(
  change: Partial<ProposalSummary> = {},
  confirm: Partial<NonNullable<AddKeyBeginResponse["confirm"]>> = {},
): AddKeyBeginResponse {
  const proposal = request(change);
  const pending = proposal.status === "pending";
  return {
    proposal,
    confirm: {
      display: pending ? proposal.display : "key.add alice",
      expires_at: at(5),
      options: {
        challenge: pending ? proposal.digest : "AddDigest",
        rp_id: "gate.example",
        timeout_ms: 60_000,
        user_verification: "required",
        allow_credential_ids: ["SessionKey"],
      },
      ...confirm,
    },
  };
}

export const WINDOW: AddKeyConfirmResponse = {
  proposal_id: REQUEST_ID,
  expires_at: at(10),
  options: {
    challenge: "NewKeyChallenge",
    rp_id: "gate.example",
    rp_name: "Merge Checkers",
    user_id: "dXNlcg",
    user_name: "alice",
    user_display_name: "alice",
    timeout_ms: 60_000,
    attestation: "none",
    resident_key: "required",
    user_verification: "required",
    exclude_credential_ids: ["KeyOne"],
  },
};

/** finish's answer when it added the key. */
export const finished = (credential: CredentialSummary): EnrollRegisterResponse => ({
  person: SESSION.person,
  credential,
});

/** The gate's own texts (internal/api/httpapi/addkey.go and enroll.go). */
export const RESTART =
  "There is no open step for adding a key here: it ran out, was already used or was started somewhere else. Start again.";
export const SYNCED_REFUSED =
  "This key is a synced passkey, and the current policy doesn't allow synced passkeys. Use a hardware or device-bound key, or ask an admin to allow synced passkeys.";
export const MODEL_REFUSED = "The current policy doesn't allow this kind of key. Try another key.";
export const KEY_WAITS =
  "The key you signed in with is still waiting before it can be used. Sign in with another key, or wait.";
