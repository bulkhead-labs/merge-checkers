import type { ReleaseRequest, Session } from "../api/client";
import { denyCount, overruledIds, REASON_HIDDEN } from "../lib/denywords";
import { personName } from "../lib/prwords";
import { isComplete, isOver, isReleased, requestFacts, type Known } from "../lib/releasefacts";
import {
  hasMovedOn,
  hasSigned,
  isSigned,
  releaseActionRows,
  releaseBlock,
  releaseSentence,
} from "../lib/releasewords";
import { claimsNothing, type SigningFailureLine } from "../lib/signing";
import { textHasHiddenCharacters } from "../lib/text";
import type { LiveFeedStatus } from "../lib/useEvents";
import type { SigningStage } from "../lib/useReleaseSigning";
import { KeyConfirmation, type KeyWarning } from "./KeyConfirmation";
import { LIVE_UNHEALTHY_MESSAGE } from "./LiveStatus";
import { OverruledDenies } from "./OverruledDenies";

const GATE_CHECKS = "The gate checks again when you sign.";

export interface ReleaseConfirmationProps {
  request: ReleaseRequest;
  session: Session;
  names: Record<string, string> | null;
  /** The title on the page when the reader chose Release. It isn't signed. */
  title: string | null;
  /** What the page warned about then, and warns about now. */
  pageWarnings: string[];
  /** All that the page has been told. */
  known: Known;
  /** A reread found that the request would sign something else. */
  changed: boolean;
  /** The worse of the page's and the request's last reread. */
  reread: "ok" | "failed" | "chain_invalid";
  live: LiveFeedStatus;
  stage: SigningStage | null;
  failure: SigningFailureLine | null;
  /** An answer was lost and the request hasn't been read since. */
  unconfirmed: boolean;
  onConfirm: () => void;
  onClose: () => void;
  returnFocus?: () => HTMLElement | null;
}

/** The key confirmation for one release request. */
export function ReleaseConfirmation({
  request,
  session,
  names,
  title,
  pageWarnings,
  known,
  changed,
  reread,
  live,
  stage,
  failure,
  unconfirmed,
  onConfirm,
  onClose,
  returnFocus,
}: ReleaseConfirmationProps) {
  const { action, quorum } = request;
  const { person } = session;
  const id = request.release_request_id;
  const found = releaseBlock(request, { changed, known });
  // After a refusal the reads that follow may still say why.
  const block = stage === "checking" && found?.panel === "failure" ? null : found;
  // Another answer can know of a signature, a release or a new decision before the request does.
  const signed = isSigned(request, known);
  const released = isReleased(known, action.decision);
  const signers = [...new Set(request.approvals.map((approval) => approval.person_id))];
  const missing = quorum.required_people - quorum.approved_people;
  const moreToSign = missing > (signed ? 0 : 1);
  const { lead, pull, branch, commit, overrules } = releaseSentence(action, moreToSign);

  const denies = overruledIds(action).length;
  const overruling =
    denies > 0 ? ` and overrule ${denies === 1 ? "the deny" : denyCount(denies)}` : "";

  const warnings: KeyWarning[] = [
    ...(live === "unhealthy" || reread === "chain_invalid"
      ? [{ id: "event-log", tone: "bad" as const, content: LIVE_UNHEALTHY_MESSAGE }]
      : []),
    ...[
      ...pageWarnings,
      ...(textHasHiddenCharacters(`${action.org}/${action.repo}`)
        ? ["The repository name has hidden or direction-changing characters."]
        : []),
      ...(textHasHiddenCharacters(action.base_ref)
        ? ["The branch name has hidden or direction-changing characters."]
        : []),
      ...(request.overrules.some((deny) => textHasHiddenCharacters(deny.reason))
        ? [REASON_HIDDEN]
        : []),
    ].map((content) => ({ id: content, tone: "warning" as const, content })),
  ];

  const outdated =
    failure !== null &&
    claimsNothing(failure.kind) &&
    (isComplete(request) || released || signed || hasMovedOn(request, known) || isOver(known, id));
  const notReloaded = failure?.reloaded === "failed" && !released && !signed;
  const error =
    failure && !outdated
      ? `${failure.message}${
          notReloaded
            ? " We couldn't load the latest state. Close this and use Refresh before you try again."
            : ""
        }`
      : null;
  const message = (
    <>
      {block ? (
        <p className={`key-confirmation-block tone-${block.tone}`}>
          {[block.text, block.advice].filter(Boolean).join(" ")}
        </p>
      ) : (
        <>
          {live === "off" ? (
            <p className="hint">
              Live updates are off, so this page may not notice a change. {GATE_CHECKS}
            </p>
          ) : null}
          {reread === "failed" && !notReloaded ? (
            <p className="hint">Couldn&apos;t check for changes. {GATE_CHECKS}</p>
          ) : null}
        </>
      )}
    </>
  );

  return (
    <KeyConfirmation
      title={
        title ? (
          <>
            Release “<bdi>{title}</bdi>”{overruling}?
          </>
        ) : (
          <>
            Release{" "}
            <bdi>
              {action.repo} #{action.pr}
            </bdi>
            {overruling}?
          </>
        )
      }
      sentence={
        <>
          {lead}{" "}
          <bdi>
            <strong>{pull}</strong>
          </bdi>{" "}
          merge
          {branch ? (
            <>
              {" "}
              into{" "}
              <bdi>
                <strong>{branch}</strong>
              </bdi>
            </>
          ) : null}
          .{overrules ? ` ${overrules}` : ""}
        </>
      }
      warnings={warnings}
      points={[
        <>
          This covers commit <span className="mono">{commit}</span> only. If the code or the rules
          change, it is checked again.
        </>,
        // The count is out of date without the reader's own signature, once another
        // request released it, or when the gate refused the signature.
        ...(quorum.required_people > 1 &&
        signed === hasSigned(request, person.person_id) &&
        (isComplete(request) || !(released || requestFacts(known, id)?.refused))
          ? [
              <>
                {quorum.approved_people} of {quorum.required_people} people have signed
                {signers.length === 0 ? "." : ": "}
                {signers.map((id, index) => (
                  <bdi key={id}>
                    {index > 0 ? ", " : ""}
                    {personName(id, names, person.person_id)}
                  </bdi>
                ))}
              </>,
            ]
          : []),
        <>
          It is recorded as <bdi>{person.github_login}</bdi>.
        </>,
        ...(denies > 0 ? [<>Both decisions stay in the activity log.</>] : []),
      ]}
      signs={{
        rows: releaseActionRows(action),
        text: request.display,
        digest: request.digest,
      }}
      error={error}
      message={message}
      phase={block ? "blocked" : (stage ?? (unconfirmed ? "blocked" : "ready"))}
      actionLabel={denies > 0 ? "Overrule with your key" : "Release with your key"}
      onConfirm={onConfirm}
      onClose={onClose}
      returnFocus={returnFocus}
    >
      <OverruledDenies request={request} names={names} />
    </KeyConfirmation>
  );
}
