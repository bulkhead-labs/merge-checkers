import type { PRSummary } from "../api/client";
import { TEST_IDS } from "../testids";
import {
  rowBadgeStatus,
  rowHasAIObjection,
  rowNeedsRelease,
  rowReason,
  rowReviewLabel,
  rowTitle,
  type PolicyKinds,
} from "../lib/prwords";
import { CodeText } from "./CodeText";
import { Link } from "./Link";
import { StatusBadge } from "./StatusBadge";

export interface PRRowHint {
  text: string;
  canSign: boolean;
}

export interface PRRowProps {
  item: PRSummary;
  href: string;
  policy?: PolicyKinds | null;
  /** Optional viewer hint, used by the Overview list; rows without one look as before. */
  hint?: PRRowHint | null;
}

/**
 * One list row, shared by /holds and /prs: title, state, reason in words, and
 * a "Review and release" link when the pull request needs a release.
 */
export function PRRow({ item, href, policy = null, hint = null }: PRRowProps) {
  const title = rowTitle(item);
  const reason = rowReason(item, policy);
  const needsRelease = rowNeedsRelease(item);
  const reviewClass =
    rowHasAIObjection(item, policy) || (hint !== null && !hint.canSign)
      ? "button button-secondary"
      : "button button-primary";
  return (
    <li className="pr-row">
      <div className="pr-row-main">
        <Link to={href} className="pr-row-title">
          <span className="pr-row-name">
            <bdi>{title}</bdi>
          </span>
          <span className="pr-row-repo mono">
            {item.repo} #{item.number}
          </span>
        </Link>
        <span className="pr-row-state">
          <StatusBadge status={rowBadgeStatus(item)} />
        </span>
        <p className="pr-row-reason" data-testid={TEST_IDS.prRowReason}>
          <CodeText text={reason} />
        </p>
        {hint ? <p className="pr-row-hint">{hint.text}</p> : null}
      </div>
      {needsRelease ? (
        <Link to={href} className={reviewClass} aria-label={rowReviewLabel(item)}>
          Review and release
        </Link>
      ) : null}
    </li>
  );
}
