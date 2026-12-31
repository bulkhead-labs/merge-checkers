import type { PRSummary } from "../api/client";
import { TEST_IDS } from "../testids";
import { classifyRow, PR_BADGE_LABELS } from "../lib/prlist";
import {
  rowHasAIObjection,
  rowReason,
  rowReviewLabel,
  rowTitle,
  type PolicyKinds,
} from "../lib/prwords";
import { Link } from "./Link";
import { StatusBadge } from "./StatusBadge";
import { Words } from "./Words";

export interface PRRowHint {
  text: string;
  canSign: boolean;
}

export interface PRRowProps {
  item: PRSummary;
  href: string;
  policy?: PolicyKinds | null;
  names?: Record<string, string> | null;
  /** Optional viewer hint, used by the Overview list; rows without one look as before. */
  hint?: PRRowHint | null;
}

/**
 * One list row, shared by the pull request list and Home: title, repo and
 * number, badge, sentence, and Review when the row needs a decision.
 */
export function PRRow({ item, href, policy = null, names = null, hint = null }: PRRowProps) {
  const title = rowTitle(item);
  const cls = classifyRow(item);
  const reason = rowReason(item, policy, names);
  const needsDecision = cls.part === "needs";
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
          <StatusBadge status={cls.badge} label={PR_BADGE_LABELS[cls.badge]} />
        </span>
        <p className="pr-row-reason" data-testid={TEST_IDS.prRowReason}>
          <Words text={reason} />
        </p>
        {hint ? <p className="pr-row-hint">{hint.text}</p> : null}
      </div>
      {needsDecision ? (
        <Link to={href} className={reviewClass} aria-label={rowReviewLabel(item)}>
          Review
        </Link>
      ) : null}
    </li>
  );
}
