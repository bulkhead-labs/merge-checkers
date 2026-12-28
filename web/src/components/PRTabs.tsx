import { TEST_IDS } from "../testids";
import { Link } from "./Link";

export interface PRTabsProps {
  current: "needs-release" | "all";
}

/** The two pull request list routes; links with aria-current, not tab roles. */
export function PRTabs({ current }: PRTabsProps) {
  return (
    <nav className="pr-tabs" aria-label="Pull request lists" data-testid={TEST_IDS.prTabs}>
      <Link to="/holds" current={current === "needs-release"}>
        Needs release
      </Link>
      <Link to="/prs" current={current === "all"}>
        All
      </Link>
    </nav>
  );
}
