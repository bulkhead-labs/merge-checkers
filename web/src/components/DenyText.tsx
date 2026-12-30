import type { DenyView, OverruledDeny } from "../api/client";
import { formatWhen } from "../lib/keystate";
import { personName } from "../lib/prwords";

export interface DenyTextProps {
  deny: OverruledDeny | DenyView["items"][number];
  /** The pull request it is shown on; a deny can come from another one on its commit. */
  repo: string;
  number: number;
  names: Record<string, string> | null;
  /** What was denied, when it was this pull request. */
  what: "this" | "it";
}

/** "alice denied this at …": who and when. The reason is untrusted and stands apart. */
export function DenyText({ deny, repo, number, names, what }: DenyTextProps) {
  return (
    <>
      <bdi>{personName(deny.person_id, names)}</bdi>
      {deny.pr === number ? ` denied ${what} at ` : ` denied this commit on ${repo} #${deny.pr} at `}
      <time dateTime={deny.at}>{formatWhen(deny.at)}</time>
    </>
  );
}
