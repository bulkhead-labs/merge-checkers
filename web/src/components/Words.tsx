import type { ReactNode } from "react";
import type { Sentence } from "../lib/decisionbox";
import { CodeText } from "./CodeText";
import { Link } from "./Link";

/** One sentence. Untrusted parts are text nodes, each isolated in its own <bdi>. */
export function Words({ text }: { text: Sentence }): ReactNode {
  return text.map((word, index) =>
    typeof word === "string" ? (
      <CodeText key={index} text={word} />
    ) : "untrusted" in word ? (
      <bdi key={index}>{word.untrusted}</bdi>
    ) : (
      <Link key={index} to={word.link}>
        {word.text}
      </Link>
    ),
  );
}
