import type { PolicyCheck, PolicyDocument } from "../api/client";
import { personName } from "../lib/prwords";
import { gatedRepoList } from "../setup/steps";
import { validatePolicyDocument } from "./validate";

export type PolicyClassName = "ordinary" | "sensitive" | "privileged";
export const POLICY_CLASSES: readonly PolicyClassName[] = ["ordinary", "sensitive", "privileged"];

export function effectiveClassWeight(check: PolicyCheck, cls: PolicyClassName): number {
  return check.class_weights?.[cls] ?? check.weight;
}

export function requiredWeightTotal(policy: PolicyDocument, cls: PolicyClassName): number {
  let total = 0;
  for (const check of policy.checks) {
    if (check.mode === "required") {
      total += effectiveClassWeight(check, cls);
    }
  }
  return total;
}

export const UNPARSEABLE_ENDPOINT_HOST = "Unparseable base URL";

/** Parses only the host (and non-default port) from a model base URL. */
export function endpointHost(baseUrl: string): string {
  try {
    const url = new URL(baseUrl);
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      return UNPARSEABLE_ENDPOINT_HOST;
    }
    return url.host || UNPARSEABLE_ENDPOINT_HOST;
  } catch {
    return UNPARSEABLE_ENDPOINT_HOST;
  }
}

export type SummarySegment =
  | { text: string }
  | { code: string }
  | { link: { to: string; label: string } };

export interface SummaryLine {
  segments: SummarySegment[];
  tone?: "warning";
}

export type PolicySummaryResult =
  | { kind: "warning"; message: string }
  | { kind: "lines"; lines: SummaryLine[] };

export const POLICY_SUMMARY_WARNING =
  "This page can't put these rules in plain words. Read the details below.";
export const NO_REPOS_TEXT = "No repos are connected, so these rules don't apply to any pull request.";

const CHECKS_SHOWN = 6;
const PATHS_NAMED = 3;
const REPOS_NAMED = 5;
const NAMES_NAMED = 5;

function code(value: string): SummarySegment {
  return { code: value };
}

function text(value: string): SummarySegment {
  return { text: value };
}

function joinAnd(parts: string[]): string {
  if (parts.length <= 1) return parts[0] ?? "";
  return `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}`;
}

function namedList(values: string[], limit: number): string {
  if (values.length <= limit) return joinAnd(values);
  return `${values.slice(0, limit).join(", ")} and ${values.length - limit} more`;
}

function subjectSegments(policy: PolicyDocument, check: PolicyCheck): SummarySegment[] {
  if (check.kind === "llm") return [];
  // The legacy ci-workflow-edits check protects .github/workflows whatever
  // class_paths says, so a PR it objects to can be in any class.
  if (!check.rule) return [text("Workflow edits")];
  const paths = new Set<string>();
  for (const cls of check.rule.classes) {
    for (const path of policy.class_paths?.[cls] ?? []) paths.add(path);
  }
  const sorted = [...paths].sort();
  if (sorted.length === 1 && sorted[0] === ".github/workflows") return [text("Workflow edits")];
  if (sorted.length === 1) {
    return [text("Changes to the protected path "), code(sorted[0]!)];
  }
  const segments: SummarySegment[] = [text("Changes to ")];
  const named = sorted.slice(0, PATHS_NAMED);
  const hasMore = sorted.length > named.length;
  named.forEach((path, index) => {
    if (index > 0) segments.push(text(index === named.length - 1 && !hasMore ? " and " : ", "));
    segments.push(code(path));
  });
  if (hasMore) {
    const more = sorted.length - named.length;
    segments.push(text(` and ${more} more protected ${more === 1 ? "path" : "paths"}`));
  } else {
    segments.push(text(" protected paths"));
  }
  return segments;
}

/** The classes a PR this required check objects to can have. */
function checkClasses(check: PolicyCheck): PolicyClassName[] {
  if (check.kind === "llm" || !check.rule) return ["ordinary", "sensitive", "privileged"];
  return check.rule.classes.includes("sensitive") ? ["sensitive", "privileged"] : ["privileged"];
}

type CheckEffect = "held" | "needs-person" | "counts";

function checkEffect(policy: PolicyDocument, check: PolicyCheck): CheckEffect {
  let heldInAll = true;
  let holdsOrBlocksPassInAll = true;
  for (const cls of checkClasses(check)) {
    const weight = effectiveClassWeight(check, cls);
    const total = requiredWeightTotal(policy, cls);
    const thresholds = policy.thresholds[cls];
    if (!thresholds) throw new Error(`missing thresholds for ${cls}`);
    const holds = weight >= thresholds.hold;
    if (!holds) heldInAll = false;
    if (!holds && total - weight >= thresholds.pass) holdsOrBlocksPassInAll = false;
  }
  if (heldInAll) return "held";
  return holdsOrBlocksPassInAll ? "needs-person" : "counts";
}

function aiCheckLine(
  policy: PolicyDocument,
  check: PolicyCheck,
  effect: CheckEffect | "advisory",
): SummaryLine {
  const id = code(check.id);
  let segments: SummarySegment[];
  if (check.mode === "advisory") {
    segments = [
      text("AI check "),
      id,
      text(" is advisory: its objections are reported but don't hold a pull request."),
    ];
  } else if (effect === "held") {
    segments = [text("A pull request is held if AI check "), id, text(" objects.")];
  } else if (effect === "needs-person") {
    segments = [text("A pull request needs a person to release it if AI check "), id, text(" objects.")];
  } else {
    segments = [
      text("An objection from AI check "),
      id,
      text(" counts toward a hold. The weights and thresholds below decide if that is enough."),
    ];
  }
  const llm = check.llm;
  const endpoint = llm ? policy.models?.[llm.model] : undefined;
  if (!llm || !endpoint) throw new Error(`missing model endpoint for ${check.id}`);
  segments.push(
    text(" It sends code from the pull request to "),
    code(endpointHost(endpoint.base_url)),
    text(" (model "),
    code(endpoint.model),
    text(")."),
  );
  return { segments };
}

function ruleCheckLine(policy: PolicyDocument, check: PolicyCheck): SummaryLine {
  if (!check.rule && check.id !== "ci-workflow-edits") {
    return {
      segments: [
        text("This page doesn't know what rule check "),
        code(check.id),
        text(" does. Its settings are below."),
      ],
    };
  }
  const subject = subjectSegments(policy, check);
  if (check.mode === "advisory") {
    return {
      segments: [
        ...subject,
        text(" are reported by "),
        code(check.id),
        text(", which is advisory: what it finds doesn't hold a pull request."),
      ],
    };
  }
  const effect = checkEffect(policy, check);
  if (effect === "held") return { segments: [...subject, text(" are held.")] };
  if (effect === "needs-person") {
    return { segments: [...subject, text(" need a person to release them.")] };
  }
  return {
    segments: [
      ...subject,
      text(" count toward a hold. The weights and thresholds below decide if that is enough."),
    ],
  };
}

function checkLines(policy: PolicyDocument): SummaryLine[] {
  const requiredRules: PolicyCheck[] = [];
  const requiredAi: PolicyCheck[] = [];
  const advisory: PolicyCheck[] = [];
  for (const check of policy.checks) {
    if (check.mode === "advisory") advisory.push(check);
    else if (check.kind === "llm") requiredAi.push(check);
    else requiredRules.push(check);
  }
  const lines = [...requiredRules, ...requiredAi, ...advisory].map((check) => {
    if (check.kind === "llm") {
      const effect = check.mode === "advisory" ? "advisory" : checkEffect(policy, check);
      return aiCheckLine(policy, check, effect);
    }
    return ruleCheckLine(policy, check);
  });
  if (lines.length <= CHECKS_SHOWN) return lines;
  const more = lines.length - CHECKS_SHOWN;
  return [
    ...lines.slice(0, CHECKS_SHOWN),
    {
      segments: [
        text(
          more === 1
            ? "1 more check is listed under Checks."
            : `${more} more checks are listed under Checks.`,
        ),
      ],
    },
  ];
}

function releaseLines(
  policy: PolicyDocument,
  names: Record<string, string> | null,
): SummaryLine[] {
  const lines: SummaryLine[] = [];
  const required = policy.release.required;
  lines.push({
    segments: [
      text(
        required === 1
          ? "Releasing a pull request takes 1 person."
          : `Releasing a pull request takes ${required} different people.`,
      ),
    ],
  });
  const approvers = policy.release.approvers;
  const count = approvers.length;
  const noun = count === 1 ? "person" : "people";
  const verb = count === 1 ? "is" : "are";
  const releaseList =
    names === null
      ? `${count} ${noun} ${verb} on the release list.`
      : `${count} ${noun} ${verb} on the release list: ${namedList(
          approvers.map((id) => personName(id, names)),
          NAMES_NAMED,
        )}.`;
  lines.push({ segments: [text(releaseList)] });
  lines.push({
    segments: [
      text("Each of them needs a working key. "),
      { link: { to: "/people", label: "People" } },
      text(" shows who can release now."),
    ],
  });
  if (policy.release.allow_initiators) {
    lines.push({
      segments: [text("People on the list can release their own pull requests.")],
    });
    return lines;
  }
  lines.push({
    segments: [
      text("Nobody can release a pull request they opened, have commits in or approved on GitHub."),
    ],
  });
  if (required === count) {
    lines.push({
      segments: [
        text(
          required === 1
            ? "With only one person on the list, nobody can release a pull request that person opened, has commits in or approved."
            : "Everyone on the list has to sign, so nobody can release a pull request that any of them opened, has commits in or approved.",
        ),
      ],
    });
  }
  return lines;
}

function repoLine(repos: string[]): SummaryLine {
  if (repos.length === 1) {
    return { segments: [text("These rules apply to "), code(repos[0]!), text(".")] };
  }
  const shown = repos.slice(0, REPOS_NAMED);
  const segments: SummarySegment[] = [
    text(`The same rules apply to all ${repos.length} connected repos: `),
  ];
  shown.forEach((repo, index) => {
    if (index > 0) {
      segments.push(text(index === shown.length - 1 && repos.length <= shown.length ? " and " : ", "));
    }
    segments.push(code(repo));
  });
  if (repos.length > shown.length) {
    segments.push(text(` and ${repos.length - shown.length} more`));
  }
  segments.push(text("."));
  return { segments };
}

/** Whether the rules limit which key models count; the ids are technical details. */
export function keyModelsLine(aaguids: readonly string[]): string {
  if (aaguids.length === 0) return "Any (no list of allowed models)";
  return aaguids.length === 1
    ? "Only the 1 model listed under Technical details"
    : `Only the ${aaguids.length} models listed under Technical details`;
}

/**
 * Plain-words summary of a policy. Returns only the warning when the policy
 * does not validate (or the document is malformed), so a guess is never shown
 * as fact; otherwise the lines in reading order.
 */
export function policySummary(
  policy: PolicyDocument,
  names: Record<string, string> | null,
): PolicySummaryResult {
  try {
    if (!policy || validatePolicyDocument(policy).length > 0) {
      return { kind: "warning", message: POLICY_SUMMARY_WARNING };
    }
    const repos = gatedRepoList(policy);
    const lines: SummaryLine[] = [];
    if (repos.length === 0) {
      lines.push({
        tone: "warning",
        segments: [
          text(NO_REPOS_TEXT),
          text(" "),
          { link: { to: "/setup", label: "Open Setup" } },
        ],
      });
    }
    lines.push(...checkLines(policy));
    lines.push(...releaseLines(policy, names));
    lines.push({
      segments: [
        text(
          "When every check passes, no release is needed, unless someone denied the pull request. If a check can't finish, the pull request is held.",
        ),
      ],
    });
    if (repos.length > 0) lines.push(repoLine(repos));
    lines.push({
      segments: [
        text("This is what the gate decides. "),
        { link: { to: "/posture", label: "Status" } },
        text(" shows whether GitHub enforces it."),
      ],
    });
    return { kind: "lines", lines };
  } catch {
    return { kind: "warning", message: POLICY_SUMMARY_WARNING };
  }
}
