import type { CredentialSummary, PersonEntry, PolicyReleaseRule } from "../api/client";
import { keyState } from "../lib/keystate";
import { personName } from "../lib/prwords";
import { hasAdminRole, togglePersonId } from "../policy/people";

export interface PersonPickerProps {
  legend: string;
  hint?: string;
  people: PersonEntry[];
  /** Null when the keys didn't load; the picker then says nothing about keys. */
  keys: CredentialSummary[] | null;
  release: PolicyReleaseRule | null;
  now: number;
  /** Ids on the form, in order. */
  selected: string[];
  /** Ids in the policy this form started from; they stay listed when unticked. */
  loaded: string[];
  adminsOnly?: boolean;
  disabled?: boolean;
  testId: string;
  onChange?: (ids: string[]) => void;
}

interface Option {
  id: string;
  label: string;
  tags: string[];
}

function pickerOptions({
  people,
  keys,
  release,
  now,
  selected,
  loaded,
  adminsOnly,
}: PersonPickerProps): Option[] {
  const names: Record<string, string> = {};
  for (const person of people) {
    names[person.person_id] = person.github_login;
  }
  const byId = new Map(people.map((person) => [person.person_id, person]));
  const offered = people
    .filter((person) => !adminsOnly || hasAdminRole(person))
    .map((person) => person.person_id)
    .sort((a, b) => personName(a, names).localeCompare(personName(b, names), "en"));
  const kept = [...loaded, ...selected].filter((id) => !offered.includes(id));
  return [...offered, ...new Set(kept)].map((id) => {
    const person = byId.get(id);
    if (!person) {
      return { id, label: personName(id, names), tags: ["not on the People list"] };
    }
    const tags = [hasAdminRole(person) ? "Admin" : "Member"];
    if (adminsOnly && !hasAdminRole(person)) {
      tags.push("not an Admin, so the gate will refuse this list");
    }
    const usable = keys?.some(
      (key) => key.person.person_id === id && keyState(key, release, now) === "usable",
    );
    if (usable === false) {
      tags.push("no usable key yet");
    }
    return { id, label: personName(id, names), tags };
  });
}

/** Ticks people by GitHub login; the form still holds their ids, in order. */
export function PersonPicker(props: PersonPickerProps) {
  const { legend, hint, selected, loaded, disabled, testId, onChange } = props;
  return (
    <fieldset className="choice-group person-picker" data-testid={testId}>
      <legend>{legend}</legend>
      {hint ? <p className="hint">{hint}</p> : null}
      {pickerOptions(props).map((option) => (
        <label className="choice-label person-option" key={option.id}>
          <input
            type="checkbox"
            value={option.id}
            checked={selected.includes(option.id)}
            disabled={disabled}
            onChange={() => onChange?.(togglePersonId(selected, option.id, loaded))}
          />
          <span>
            <strong>{option.label}</strong>{" "}
            <span className="person-option-tags">{option.tags.join(" · ")}</span>
          </span>
        </label>
      ))}
    </fieldset>
  );
}
