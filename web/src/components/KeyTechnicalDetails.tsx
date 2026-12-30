import type { CredentialSummary } from "../api/client";
import { FieldList } from "./FieldList";
import { keyLabel } from "./KeyType";
import { TechnicalDetails } from "./TechnicalDetails";

/** The raw fields of one person's keys, one entry per key, named as in the list above it. */
export function KeyTechnicalDetails({ keys }: { keys: CredentialSummary[] }) {
  return (
    <TechnicalDetails>
      <ul className="plain-list key-technical">
        {keys.map((key) => (
          <li key={key.credential_id}>
            <strong>{keyLabel(key)}</strong>
            <FieldList
              fields={[
                { label: "Credential ID", value: key.credential_id, mono: true },
                { label: "AAGUID", value: key.aaguid, mono: true },
                { label: "Algorithm", value: key.algorithm },
                { label: "Sign count", value: String(key.sign_count) },
              ]}
            />
          </li>
        ))}
      </ul>
    </TechnicalDetails>
  );
}
