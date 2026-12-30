import type { ReactNode } from "react";
import { TEST_IDS } from "../testids";
import { Details } from "./Details";

export interface TechnicalDetailsProps {
  children: ReactNode;
  testId?: string;
}

/**
 * The one place for hashes, ids and raw fields. It always starts closed and
 * its summary never changes, so an error, a warning or anything a person must
 * read before signing goes outside it.
 */
export function TechnicalDetails({ children, testId = TEST_IDS.technicalDetails }: TechnicalDetailsProps) {
  return (
    <Details summary="Technical details" className="technical-details" testId={testId}>
      {children}
    </Details>
  );
}
