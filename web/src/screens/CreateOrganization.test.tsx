import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { ApiClient } from "../api/client";
import type { WebAuthnClient } from "../auth/webauthn";
import { TEST_IDS } from "../testids";
import {
  CREATE_ORG_COPY,
  CreateOrganizationPage,
  clearsStaleSetupCode,
  createOrgBootPlan,
  invalidSetupStage,
} from "./CreateOrganization";

const TOKEN = "A".repeat(43);
const CODE = "ABCD-EFGH-JKMN-PQRS-TVWX";

describe("S-259 create organization boot and claimed gate states", () => {
  it("shows This gate is already set up for a claimed gate, including with a code in the link", () => {
    const html = renderToStaticMarkup(
      <CreateOrganizationPage
        client={{} as ApiClient}
        webauthn={{} as WebAuthnClient}
        storage={null}
        hash={`#code=${CODE}`}
        gateClaimed={true}
      />,
    );
    expect(html).toContain(TEST_IDS.createOrg);
    expect(html).toContain(CREATE_ORG_COPY.alreadySetUp);
    expect(html).toContain(`data-testid="${TEST_IDS.createOrgSignInButton}"`);
    expect(html).not.toContain(TEST_IDS.createOrgCodeInput);
    expect(html).not.toContain(CREATE_ORG_COPY.invalidCode);
  });

  it("maps an invalid used code on a claimed gate to the already-set-up stage", () => {
    expect(invalidSetupStage(true, CREATE_ORG_COPY.invalidCode)).toEqual({ kind: "claimed" });
    expect(invalidSetupStage(false, CREATE_ORG_COPY.invalidCode)).toEqual({
      kind: "code",
      error: CREATE_ORG_COPY.invalidCode,
      busy: false,
    });
  });

  it("never inspects or clears an ordinary stored invite on /create-organization", () => {
    expect(createOrgBootPlan(TOKEN, false, false)).toEqual({ kind: "code" });
    expect(createOrgBootPlan(TOKEN, false, true)).toEqual({ kind: "code" });
    expect(createOrgBootPlan(TOKEN, true, false)).toEqual({ kind: "claimed" });
    expect(clearsStaleSetupCode(TOKEN, false)).toBe(false);
    expect(clearsStaleSetupCode(TOKEN, true)).toBe(false);

    expect(createOrgBootPlan(CODE.replace(/-/g, ""), false, false)).toEqual({
      kind: "inspect",
      token: CODE.replace(/-/g, ""),
    });
    expect(createOrgBootPlan(CODE.replace(/-/g, ""), false, true)).toEqual({
      kind: "redeem",
      token: CODE.replace(/-/g, ""),
    });
    expect(clearsStaleSetupCode(CODE, true)).toBe(true);
  });
});
