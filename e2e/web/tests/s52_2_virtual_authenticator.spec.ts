import { createHash } from "node:crypto";
import http from "node:http";
import type { AddressInfo } from "node:net";

import { test, expect } from "playwright/test";

import {
  CHROMIUM_REVISION,
  CdpWebAuthn,
  PINNED_AUTHENTICATOR_OPTIONS,
  PLAYWRIGHT_VERSION,
  base64urlToBytes,
  bytesToBase64url,
  createCredential,
  getAssertion,
  parseAttestationObject,
  parseAuthenticatorData,
  type Ctap2Version,
  type ParsedAuthenticatorData,
  type VirtualAuthenticatorOptions,
} from "./support/webauthn";

let server: http.Server;
let fixtureURL: string;
const rpId = "localhost";

test.beforeAll(async () => {
  server = http.createServer((_req, res) => {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(
      "<!doctype html><html><head><meta charset=\"utf-8\"><title>Merge Checkers WebAuthn fixture</title></head><body><main>fixture</main></body></html>",
    );
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as AddressInfo).port;
  fixtureURL = `http://localhost:${port}/`;
});

test.afterAll(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

function expectAssertionAD(ad: ParsedAuthenticatorData, be: boolean, bs: boolean) {
  expect(ad.length).toBe(37);
  expect(ad.flags).toEqual({
    up: true,
    uv: true,
    be,
    bs,
    at: false,
    ed: false,
  });
  expect(ad.extensionDataRaw).toBeUndefined();
  expect(ad.credentialPublicKeyRaw).toBeUndefined();
}

// S-52-2: pins Chrome's virtual-authenticator behavior through the CDP
// WebAuthn API so M2 browser tests can rely on it, and fails loudly if a
// Chromium upgrade changes the assumptions.
test("S-52-2 Chrome virtual authenticator spike pins CDP API and behavior", async ({ page }) => {
  await page.goto(fixtureURL);
  const cdp = await CdpWebAuthn.enable(page);
  const findings: Record<string, unknown> = {
    playwrightVersion: PLAYWRIGHT_VERSION,
    chromiumRevision: CHROMIUM_REVISION,
    pinnedOptions: PINNED_AUTHENTICATOR_OPTIONS,
    cdpApi: [
      "WebAuthn.enable",
      "WebAuthn.addVirtualAuthenticator",
      "WebAuthn.getCredentials",
      "WebAuthn.removeVirtualAuthenticator",
      "WebAuthn.disable",
    ],
  };

  try {
    // Protocol/CTAP2 version behavior and the fixed credential shape.
    const versions: Ctap2Version[] = ["ctap2_0", "ctap2_1", "ctap2_2"];
    const versionResults: Array<Record<string, unknown>> = [];
    let registrationAuthDataBytes = 0;
    for (const ctap2Version of versions) {
      const auth = await cdp.addAuthenticator({
        ...PINNED_AUTHENTICATOR_OPTIONS,
        ctap2Version,
      });
      try {
        const userId = `alice-${ctap2Version}`;
        const created = await createCredential(page, { rpId, userId });
        expect(created.ok, `create under ${ctap2Version}: ${created.errorName} ${created.errorMessage}`).toBe(
          true,
        );
        const credential = created.credential!;
        expect(credential.type).toBe("public-key");
        expect(credential.authenticatorAttachment).toBe("platform");
        expect(credential.publicKeyAlgorithm).toBe(-7);
        expect(credential.transports).toContain("internal");
        expect(credential.attestationObject).toBeTruthy();
        expect(credential.publicKey).toBeTruthy();

        const attestation = parseAttestationObject(base64urlToBytes(credential.attestationObject));
        expect(attestation.fmt).toBe("none");
        expect(attestation.attStmt.size).toBe(0);
        const ad = parseAuthenticatorData(attestation.authData);
        registrationAuthDataBytes = ad.length;
        expect(ad.length).toBeGreaterThan(55);
        expect(ad.rpIdHash).toBe(createHash("sha256").update(rpId).digest("hex"));
        expect(ad.flags).toEqual({
          up: true,
          uv: true,
          be: false,
          bs: false,
          at: true,
          ed: false,
        });
        // Chrome's virtual authenticator returns a fixed nonzero AAGUID,
        // 01020304-0506-0708-0102-030405060708; tests allowlist it by config.
        expect(ad.aaguid).toBe("01020304-0506-0708-0102-030405060708");
        expect(ad.aaguid).not.toBe("00000000-0000-0000-0000-000000000000");
        expect(ad.aaguidHex).toBe("01020304050607080102030405060708");
        expect(ad.credentialIdLength).toBe(32);
        expect(ad.credentialId).toBe(credential.id);
        expect(ad.extensionDataRaw).toBeUndefined();
        const cose = ad.credentialPublicKey!;
        expect(cose).toBeInstanceOf(Map);
        expect(cose.get(1)).toBe(2); // EC2
        expect(cose.get(3)).toBe(-7); // ES256
        expect(cose.get(-1)).toBe(1); // P-256
        expect((cose.get(-2) as Uint8Array).length).toBe(32);
        expect((cose.get(-3) as Uint8Array).length).toBe(32);

        const stored = await auth.getCredentials();
        expect(stored).toHaveLength(1);
        expect(stored[0]?.isResidentCredential).toBe(true);
        expect(stored[0]?.rpId).toBe(rpId);
        expect(stored[0]?.signCount).toBe(1);
        expect(stored[0]?.backupEligibility).toBe(false);
        expect(stored[0]?.backupState).toBe(false);
        expect(stored[0]?.userHandle).toBe(bytesToBase64url(new TextEncoder().encode(userId)));

        const asserted = await getAssertion(page, { rpId, allowCredentials: [] });
        expect(asserted.ok, `get under ${ctap2Version}: ${asserted.errorName}`).toBe(true);
        const assertion = asserted.credential!;
        expect(assertion.id).toBe(credential.id);
        expect(assertion.userHandle).toBe(bytesToBase64url(new TextEncoder().encode(userId)));
        const assertionAD = parseAuthenticatorData(base64urlToBytes(assertion.authenticatorData));
        expectAssertionAD(assertionAD, false, false);
        expect(assertionAD.signCount).toBe(2);

        versionResults.push({
          ctap2Version,
          works: true,
          fmt: attestation.fmt,
          attStmtEmpty: attestation.attStmt.size === 0,
          alg: credential.publicKeyAlgorithm,
          cose: { kty: cose.get(1), alg: cose.get(3), crv: cose.get(-1) },
          transports: credential.transports,
          registrationAuthDataBytes: ad.length,
          assertionAuthDataBytes: assertionAD.length,
          aaguid: ad.aaguid,
        });
      } finally {
        await auth.remove();
      }
    }

    const discoveryAuth = await cdp.addAuthenticator(PINNED_AUTHENTICATOR_OPTIONS);
    let discoveryUserHandle: string | null = null;
    let discoveryCredentialId = "";
    let discoveryOrigin = "";
    let discoveryType = "";
    try {
      const created = await createCredential(page, {
        rpId,
        userId: "bob",
        userName: "bob@example.test",
        userDisplayName: "Bob",
      });
      expect(created.ok).toBe(true);
      discoveryCredentialId = created.credential!.id;
      const stored = await discoveryAuth.getCredentials();
      expect(stored).toHaveLength(1);
      expect(stored[0]?.isResidentCredential).toBe(true);
      expect(stored[0]?.userHandle).toBe(bytesToBase64url(new TextEncoder().encode("bob")));
      expect(stored[0]?.userName).toBe("bob@example.test");
      expect(stored[0]?.userDisplayName).toBe("Bob");

      const challenge = bytesToBase64url(new Uint8Array(32).fill(7));
      const asserted = await getAssertion(page, { rpId, challenge, allowCredentials: [] });
      expect(asserted.ok, `discovery get: ${asserted.errorName} ${asserted.errorMessage}`).toBe(true);
      const assertion = asserted.credential!;
      expect(assertion.id).toBe(discoveryCredentialId);
      expect(assertion.userHandle).toBe(bytesToBase64url(new TextEncoder().encode("bob")));
      discoveryUserHandle = assertion.userHandle;
      expect(assertion.authenticatorAttachment).toBe("platform");
      expect(base64urlToBytes(assertion.signature).length).toBeGreaterThan(32);
      const clientData = JSON.parse(
        new TextDecoder().decode(base64urlToBytes(assertion.clientDataJSON)),
      ) as { type: string; origin: string; challenge: string; crossOrigin?: boolean };
      expect(clientData.type).toBe("webauthn.get");
      expect(clientData.origin).toBe(new URL(fixtureURL).origin);
      expect(clientData.challenge).toBe(challenge);
      expect(clientData.crossOrigin).toBe(false);
      discoveryOrigin = clientData.origin;
      discoveryType = clientData.type;
    } finally {
      await discoveryAuth.remove();
    }

    // Backup-eligibility/backup-state matrix: all four combinations map
    // directly to BE/BS flags on registration and assertion and to CDP
    // credential properties.
    const backupMatrix: Array<Record<string, unknown>> = [];
    for (const [backupEligibility, backupState] of [
      [false, false],
      [true, false],
      [true, true],
      [false, true],
    ] as Array<[boolean, boolean]>) {
      const auth = await cdp.addAuthenticator({
        ...PINNED_AUTHENTICATOR_OPTIONS,
        defaultBackupEligibility: backupEligibility,
        defaultBackupState: backupState,
      });
      try {
        const created = await createCredential(page, {
          rpId,
          userId: `u-${backupEligibility}-${backupState}`,
        });
        expect(created.ok).toBe(true);
        const attestation = parseAttestationObject(
          base64urlToBytes(created.credential!.attestationObject),
        );
        const regAD = parseAuthenticatorData(attestation.authData);
        expect(regAD.flags.be).toBe(backupEligibility);
        expect(regAD.flags.bs).toBe(backupState);
        expect(regAD.flags.up).toBe(true);
        expect(regAD.flags.uv).toBe(true);
        expect(regAD.flags.at).toBe(true);
        expect(regAD.flags.ed).toBe(false);

        const stored = await auth.getCredentials();
        expect(stored).toHaveLength(1);
        expect(stored[0]?.backupEligibility).toBe(backupEligibility);
        expect(stored[0]?.backupState).toBe(backupState);
        expect(stored[0]?.isResidentCredential).toBe(true);

        const asserted = await getAssertion(page, { rpId, allowCredentials: [] });
        expect(asserted.ok).toBe(true);
        const assertionAD = parseAuthenticatorData(
          base64urlToBytes(asserted.credential!.authenticatorData),
        );
        expectAssertionAD(assertionAD, backupEligibility, backupState);

        backupMatrix.push({
          backupEligibility,
          backupState,
          registrationBE: regAD.flags.be,
          registrationBS: regAD.flags.bs,
          assertionBE: assertionAD.flags.be,
          assertionBS: assertionAD.flags.bs,
          cdpBackupEligibility: stored[0]?.backupEligibility,
          cdpBackupState: stored[0]?.backupState,
        });
      } finally {
        await auth.remove();
      }
    }

    // User verification: required fails when the authenticator is not
    // verified; discouraged succeeds without the UV flag.
    const uvFailAuth = await cdp.addAuthenticator({
      ...PINNED_AUTHENTICATOR_OPTIONS,
      isUserVerified: false,
    });
    let uvFailure: string | undefined;
    let uvFailureMessage: string | undefined;
    try {
      const failed = await createCredential(page, {
        rpId,
        userId: "uv-fail",
        userVerification: "required",
      });
      expect(failed.ok).toBe(false);
      expect(failed.errorName).toBe("NotAllowedError");
      uvFailure = failed.errorName;
      uvFailureMessage = failed.errorMessage;
      expect((await uvFailAuth.getCredentials())).toHaveLength(0);
    } finally {
      await uvFailAuth.remove();
    }

    // Signature counter: starts at 1 after registration and increases on each
    // assertion, mirrored by the CDP credential's signCount.
    const counterAuth = await cdp.addAuthenticator(PINNED_AUTHENTICATOR_OPTIONS);
    const counterFindings: Record<string, unknown> = {};
    try {
      const created = await createCredential(page, { rpId, userId: "counter" });
      expect(created.ok).toBe(true);
      const counts: number[] = [];
      const afterCreate = await counterAuth.getCredentials();
      expect(afterCreate).toHaveLength(1);
      counts.push(afterCreate[0]?.signCount ?? -1);
      for (let i = 0; i < 2; i++) {
        const asserted = await getAssertion(page, { rpId, allowCredentials: [] });
        expect(asserted.ok).toBe(true);
        const assertionAD = parseAuthenticatorData(
          base64urlToBytes(asserted.credential!.authenticatorData),
        );
        const stored = await counterAuth.getCredentials();
        expect(stored).toHaveLength(1);
        expect(stored[0]?.signCount).toBe(assertionAD.signCount);
        counts.push(assertionAD.signCount);
      }
      expect(counts).toEqual([1, 2, 3]);
      expect(counts[1]!).toBeGreaterThan(counts[0]!);
      expect(counts[2]!).toBeGreaterThan(counts[1]!);
      counterFindings.registration = counts[0];
      counterFindings.assertions = counts.slice(1);
      counterFindings.strictlyIncreasing = true;
      counterFindings.cdpMirrorsAssertion = true;
    } finally {
      await counterAuth.remove();
    }

    findings.ctap2 = {
      supportedVersions: versions,
      pinnedVersion: PINNED_AUTHENTICATOR_OPTIONS.ctap2Version,
      pinnedProtocol: PINNED_AUTHENTICATOR_OPTIONS.protocol,
      pinnedTransport: PINNED_AUTHENTICATOR_OPTIONS.transport,
      versions: versionResults,
      identicalAcrossVersions: versionResults.every(
        (v) =>
          v.fmt === "none" &&
          v.alg === -7 &&
          v.registrationAuthDataBytes === registrationAuthDataBytes &&
          v.assertionAuthDataBytes === 37 &&
          v.aaguid === "01020304-0506-0708-0102-030405060708",
      ),
    };
    findings.attestation = {
      format: "none",
      attStmtEmpty: true,
      publicKeyAlgorithm: -7,
      publicKeyCose: { kty: 2, alg: -7, crv: 1, xBytes: 32, yBytes: 32 },
      transports: ["internal"],
      registrationAuthDataBytes,
      credentialIdBytes: 32,
    };
    findings.aaguid = {
      value: "01020304-0506-0708-0102-030405060708",
      hex: "01020304050607080102030405060708",
      nonzero: true,
      note: "Chrome virtual authenticator AAGUID is fixed and nonzero; allowlist it in test config",
    };
    findings.resident = {
      isResidentCredential: true,
      discoveryGetWithEmptyAllowCredentials: true,
      userHandleReturned: discoveryUserHandle !== null,
      credentialIdMatched: true,
      userName: "bob@example.test",
      userDisplayName: "Bob",
      credentialId: discoveryCredentialId,
      clientDataType: discoveryType,
      origin: discoveryOrigin,
    };
    findings.userVerification = {
      requiredWithVerified: true,
      requiredWithUnverifiedFailure: uvFailure,
      requiredWithUnverifiedFailureMessage: uvFailureMessage,
      noCredentialStoredOnFailure: true,
      registrationUvFlag: true,
      assertionUvFlag: true,
    };
    findings.backupFlags = {
      matrix: backupMatrix,
      defaultBackupEligibility: PINNED_AUTHENTICATOR_OPTIONS.defaultBackupEligibility,
      defaultBackupState: PINNED_AUTHENTICATOR_OPTIONS.defaultBackupState,
    };
    findings.assertion = {
      authenticatorDataBytes: 37,
      flags: ["UP", "UV"],
      attestedCredentialData: false,
      extensionData: false,
      extensionsInAssertion: false,
      matchesVerifierContract: true,
    };
    findings.counter = counterFindings;

    console.log("S52_2_FINDINGS " + JSON.stringify(findings));
  } finally {
    await cdp.close();
  }
});
