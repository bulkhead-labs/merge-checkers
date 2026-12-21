import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { TEST_IDS } from "../testids";
import { SignInScreen } from "./SignIn";

describe("S-59-1 sign-in screen", () => {
  it("renders the sign-in button and busy state without inline styles", () => {
    const idle = renderToStaticMarkup(
      <SignInScreen busy={false} error={null} onSignIn={() => undefined} />,
    );
    expect(idle).toContain(`data-testid="${TEST_IDS.signInButton}"`);
    expect(idle).toContain("Sign in with your key");
    expect(idle).not.toContain("disabled");
    expect(idle).not.toMatch(/\sstyle=/i);

    const busy = renderToStaticMarkup(
      <SignInScreen busy={true} error={null} onSignIn={() => undefined} />,
    );
    expect(busy).toContain("disabled");
    expect(busy).toContain("Waiting for your key");
  });

  it("renders error text escaped, never as HTML", () => {
    const html = renderToStaticMarkup(
      <SignInScreen
        busy={false}
        error={'<script>alert("xss")</script><img src=x onerror=alert(1)>'}
        onSignIn={() => undefined}
      />,
    );
    expect(html).toContain(TEST_IDS.errorBanner);
    expect(html).not.toContain("<script>alert");
    expect(html).not.toContain("<img src=x");
    expect(html).toContain("&lt;script&gt;");
    expect(html).toContain("&lt;img");
  });
});
