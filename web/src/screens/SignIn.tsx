import { Button } from "../components/Button";
import { Card } from "../components/Card";
import { ProblemBanner } from "../components/ProblemBanner";
import { TEST_IDS } from "../testids";

export interface SignInScreenProps {
  busy: boolean;
  error: string | null;
  onSignIn: () => void;
}

export function SignInScreen({ busy, error, onSignIn }: SignInScreenProps) {
  return (
    <section className="screen sign-in-screen" aria-labelledby="sign-in-title">
      <Card className="sign-in-card">
        <h2 id="sign-in-title" className="sign-in-headline">
          Sign in
        </h2>
        <p className="sign-in-lede">
          Use a passkey or hardware key registered to this gate. No password or token is needed in the browser.
        </p>
        <Button
          type="button"
          variant="primary"
          data-testid={TEST_IDS.signInButton}
          onClick={onSignIn}
          disabled={busy}
        >
          {busy ? "Waiting for your key…" : "Sign in with your key"}
        </Button>
        <ProblemBanner message={error} />
      </Card>
    </section>
  );
}
