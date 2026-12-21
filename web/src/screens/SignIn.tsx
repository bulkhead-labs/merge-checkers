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
      <h2 id="sign-in-title">Sign in</h2>
      <p>Use a passkey or hardware key registered to this gate. No password or token is needed in the browser.</p>
      <button
        type="button"
        className="button-primary"
        data-testid={TEST_IDS.signInButton}
        onClick={onSignIn}
        disabled={busy}
      >
        {busy ? "Waiting for your key…" : "Sign in with your key"}
      </button>
      <ProblemBanner message={error} />
    </section>
  );
}
