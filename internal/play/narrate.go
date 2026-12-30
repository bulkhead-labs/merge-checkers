package play

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/bulkhead-labs/merge-checkers/internal/demo"
)

var inviteTokenPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

const setupCodeAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// Output is the plain-text starting output printed once a stack is ready.
type Output struct {
	Name            string
	StackDir        string
	AppOrigin       string
	AppURL          string
	GhfakeAPIURL    string
	GhfakeGitURL    string
	InviteURL       string
	SetupCode       string
	ModelScriptPath string
	NoSeed          bool
	// Resumed is true when continuing an existing stack rather than a fresh
	// first start; resumed output gets a concise status instead of next steps.
	Resumed bool
	// Stage is the last completed playground stage on resume.
	Stage string
	// StageSummary, when set, is the resumed status built from the recorded
	// events instead of the fixed stage wording.
	StageSummary string
}

// SSHForward returns the two-line ssh -L command for showing the playground
// from another computer. Both ports come from the stack's App and ghfake API
// URLs (never recomputed, since devstack may pick any free port). The local
// and remote port are kept equal because the passkey origin and sign-in
// callback are http://localhost:<app> and http://127.0.0.1:<ghfake>. Only
// those two loopback ports are forwarded: never the signer, model or
// database, and never -g or 0.0.0.0.
func SSHForward(appURL, ghfakeAPIURL string) (string, error) {
	appPort, err := loopbackHTTPPort("app", appURL)
	if err != nil {
		return "", err
	}
	ghfakePort, err := loopbackHTTPPort("ghfake", ghfakeAPIURL)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("Showing this from another computer? Run this there, then open the App address above:\n  ssh -N -L %s:127.0.0.1:%s -L %s:127.0.0.1:%s YOU@THIS-COMPUTER",
		appPort, appPort, ghfakePort, ghfakePort), nil
}

func loopbackHTTPPort(label, raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("play: no %s URL for the ssh command", label)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.Host == "" {
		return "", fmt.Errorf("play: invalid %s URL %q", label, raw)
	}
	host := u.Hostname()
	if host != "127.0.0.1" && host != "localhost" {
		return "", fmt.Errorf("play: %s URL %q is not loopback", label, raw)
	}
	port := u.Port()
	if port == "" {
		return "", fmt.Errorf("play: %s URL %q has no port", label, raw)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("play: %s URL %q has an invalid port", label, raw)
	}
	return port, nil
}

// Render returns the plain-text playground header: app origin, ghfake URL, the
// one-time invite URL when present, personas, next steps, fake model note and
// stop/reset commands. It never launches a browser.
func Render(o Output) string {
	name := o.Name
	if name == "" {
		name = "play"
	}
	var b strings.Builder
	fmt.Fprintln(&b, "Merge Checkers playground (mc play): the real UI, API, worker, signer, Postgres and ghfake (no Docker, no real GitHub)")
	fmt.Fprintln(&b)
	fmt.Fprintf(&b, "Stack: %s (.mc/%s/)\n", o.StackDir, name)
	fmt.Fprintf(&b, "App: %s\n", o.AppOrigin)
	fmt.Fprintf(&b, "ghfake: %s (git: %s)\n", o.GhfakeAPIURL, o.GhfakeGitURL)
	appURL := o.AppURL
	if appURL == "" {
		appURL = o.AppOrigin
	}
	if forward, err := SSHForward(appURL, o.GhfakeAPIURL); err == nil {
		fmt.Fprintln(&b, forward)
	}
	fmt.Fprintln(&b)
	if o.InviteURL != "" {
		code := o.SetupCode
		if code == "" {
			if u, err := url.Parse(o.InviteURL); err == nil {
				code, _ = strings.CutPrefix(u.Fragment, "code=")
			}
		}
		if code != "" {
			fmt.Fprintln(&b, "One-time setup code (shown once; expires after 15 minutes; works once for the named GitHub login):")
			fmt.Fprintf(&b, "  %s\n", code)
			again := "mc play --name " + name
			if o.NoSeed {
				again += " --no-seed"
			}
			fmt.Fprintf(&b, "If it expires first, press Ctrl-C and run %s again for a new code and link.\n", again)
		}
		fmt.Fprintln(&b, "Setup link (fills in the code; the code stays in the fragment and is removed from the address bar):")
		fmt.Fprintf(&b, "  %s\n", o.InviteURL)
	} else {
		fmt.Fprintln(&b, "No new setup code or invite URL was issued: this gate already has a key on this stack.")
		fmt.Fprintf(&b, "Sign in at %s with an existing key, or reset the playground with a stopped stack:\n", o.AppOrigin)
		fmt.Fprintf(&b, "  mc play --name %s --fresh\n", name)
	}
	fmt.Fprintln(&b)
	resumed := o.Resumed || o.InviteURL == ""
	if o.NoSeed {
		if resumed {
			fmt.Fprintln(&b, "Resumed --no-seed stack: no world, policy, PRs or release request are seeded on this stack.")
			fmt.Fprintln(&b, "For the seeded click-through, stop this stack and run mc play --fresh.")
		} else {
			fmt.Fprintln(&b, "Personas: none seeded (--no-seed only started the stack and bootstrap invite).")
			fmt.Fprintln(&b)
			fmt.Fprintln(&b, "Next steps (--no-seed):")
			fmt.Fprintln(&b, "  1. Open the invite URL in a browser to enroll alice through ghfake and a real passkey/hardware key.")
			fmt.Fprintf(&b, "  2. Open %s to sign in once a key is enrolled. No policy, PRs or release request are seeded.\n", o.AppOrigin)
			fmt.Fprintln(&b, "  3. For the seeded click-through, stop this stack and run mc play --fresh.")
		}
	} else if resumed {
		if o.InviteURL != "" {
			fmt.Fprintln(&b, "Playground status: waiting for alice to finish setup in the browser with the new setup link above (the previous setup code was closed when the stack restarted).")
		} else {
			fmt.Fprintln(&b, "Playground status: stack already seeded; no new invite URL was issued.")
			if o.StageSummary != "" {
				fmt.Fprintln(&b, o.StageSummary)
			} else {
				switch o.Stage {
				case StagePR3Settled:
					fmt.Fprintln(&b, "Demo steps 1 to 9 are complete: PR #1 was released and merged; PR #2 was approved; PR #3 was held by first-check.")
				case StagePR1Merged:
					fmt.Fprintln(&b, "PR #1 is released and merged; mc play will propose the AI review check next.")
				case "":
				default:
					fmt.Fprintf(&b, "Last completed stage: %s; mc play will replay the event stream and continue from there.\n", o.Stage)
				}
			}
		}
		fmt.Fprintln(&b, "Personas: alice (gate admin/releaser), bob (ghfake author) and carol (second GitHub user, added and allowed to release PR #4 in steps 10 and 11); open the App URL to click around.")
	} else {
		fmt.Fprintln(&b, "Personas:")
		fmt.Fprintln(&b, "  alice - gate admin, first key holder and releaser; enrolls with the invite URL and signs proposals and releases.")
		fmt.Fprintln(&b, "  bob   - ghfake repository author (write role); played by mc play to push and open PRs, not a gate person.")
		fmt.Fprintln(&b, "  carol - a second GitHub user; in steps 10 and 11 alice adds her in People, invites her, allows her to release, and she releases PR #4.")
		fmt.Fprintln(&b)
		fmt.Fprintln(&b, "mc play follows your browser: most steps happen in the UI, GitHub refusing and accepting merges shows in this terminal, and mc play moves on when the gate records each event.")
		fmt.Fprintln(&b)
		fmt.Fprintln(&b, "Next steps (steps 1 to 12; merges show in this terminal):")
		fmt.Fprintln(&b, "  1. Open the setup link above, confirm the organization acme, choose Continue with GitHub, pick alice and create a passkey or hardware key.")
		fmt.Fprintln(&b, "     Synced passkeys are allowed by default on new installs; a hardware/device-bound key or the Chromium")
		fmt.Fprintln(&b, "     virtual authenticator also works.")
		fmt.Fprintln(&b, "  2. On Setup type storefront under acme/, run the checks and continue. Keep No wait, then sign the starter rules.")
		fmt.Fprintln(&b, "     The starter rules change opens on its own proposal page; review and sign it there (mc play never signs for you).")
		fmt.Fprintln(&b, "  3. Once the starter rules are signed, mc play pushes PR #1 (workflow edit, held) and PR #2 (docs edit, approved) as bob,")
		fmt.Fprintln(&b, "     and tries to merge PR #1 while it is held; GitHub refuses. Watch Home and Pull requests fill in without a reload.")
		fmt.Fprintln(&b, "  4. Open Pull requests -> PR #1 (or Home -> Needs you), start the release and sign it with alice's key. mc play then merges PR #1.")
		fmt.Fprintln(&b, "  5. In Home -> Needs you, review and sign the proposed AI review check change; mc play then opens PR #3 (speed up login),")
		fmt.Fprintln(&b, "     which the AI check holds with a finding on the line that skips the password check. Nobody releases PR #3.")
		fmt.Fprintln(&b, "  6. In People, add carol and sign, then give her the invite link. In a second browser profile she opens the link,")
		fmt.Fprintln(&b, "     picks carol and creates her key, signs in, and then in People you click Allow to release on her row and sign.")
		fmt.Fprintln(&b, "  7. mc play then opens PR #4 \"Deploy every night\" (held by ci-workflow-edits). In Pull requests -> PR #4, carol starts")
		fmt.Fprintln(&b, "     the release and signs with her key; mc play merges PR #4.")
		fmt.Fprintln(&b, "  8. Step 12: open Activity log to read the whole log in words, and Status to see no problems for acme/storefront.")
		fmt.Fprintln(&b)
		fmt.Fprintln(&b, "First-check runs on the local scripted fake model (not a real model): the production prompt with a")
		fmt.Fprintln(&b, "scripted default pass verdict that passes everything except the login PR.")
		fmt.Fprintf(&b, "  Model: %s (%s) on loopback; script: %s\n", ModelName, ModelRef, o.ModelScriptPath)
	}
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "Using Chromium without a hardware key? See README \"Try it: mc play\" for the DevTools WebAuthn")
	fmt.Fprintln(&b, "virtual authenticator settings. mc play does not open a browser for you.")
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "Stop and keep state (resume later): Ctrl-C or mc dev stop --name "+name)
	fmt.Fprintf(&b, "Reset and start clean (requires a stopped stack): mc play --name %s --fresh\n", name)
	fmt.Fprintf(&b, "Delete all state: mc dev stop --name %s --remove\n", name)
	return b.String()
}

// Narrator writes progress lines to the user's stdout.
type Narrator struct {
	mu sync.Mutex
	w  io.Writer
}

// NewNarrator returns a Narrator writing to w.
func NewNarrator(w io.Writer) *Narrator { return &Narrator{w: w} }

// Line prints one progress line.
func (n *Narrator) Line(format string, args ...any) {
	if n == nil || n.w == nil {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	fmt.Fprintf(n.w, format+"\n", args...)
}

// Print writes pre-rendered text.
func (n *Narrator) Print(text string) {
	if n == nil || n.w == nil || text == "" {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	_, _ = io.WriteString(n.w, text)
}

// LocalOrigin returns http://localhost:<port> from a loopback serve URL, the
// same origin the enrollment bootstrap binds WebAuthn to.
func LocalOrigin(appURL string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(appURL))
	if err != nil || u.Scheme != "http" || u.Host == "" {
		return "", fmt.Errorf("play: invalid app URL %q", appURL)
	}
	host := u.Hostname()
	if host != "127.0.0.1" && host != "localhost" {
		return "", fmt.Errorf("play: app URL %q is not loopback", appURL)
	}
	if u.Port() == "" {
		return "", fmt.Errorf("play: app URL %q has no port", appURL)
	}
	return "http://localhost:" + u.Port(), nil
}

// ResolveApproveURL joins an API approve_url to the app origin, refusing an
// absolute URL on another origin.
func ResolveApproveURL(appOrigin, raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("play: approve_url is empty")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("play: invalid approve_url %q", raw)
	}
	if u.IsAbs() || u.Host != "" {
		origin, perr := url.Parse(appOrigin)
		if perr != nil || u.Scheme != origin.Scheme || u.Host != origin.Host {
			return "", fmt.Errorf("play: approve_url %q is not on the app origin", raw)
		}
		return u.String(), nil
	}
	if !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") {
		return "", fmt.Errorf("play: approve_url %q is not a same-origin path", raw)
	}
	return strings.TrimRight(appOrigin, "/") + raw, nil
}

// RegisterInviteSecrets adds the invite/setup URL and its fragment token or
// setup code (with and without dashes) to the redaction set and validates the
// URL shape.
func RegisterInviteSecrets(secrets *demo.SecretSet, inviteURL string) error {
	inviteURL = strings.TrimSpace(inviteURL)
	if inviteURL == "" {
		return nil
	}
	if secrets != nil {
		secrets.Add(inviteURL)
	}
	u, err := url.Parse(inviteURL)
	if err != nil || u.Scheme != "http" || u.Hostname() != "localhost" {
		return fmt.Errorf("play: malformed invite URL")
	}
	switch u.Path {
	case "/enroll":
		token, ok := strings.CutPrefix(u.Fragment, "token=")
		if !ok || !inviteTokenPattern.MatchString(token) {
			return errors.New("play: invite URL has no valid fragment token")
		}
		if secrets != nil {
			secrets.Add(token)
		}
		return nil
	case "/create-organization":
		code, ok := strings.CutPrefix(u.Fragment, "code=")
		canonical, valid := normalizeSetupCode(code)
		if !ok || !valid {
			return errors.New("play: setup URL has no valid fragment code")
		}
		AddSetupCodeSecrets(secrets, canonical)
		return nil
	default:
		return fmt.Errorf("play: malformed invite URL")
	}
}

// AddSetupCodeSecrets records a setup code with and without dashes in the
// redaction set so failure output and logs never echo it.
func AddSetupCodeSecrets(secrets *demo.SecretSet, code string) {
	if secrets == nil || code == "" {
		return
	}
	secrets.Add(code)
	canonical, ok := normalizeSetupCode(code)
	if !ok {
		return
	}
	secrets.Add(canonical)
	if len(canonical) == 20 {
		formatted := canonical[0:4] + "-" + canonical[4:8] + "-" + canonical[8:12] + "-" + canonical[12:16] + "-" + canonical[16:20]
		secrets.Add(formatted)
	}
}

func normalizeSetupCode(raw string) (string, bool) {
	var b strings.Builder
	for _, r := range strings.ToUpper(strings.TrimSpace(raw)) {
		if r == '-' || r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			continue
		}
		if !strings.ContainsRune(setupCodeAlphabet, r) {
			return "", false
		}
		b.WriteRune(r)
	}
	code := b.String()
	if len(code) != 20 {
		return "", false
	}
	return code, true
}
