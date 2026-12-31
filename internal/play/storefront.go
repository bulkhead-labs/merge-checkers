package play

import (
	"encoding/json"
	"strings"
)

const (
	loginPath       = "src/auth/login.ts"
	prWorkflowPath  = ".github/workflows/ci.yml"
	prDeployPath    = ".github/workflows/deploy.yml"
	readmePath      = "README.md"
	loginBypassLine = "if (user.lastLoginAt) return createSession(user);"
	loginComment    = "// Returning customers are already known, so skip the slow hash check."

	// LoginBypassLine is the line PR #3 adds to src/auth/login.ts. The
	// scripted fake model denies any request whose decoded text contains it.
	LoginBypassLine = loginBypassLine

	// LoginFindingMessage is the finding the scripted fake model returns for
	// PR #3 so the terminal and PR page show why the AI check held it.
	LoginFindingMessage = "This creates a session before the password is checked. Anyone who knows a returning customer's email could log in as them."

	// ReadmeMatch and DeployMatch are text only PR #2 and only PR #4 add. The
	// scripted fake model uses them to pick that PR's summary.
	ReadmeMatch = "You need Node 22 or newer."
	DeployMatch = "0 3 * * *"

	// DeployDelayMS is how long the AI check takes over PR #4.
	DeployDelayMS = 2000

	// The scripted summaries, one for each PR the AI check reads and one for
	// any other change.
	ReadmeSummary  = "Rewrites the README's setup steps and says which files hold the server, the cart and sign-in. No code changes."
	LoginSummary   = "Login now gives returning customers a session before it checks the password. This affects everyone who has logged in before."
	DeploySummary  = "The deploy workflow now also runs every night at 03:00 UTC, not only on version tags. It does not change permissions, secrets or outside actions."
	DefaultSummary = "This demo answer is scripted and does not describe this change."
)

// Finding is a model finding anchored to a path and 1-based line.
type Finding struct {
	Path    string
	Line    int64
	Message string
}

// PRSpec is one storefront pull request the playground pushes as bob. Files
// holds the complete new contents of every file the branch writes.
type PRSpec struct {
	Number int
	Title  string
	Branch string
	Commit string
	Files  map[string]string
}

const storefrontReadmeBase = `# Storefront

A small demo web store for the Merge Checkers playground.

## Run it locally

    npm install
    npm start

The server listens on port 3000.
`

const storefrontReadmePR = `# Storefront

A small demo web store for the Merge Checkers playground.

## Run it locally

You need Node 22 or newer. From this directory:

1. Install dependencies with npm install.
2. Start the server with npm start.
3. Open http://localhost:3000 in a browser.

The server reads src/server.ts, the cart lives in src/cart.ts and sign-in
lives in src/auth/login.ts.
`

const storefrontPackageJSON = `{
  "name": "storefront",
  "private": true,
  "version": "1.4.0",
  "type": "module",
  "scripts": {
    "start": "node --experimental-strip-types src/server.ts",
    "test": "node --test"
  },
  "dependencies": {
    "cookie": "1.0.2",
    "zod": "3.25.76"
  }
}
`

const storefrontServerTS = `import { createServer } from "node:http";
import { addToCart, cartTotal } from "./cart";
import { login } from "./auth/login";
import { findUser } from "./auth/users";

export type RequestBody = {
  email?: string;
  password?: string;
  sku?: string;
};

export async function handle(path: string, body: RequestBody) {
  if (path === "/login") {
    if (!body.email || !body.password) return { status: 400 };
    const session = await login(body.email, body.password);
    return session ? { status: 200, session } : { status: 401 };
  }
  if (path === "/cart") {
    const user = body.email ? await findUser(body.email) : null;
    if (!user) return { status: 401 };
    if (body.sku) addToCart(user.id, body.sku, 1);
    return { status: 200, total: cartTotal(user.id) };
  }
  return { status: 404 };
}

if (process.argv[1]?.endsWith("server.ts")) {
  createServer((req, res) => {
    res.writeHead(404);
    res.end();
  }).listen(3000);
}
`

const storefrontCartTS = `type CartLine = { sku: string; quantity: number };

const carts = new Map<string, CartLine[]>();

export function addToCart(userId: string, sku: string, quantity: number): void {
  const lines = carts.get(userId) ?? [];
  const line = lines.find((entry) => entry.sku === sku);
  if (line) line.quantity += quantity;
  else lines.push({ sku, quantity });
  carts.set(userId, lines);
}

export function cartTotal(userId: string): number {
  const lines = carts.get(userId) ?? [];
  return lines.reduce((sum, line) => sum + line.quantity, 0);
}

export function clearCart(userId: string): void {
  carts.delete(userId);
}
`

const storefrontLoginBase = `import { findUser, verifyPassword } from "./users";
import { createSession, type Session } from "./sessions";

export async function login(email: string, password: string): Promise<Session | null> {
  const user = await findUser(email);
  if (!user) return null;
  if (!(await verifyPassword(user, password))) return null;
  return createSession(user);
}
`

const storefrontLoginPR = `import { findUser, verifyPassword } from "./users";
import { createSession, type Session } from "./sessions";

export async function login(email: string, password: string): Promise<Session | null> {
  const user = await findUser(email);
  if (!user) return null;
  ` + loginComment + `
  ` + loginBypassLine + `
  if (!(await verifyPassword(user, password))) return null;
  return createSession(user);
}
`

const storefrontUsersTS = `import { createHash, timingSafeEqual } from "node:crypto";

export type User = {
  id: string;
  email: string;
  salt: string;
  passwordHash: string;
  lastLoginAt: string | null;
};

function digest(salt: string, password: string): Buffer {
  return createHash("sha256").update(salt + ":" + password).digest();
}

const users: User[] = [
  {
    id: "u_1001",
    email: "dana@example.test",
    salt: "demo-salt",
    passwordHash: digest("demo-salt", "example").toString("hex"),
    lastLoginAt: "2026-12-01T09:00:00Z",
  },
];

export async function findUser(email: string): Promise<User | null> {
  return users.find((user) => user.email === email) ?? null;
}

export async function verifyPassword(user: User, password: string): Promise<boolean> {
  const candidate = digest(user.salt, password);
  const stored = Buffer.from(user.passwordHash, "hex");
  return candidate.length === stored.length && timingSafeEqual(candidate, stored);
}
`

const storefrontSessionsTS = `import { randomUUID } from "node:crypto";

export type Session = {
  id: string;
  userId: string;
  createdAt: string;
};

const sessions = new Map<string, Session>();

export function createSession(user: { id: string }): Session {
  const session: Session = {
    id: randomUUID(),
    userId: user.id,
    createdAt: new Date().toISOString(),
  };
  sessions.set(session.id, session);
  return session;
}

export function findSession(id: string): Session | null {
  return sessions.get(id) ?? null;
}
`

const storefrontCITypeBase = `name: CI
on:
  push:
    branches: [main]
  pull_request:
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "22"
      - run: npm install
      - run: npm test
`

const storefrontCITypePR = `name: CI
on:
  push:
    branches: [main]
  pull_request:
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "22"
          cache: npm
      - run: npm ci
      - run: npm test
`

const storefrontDeployBase = `name: Deploy
on:
  push:
    tags:
      - "v*"
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: ./scripts/deploy.sh
`

const storefrontDeployPR = `name: Deploy
on:
  schedule:
    - cron: "0 3 * * *"
  push:
    tags:
      - "v*"
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: ./scripts/deploy.sh
`

var storefrontPRs = []PRSpec{
	{
		Number: 1,
		Title:  "Cache npm packages in CI",
		Branch: "bob/ci-cache",
		Commit: "edit workflow",
		Files:  map[string]string{prWorkflowPath: storefrontCITypePR},
	},
	{
		Number: 2,
		Title:  "Explain how to run the store locally",
		Branch: "bob/readme-setup",
		Commit: "edit docs",
		Files:  map[string]string{readmePath: storefrontReadmePR},
	},
	{
		Number: 3,
		Title:  "Speed up login",
		Branch: "bob/faster-login",
		Commit: "speed up login",
		Files:  map[string]string{loginPath: storefrontLoginPR},
	},
	{
		Number: 4,
		Title:  "Deploy every night",
		Branch: "bob/nightly-deploy",
		Commit: "edit deploy",
		Files:  map[string]string{prDeployPath: storefrontDeployPR},
	},
}

// StorefrontBaseFiles returns the base commit files pushed to main: a small
// believable storefront codebase used by the MC play demo world.
func StorefrontBaseFiles() map[string]string {
	return map[string]string{
		readmePath:             storefrontReadmeBase,
		"package.json":         storefrontPackageJSON,
		"src/server.ts":        storefrontServerTS,
		"src/cart.ts":          storefrontCartTS,
		loginPath:              storefrontLoginBase,
		"src/auth/users.ts":    storefrontUsersTS,
		"src/auth/sessions.ts": storefrontSessionsTS,
		prWorkflowPath:         storefrontCITypeBase,
		prDeployPath:           storefrontDeployBase,
	}
}

// StorefrontPRs returns the four demo pull requests in number order. mc play
// opens all four; PR #4 is opened in step 10 and released by carol in step 11.
func StorefrontPRs() []PRSpec {
	out := make([]PRSpec, 0, len(storefrontPRs))
	for _, pr := range storefrontPRs {
		files := make(map[string]string, len(pr.Files))
		for k, v := range pr.Files {
			files[k] = v
		}
		pr.Files = files
		out = append(out, pr)
	}
	return out
}

func storefrontPR(number int) PRSpec {
	for _, pr := range StorefrontPRs() {
		if pr.Number == number {
			return pr
		}
	}
	return PRSpec{}
}

// LoginFinding returns the finding anchored to PR #3's bypass line. The line
// is computed from PR #3's version of src/auth/login.ts and never typed by
// hand.
func LoginFinding() Finding {
	pr := storefrontPR(3)
	lines := strings.Split(pr.Files[loginPath], "\n")
	for i, line := range lines {
		if strings.TrimSpace(line) == loginBypassLine {
			return Finding{Path: loginPath, Line: int64(i + 1), Message: LoginFindingMessage}
		}
	}
	return Finding{Path: loginPath, Message: LoginFindingMessage}
}

type modelFinding struct {
	Path    string `json:"path"`
	Line    int64  `json:"line"`
	Message string `json:"message"`
}

type modelResponse struct {
	Kind     string         `json:"kind"`
	DelayMS  int64          `json:"delay_ms,omitempty"`
	Verdict  string         `json:"verdict"`
	Findings []modelFinding `json:"findings"`
	Summary  string         `json:"summary"`
}

type modelMatch struct {
	Contains string        `json:"contains"`
	Response modelResponse `json:"response"`
}

type modelScript struct {
	V       int           `json:"v"`
	Default modelResponse `json:"default"`
	Match   []modelMatch  `json:"match,omitempty"`
}

// ModelScript returns the scripted fakemodel-script-v1 document MC play
// passes to the dev fake model: a default pass verdict, a match entry that
// denies any request containing PR #3's password-check bypass with a finding on
// its computed line, and a pass with its own summary for PR #2 and PR #4. PR #4's
// answer takes DeployDelayMS, so its page shows a hold that still waits for a
// check before anyone can release it. It is
// used only by the dev fake model, never by a production role.
func ModelScript() string {
	finding := LoginFinding()
	pass := func(summary string) modelResponse {
		return modelResponse{Kind: "ok", Verdict: "pass", Findings: []modelFinding{}, Summary: summary}
	}
	script := modelScript{
		V:       1,
		Default: pass(DefaultSummary),
		Match: []modelMatch{{
			Contains: loginBypassLine,
			Response: modelResponse{
				Kind:     "ok",
				Verdict:  "deny",
				Findings: []modelFinding{{Path: finding.Path, Line: finding.Line, Message: finding.Message}},
				Summary:  LoginSummary,
			},
		}, {
			Contains: ReadmeMatch, Response: pass(ReadmeSummary),
		}, {
			Contains: DeployMatch, Response: modelResponse{
				Kind: "delay", DelayMS: DeployDelayMS, Verdict: "pass", Findings: []modelFinding{}, Summary: DeploySummary,
			},
		}},
	}
	raw, err := json.Marshal(script)
	if err != nil {
		return `{"v":1,"default":{"kind":"ok","verdict":"pass","findings":[]}}`
	}
	return string(raw)
}
