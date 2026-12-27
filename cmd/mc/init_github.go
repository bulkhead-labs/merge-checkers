package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	gogithub "github.com/google/go-github/v93/github"

	"github.com/bulkhead-labs/merge-checkers/internal/doctor"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/appkey"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage"
	"github.com/bulkhead-labs/merge-checkers/internal/settings"
)

const (
	initGithubDefaultManifestTimeout = 300
	initGithubDefaultInstallTimeout  = 600
	initGithubInstallPollInterval    = 150 * time.Millisecond
	initGithubMaxRepos               = 1000
	initGithubMaxBranches            = 100
	initGithubMaxAdminTokenBytes     = 4096
	initGithubHintMaxAppID           = 1<<53 - 1
)

func writeInitGithubUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: mc init github --org ORG --origin URL --secrets-dir DIR [--signer-age-identity-file FILE | --signer-keyslot KIND[:PATH]]... [--app-age-identity-file FILE | --app-keyslot KIND[:PATH]]... [--admin-token-file FILE] [--repo OWNER/REPO]... [--branch B]... [--hint-out FILE] [--manifest-timeout SECONDS] [--install-timeout SECONDS]")
}

type initGithubList struct {
	values []string
	seen   map[string]bool
}

func (l *initGithubList) String() string { return strings.Join(l.values, ",") }
func (l *initGithubList) Set(v string) error {
	if l.seen == nil {
		l.seen = map[string]bool{}
	}
	if l.seen[v] {
		return fmt.Errorf("duplicate value %q", v)
	}
	l.seen[v] = true
	l.values = append(l.values, v)
	return nil
}

// initGithubHint is the non-secret github-app.json written by mc init github
// and accepted by mc enforce --hint. It never holds a secret.
type initGithubHint struct {
	AppID        int64    `json:"app_id"`
	Slug         string   `json:"slug"`
	Plan         string   `json:"plan"`
	RulesetScope string   `json:"ruleset_scope"`
	Repos        []string `json:"repos"`
}

// initGithubSealOne is a test seam for the SOPS write step; production always
// calls sopsage.Sealer.Create so an existing or concurrently created file is
// never decrypted, replaced or removed by this run. created reports that this
// call created a target file that remains at the target path.
var initGithubSealOne = func(sealer sopsage.Sealer, svc secrets.Service, values map[string][]byte) (bool, error) {
	return sealer.Create(svc, values)
}

// secretsDirEuid is a test seam for the secrets-directory owner check used
// by `mc init github` and `mc secrets`; production always checks the process
// effective uid.
var secretsDirEuid = os.Geteuid

var initManifestCodePattern = regexp.MustCompile(`^[A-Za-z0-9._~=-]{1,256}$`)
var initHintSlugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,99}$`)

var initManifestFormTemplate = template.Must(template.New("manifest-form").Parse(`<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><title>Create the Merge Checkers GitHub App</title></head>
<body>
<h1>Create the Merge Checkers GitHub App</h1>
<p>Submitting the App manifest to GitHub. If nothing happens, press the button.</p>
<form method="post" action="{{.Action}}">
<input type="hidden" name="manifest" value="{{.Manifest}}">
<button type="submit">Create GitHub App</button>
</form>
<script nonce="{{.Nonce}}">document.forms[0].submit();</script>
</body>
</html>
`))

var initManifestCallbackDone = `<!DOCTYPE html><html><head><meta charset="utf-8"><title>Merge Checkers</title></head><body><h1>GitHub App manifest received</h1><p>You can close this window and return to the terminal.</p></body></html>`

var initDoctorPermissionSet = map[string]string{
	"contents":                    "read",
	"pull_requests":               "read",
	"members":                     "read",
	"administration":              "read",
	"organization_administration": "read",
	"organization_rulesets":       "read",
}

func runInitGithub(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mc init github", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var org, origin, secretsDir, signerID, appID, adminTokenFile, hintOut doctorOptionalString
	var signerKeyslots, appKeyslots keyslotSpecList
	var repos, branches initGithubList
	var manifestTimeout, installTimeout int
	fs.Var(&org, "org", "organization login")
	fs.Var(&origin, "origin", "gate public origin (https://host, or http://127.0.0.1:port for ghfake)")
	fs.Var(&secretsDir, "secrets-dir", "directory for signer.sops.yaml and app.sops.yaml")
	fs.Var(&signerID, "signer-age-identity-file", "signer SOPS age identity file (0600), age keyslot shorthand")
	fs.Var(&appID, "app-age-identity-file", "app SOPS age identity file (0600), age keyslot shorthand")
	fs.Var(&signerKeyslots, "signer-keyslot", "signer keyslot KIND[:PATH] (repeatable; at least two keyslots boot+recovery)")
	fs.Var(&appKeyslots, "app-keyslot", "app keyslot KIND[:PATH] (repeatable; at least two keyslots boot+recovery)")
	fs.Var(&adminTokenFile, "admin-token-file", "optional one-time admin token file (mode 0600)")
	fs.Var(&hintOut, "hint-out", "non-secret github-app.json output path")
	fs.Var(&repos, "repo", "target repository OWNER/REPO (repeatable)")
	fs.Var(&branches, "branch", "protected branch hint (repeatable)")
	fs.IntVar(&manifestTimeout, "manifest-timeout", initGithubDefaultManifestTimeout, "seconds to wait for the manifest callback")
	fs.IntVar(&installTimeout, "install-timeout", initGithubDefaultInstallTimeout, "seconds to wait for the App installation")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writeInitGithubUsage(stdout)
			return 0
		}
		fmt.Fprintf(stderr, "mc init github: %v\n", err)
		writeInitGithubUsage(stderr)
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "mc init github: unexpected argument %q\n", fs.Arg(0))
		writeInitGithubUsage(stderr)
		return 2
	}
	usageErr := func(msg string) int {
		fmt.Fprintf(stderr, "mc init github: %s\n", msg)
		writeInitGithubUsage(stderr)
		return 2
	}
	if !org.set || !doctor.ValidOrg(org.val) {
		if !org.set {
			return usageErr("--org is required")
		}
		return usageErr("invalid --org value")
	}
	if !origin.set || origin.val == "" {
		return usageErr("--origin is required")
	}
	if !secretsDir.set || secretsDir.val == "" {
		return usageErr("--secrets-dir is required")
	}
	if signerID.set && signerID.val == "" {
		return usageErr("--signer-age-identity-file must not be empty")
	}
	if appID.set && appID.val == "" {
		return usageErr("--app-age-identity-file must not be empty")
	}
	if manifestTimeout < 1 || manifestTimeout > 3600 {
		return usageErr("--manifest-timeout must be between 1 and 3600 seconds")
	}
	if installTimeout < 1 || installTimeout > 3600 {
		return usageErr("--install-timeout must be between 1 and 3600 seconds")
	}
	hintPath := "github-app.json"
	if hintOut.set {
		if hintOut.val == "" {
			return usageErr("--hint-out must not be empty")
		}
		hintPath = hintOut.val
	}
	orgVal := org.val
	var repoList []string
	if len(repos.values) > 0 {
		seen := map[string]bool{}
		for _, r := range repos.values {
			if !doctor.ValidRepo(r) {
				return usageErr("--repo must be OWNER/REPO")
			}
			owner, name, _ := strings.Cut(r, "/")
			if !strings.EqualFold(owner, orgVal) {
				return usageErr("--repo must belong to --org")
			}
			canonical := orgVal + "/" + name
			key := strings.ToLower(canonical)
			if seen[key] {
				continue
			}
			seen[key] = true
			repoList = append(repoList, canonical)
		}
		sort.Strings(repoList)
		if len(repoList) > initGithubMaxRepos {
			return usageErr("too many --repo values")
		}
	}
	var branchList []string
	if len(branches.values) > 0 {
		seen := map[string]bool{}
		for _, b := range branches.values {
			if !doctor.ValidBranch(b) {
				return usageErr("invalid --branch value")
			}
			if seen[b] {
				continue
			}
			seen[b] = true
			branchList = append(branchList, b)
		}
		sort.Strings(branchList)
		if len(branchList) > initGithubMaxBranches {
			return usageErr("too many --branch values")
		}
	}

	apiURL := os.Getenv(settings.EnvGitHubAPIURL)
	webURL := os.Getenv(settings.EnvGitHubWebURL)
	if apiURL == "" || webURL == "" {
		fmt.Fprintf(stderr, "mc init github: %s and %s are required\n", settings.EnvGitHubAPIURL, settings.EnvGitHubWebURL)
		return 1
	}
	if err := gh.ValidateGateOrigin(origin.val, apiURL, webURL); err != nil {
		return usageErr("invalid --origin: " + err.Error())
	}
	webBase := strings.TrimRight(webURL, "/")

	signerSpecs := append([]secrets.KeyslotSpec(nil), signerKeyslots.specs...)
	if signerID.set {
		signerSpecs = append(signerSpecs, secrets.KeyslotSpec{Kind: secrets.KeyslotAge, Path: signerID.val})
	}
	appSpecs := append([]secrets.KeyslotSpec(nil), appKeyslots.specs...)
	if appID.set {
		appSpecs = append(appSpecs, secrets.KeyslotSpec{Kind: secrets.KeyslotAge, Path: appID.val})
	}
	tpmPresent := initGithubTPMDevice()
	defaultKeyslots := func() []secrets.KeyslotSpec {
		if tpmPresent {
			return []secrets.KeyslotSpec{{Kind: secrets.KeyslotTPM}, {Kind: secrets.KeyslotYubiKey}}
		}
		return []secrets.KeyslotSpec{{Kind: secrets.KeyslotPassphrase}, {Kind: secrets.KeyslotYubiKey}}
	}
	if len(signerSpecs) == 0 {
		signerSpecs = defaultKeyslots()
	}
	if len(appSpecs) == 0 {
		appSpecs = defaultKeyslots()
	}
	if err := initKeyslotSpecsValid(signerSpecs); err != nil {
		return initGithubFail(stderr, "signer keyslots: %v", err)
	}
	if err := initKeyslotSpecsValid(appSpecs); err != nil {
		return initGithubFail(stderr, "app keyslots: %v", err)
	}
	if err := prepareInitSecretsDir(secretsDir.val); err != nil {
		return initGithubFail(stderr, "%v", err)
	}
	if err := ensureInitSecretsAbsent(secretsDir.val); err != nil {
		return initGithubFail(stderr, "%v", err)
	}
	if err := validateInitHintPath(hintPath, secretsDir.val); err != nil {
		return initGithubFail(stderr, "%v", err)
	}
	opts := secretsOptions()
	if err := preflightKeyslotSpecs(secrets.Signer, signerSpecs, secretsDir.val, opts); err != nil {
		return initGithubFail(stderr, "signer keyslots: %v", err)
	}
	if err := preflightKeyslotSpecs(secrets.App, appSpecs, secretsDir.val, opts); err != nil {
		return initGithubFail(stderr, "app keyslots: %v", err)
	}

	var adminToken []byte
	if adminTokenFile.set {
		tok, err := readAdminTokenFile(adminTokenFile.val)
		if err != nil {
			return initGithubFail(stderr, "--admin-token-file: %v", err)
		}
		adminToken = tok
		defer clear(adminToken)
	}
	client, err := gh.New(apiURL, nil)
	if err != nil {
		return initGithubFail(stderr, "invalid %s", settings.EnvGitHubAPIURL)
	}

	ctx := context.Background()
	adminPlan := ""
	adminRulesetCount := 0
	adminRepos := []string{}
	adminReposKnown := false
	if len(adminToken) > 0 {
		admin, err := client.AdminClient(adminToken)
		clear(adminToken)
		if err != nil {
			return initGithubFail(stderr, "admin token is invalid")
		}
		plan, err := admin.GetOrgPlan(ctx, orgVal)
		if err != nil {
			admin.Clear()
			return initGithubFail(stderr, "admin token could not read the organization plan")
		}
		adminPlan = normalizePlanName(plan.Name)
		if adminPlan == "" {
			admin.Clear()
			return initGithubFail(stderr, "organization plan is not one of free, team or enterprise")
		}
		rulesets, _, rerr := admin.ListOrgRulesets(ctx, orgVal)
		if rerr != nil {
			if !(adminPlan == "free" && gh.IsForbidden(rerr)) {
				admin.Clear()
				return initGithubFail(stderr, "admin token could not inventory organization rulesets")
			}
		} else {
			adminRulesetCount = len(rulesets)
		}
		listed, _, lerr := admin.ListOrgRepos(ctx, orgVal)
		if lerr != nil {
			admin.Clear()
			return initGithubFail(stderr, "admin token could not inventory organization repositories")
		}
		if len(listed) > initGithubMaxRepos {
			admin.Clear()
			return initGithubFail(stderr, "organization has too many repositories for the init hint")
		}
		adminRepos = listed
		adminReposKnown = true
		admin.Clear()
		clear(adminToken)
		fmt.Fprintf(stderr, "org_plan=%s org_rulesets=%d org_repos=%d\n", adminPlan, adminRulesetCount, len(adminRepos))
	}

	manifestCode, err := runInitManifestFlow(ctx, orgVal, origin.val, webBase, time.Duration(manifestTimeout)*time.Second, stderr)
	if err != nil {
		return initGithubFail(stderr, "%v", err)
	}
	conv, err := client.ConvertAppManifest(ctx, manifestCode)
	manifestCode = ""
	if err != nil {
		return initGithubFail(stderr, "app manifest conversion failed: %v", err)
	}
	defer conv.Clear()

	pemCopy := conv.PEM.Bytes()
	signer, err := appkey.FromPEM(pemCopy)
	clear(pemCopy)
	if err != nil {
		return initGithubFail(stderr, "the App private key from the manifest conversion is unusable")
	}

	signerRecipients, signerCleanup, err := resolveKeyslotRecipients(secrets.Signer, signerSpecs, secretsDir.val, opts)
	if err != nil {
		return initGithubFail(stderr, "resolve signer keyslots: %v", err)
	}
	appRecipients, appCleanup, err := resolveKeyslotRecipients(secrets.App, appSpecs, secretsDir.val, opts)
	if err != nil {
		signerCleanup()
		return initGithubFail(stderr, "resolve app keyslots: %v", err)
	}
	cleanupKeyslots := func() {
		appCleanup()
		signerCleanup()
	}
	if err := sopsage.ValidateKeyslotSet(signerRecipients); err != nil {
		cleanupKeyslots()
		return initGithubFail(stderr, "signer keyslots: %v", err)
	}
	if err := sopsage.ValidateKeyslotSet(appRecipients); err != nil {
		cleanupKeyslots()
		return initGithubFail(stderr, "app keyslots: %v", err)
	}
	signerSealer := sopsage.Sealer{
		Dir:             secretsDir.val,
		Recipients:      signerRecipients,
		PluginPaths:     opts.PluginPaths,
		UI:              opts.UI,
		PluginIOTimeout: opts.PluginIOTimeout,
	}
	appSealer := sopsage.Sealer{
		Dir:             secretsDir.val,
		Recipients:      appRecipients,
		PluginPaths:     opts.PluginPaths,
		UI:              opts.UI,
		PluginIOTimeout: opts.PluginIOTimeout,
	}
	if err := sealInitSecrets(secretsDir.val, signerSealer, appSealer, &conv); err != nil {
		cleanupKeyslots()
		return initGithubFail(stderr, "%v", err)
	}

	appClient, err := client.NewAppClient(signer, strconv.FormatInt(conv.ID, 10))
	if err != nil {
		return initGithubFail(stderr, "could not create the App client")
	}
	installURL := webBase + "/apps/" + url.PathEscape(conv.Slug) + "/installations/new"
	fmt.Fprintf(stderr, "install_url=%s\n", installURL)
	inst, err := pollInitInstallation(ctx, appClient, orgVal, time.Duration(installTimeout)*time.Second)
	if err != nil {
		return initGithubFail(stderr, "%v", err)
	}
	if err := verifyInitInstallation(ctx, appClient, &conv, inst, repoList, adminRepos, adminReposKnown, orgVal); err != nil {
		return initGithubFail(stderr, "%v", err)
	}

	tokens := initDoctorTokens{api: client, appClient: appClient}
	plan := adminPlan
	hintRepos := adminRepos
	reposKnown := adminReposKnown
	if !reposKnown || plan == "" {
		ic, cleanup, err := tokens.readClient(ctx, inst.GetID())
		if err != nil {
			return initGithubFail(stderr, "could not read organization metadata with a temporary installation token")
		}
		if !reposKnown {
			listed, _, lerr := ic.ListOrgRepos(ctx, orgVal)
			if lerr == nil && len(listed) <= initGithubMaxRepos {
				hintRepos = listed
				reposKnown = true
			}
		}
		if plan == "" {
			orgInfo, oerr := ic.GetOrg(ctx, orgVal)
			if oerr == nil && orgInfo.Plan != nil {
				plan = normalizePlanName(orgInfo.Plan.Name)
			}
		}
		cleanup()
	}
	if !reposKnown && len(repoList) > 0 {
		hintRepos = append([]string(nil), repoList...)
		reposKnown = true
	}
	if !reposKnown {
		return initGithubFail(stderr, "could not list organization repositories; pass --admin-token-file or --repo")
	}
	if len(hintRepos) > initGithubMaxRepos {
		return initGithubFail(stderr, "organization has too many repositories for the init hint")
	}
	hintRepos = append([]string{}, hintRepos...)
	sort.Strings(hintRepos)

	advisoryRepos := repoList
	if len(advisoryRepos) == 0 {
		advisoryRepos = hintRepos
	}
	if len(advisoryRepos) == 0 {
		fmt.Fprintln(stderr, "advisory_review: no repositories in the organization; nothing to review")
	} else {
		fmt.Fprintln(stderr, "advisory_review: read-only protection review; no ruleset or branch protection is written")
		for _, full := range advisoryRepos {
			owner, name, _ := strings.Cut(full, "/")
			discovered, derr := discoverInitBranches(ctx, tokens, inst.GetID(), owner, name, branchList)
			if derr != nil {
				fmt.Fprintf(stderr, "advisory_review: %s branch discovery incomplete: %v (mc doctor reports the read gap)\n", full, derr)
				if len(discovered) == 0 {
					discovered = append([]string(nil), branchList...)
				}
			}
			report, err := doctor.Run(ctx, doctor.Request{
				Org:      orgVal,
				Repo:     full,
				Branches: discovered,
				AppID:    conv.ID,
				Client:   client,
				Tokens:   tokens,
			})
			if err != nil {
				return initGithubFail(stderr, "advisory review failed for %s", full)
			}
			fmt.Fprintf(stderr, "\n### advisory %s\n", full)
			if err := doctor.RenderMarkdown(stderr, report); err != nil {
				return initGithubFail(stderr, "advisory review output failed")
			}
		}
	}

	scope := ""
	switch plan {
	case "team", "enterprise":
		scope = "org"
	case "free":
		scope = "repo"
	default:
		plan = ""
	}
	hint := initGithubHint{
		AppID:        conv.ID,
		Slug:         conv.Slug,
		Plan:         plan,
		RulesetScope: scope,
		Repos:        hintRepos,
	}
	if err := validateInitHint(hint, orgVal); err != nil {
		return initGithubFail(stderr, "%v", err)
	}
	data, err := json.Marshal(hint)
	if err != nil {
		return initGithubFail(stderr, "could not encode the init hint")
	}
	data = append(data, '\n')
	if err := writeInitHintAtomic(hintPath, data); err != nil {
		return initGithubFail(stderr, "write hint file: %v", err)
	}
	fmt.Fprintf(stderr, "hint_file=%s\n", hintPath)
	if _, err := stdout.Write(data); err != nil {
		return initGithubFail(stderr, "write hint to stdout: %v", err)
	}
	return 0
}

func initGithubFail(stderr io.Writer, format string, args ...any) int {
	fmt.Fprintf(stderr, "mc init github: "+format+"\n", args...)
	return 1
}

func checkSecretsDirInfo(info os.FileInfo) error {
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return errors.New("secrets directory is not a directory")
	}
	if info.Mode().Perm() != 0o700 {
		return errors.New("secrets directory must be mode 0700")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != secretsDirEuid() {
		return errors.New("secrets directory must be owned by the current user")
	}
	return nil
}

func validateExistingSecretsDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return errors.New("could not inspect secrets directory")
	}
	return checkSecretsDirInfo(info)
}

func prepareInitSecretsDir(dir string) error {
	info, err := os.Lstat(dir)
	switch {
	case os.IsNotExist(err):
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return errors.New("could not create secrets directory")
		}
		info, err = os.Lstat(dir)
		if err != nil {
			return errors.New("could not inspect secrets directory")
		}
	case err != nil:
		return errors.New("could not inspect secrets directory")
	}
	return checkSecretsDirInfo(info)
}

func ensureInitSecretsAbsent(dir string) error {
	for _, svc := range []secrets.Service{secrets.Signer, secrets.App} {
		path := filepath.Join(dir, svc.FileName())
		_, err := os.Lstat(path)
		if err == nil {
			return fmt.Errorf("refusing to overwrite existing secrets file %s; mc init github needs fresh keys", svc.FileName())
		}
		if !os.IsNotExist(err) {
			return fmt.Errorf("could not inspect %s", svc.FileName())
		}
	}
	return nil
}

func validateInitHintPath(path, secretsDir string) error {
	if path == "" {
		return errors.New("hint output path is empty")
	}
	clean := filepath.Clean(path)
	for _, svc := range []secrets.Service{secrets.Signer, secrets.App} {
		if clean == filepath.Clean(filepath.Join(secretsDir, svc.FileName())) {
			return errors.New("hint output path must not overwrite a secrets file")
		}
	}
	if info, err := os.Lstat(clean); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return errors.New("hint output path is not a regular file")
		}
	} else if !os.IsNotExist(err) {
		return errors.New("could not inspect hint output path")
	}
	parent := filepath.Dir(clean)
	if info, err := os.Lstat(parent); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return errors.New("hint output directory is not a directory")
		}
	} else if !os.IsNotExist(err) {
		return errors.New("could not inspect hint output directory")
	}
	return nil
}

func readAdminTokenFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, errors.New("token file is missing or unreadable")
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, errors.New("token file must be a regular file, not a symlink")
	}
	if info.Mode().Perm() != 0o600 {
		return nil, errors.New("token file must be mode 0600")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		return nil, errors.New("token file must be owned by the current user")
	}
	if info.Size() <= 0 || info.Size() > 2*initGithubMaxAdminTokenBytes {
		return nil, errors.New("token file size is invalid")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("token file is unreadable")
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil || !os.SameFile(info, finfo) || !finfo.Mode().IsRegular() {
		return nil, errors.New("token file changed while reading")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 2*initGithubMaxAdminTokenBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > 2*initGithubMaxAdminTokenBytes {
		return nil, errors.New("token file is unreadable")
	}
	defer clear(raw)
	end := len(raw)
	for end > 0 && (raw[end-1] == '\n' || raw[end-1] == '\r') {
		end--
	}
	token := raw[:end]
	if len(token) == 0 || len(token) > initGithubMaxAdminTokenBytes {
		return nil, errors.New("token file content is invalid")
	}
	for _, b := range token {
		if b < 0x21 || b > 0x7e {
			return nil, errors.New("token file content is invalid")
		}
	}
	out := append([]byte(nil), token...)
	return out, nil
}

func normalizePlanName(raw string) string {
	switch p := strings.ToLower(strings.TrimSpace(raw)); p {
	case "free", "team", "enterprise":
		return p
	default:
		return ""
	}
}

func runInitManifestFlow(ctx context.Context, org, origin, webBase string, timeout time.Duration, stderr io.Writer) (string, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", errors.New("could not bind a loopback callback listener")
	}
	addr, ok := listener.Addr().(*net.TCPAddr)
	if !ok || addr.Port <= 0 {
		_ = listener.Close()
		return "", errors.New("could not determine the loopback callback port")
	}
	redirectURL := fmt.Sprintf("http://127.0.0.1:%d%s", addr.Port, gh.ManifestRedirectPath)
	callbackURL, err := url.Parse(redirectURL)
	if err != nil || callbackURL.Scheme == "" || callbackURL.Host == "" {
		_ = listener.Close()
		return "", errors.New("could not determine the loopback callback origin")
	}
	callbackOrigin := callbackURL.Scheme + "://" + callbackURL.Host
	manifest, err := gh.BuildManifest(org, origin, redirectURL)
	if err != nil {
		_ = listener.Close()
		return "", fmt.Errorf("invalid manifest configuration: %v", err)
	}
	manifestJSON, err := json.Marshal(manifest)
	if err != nil {
		_ = listener.Close()
		return "", errors.New("could not encode the App manifest")
	}
	stateRaw := make([]byte, 32)
	if _, err := rand.Read(stateRaw); err != nil {
		_ = listener.Close()
		return "", errors.New("could not generate manifest state")
	}
	state := base64.RawURLEncoding.EncodeToString(stateRaw)
	action := webBase + "/organizations/" + url.PathEscape(org) + "/settings/apps/new?state=" + url.QueryEscape(state)
	actionURL, err := url.Parse(action)
	if err != nil || actionURL.Scheme == "" || actionURL.Host == "" {
		_ = listener.Close()
		return "", errors.New("could not determine the manifest form origin")
	}
	formActionOrigin := actionURL.Scheme + "://" + actionURL.Host
	// Browsers enforce form-action on form-submission redirects too. The form
	// posts to the GitHub/ghfake manifest URL, which redirects to the loopback
	// callback on a different origin, so allow both origins.
	formAction := formActionOrigin
	if callbackOrigin != formActionOrigin {
		formAction += " " + callbackOrigin
	}

	callbackCh := make(chan string, 1)
	var mu sync.Mutex
	received := false
	mux := http.NewServeMux()
	mux.HandleFunc("/manifest/start", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		nonceRaw := make([]byte, 16)
		if _, err := rand.Read(nonceRaw); err != nil {
			http.Error(w, "could not render form", http.StatusInternalServerError)
			return
		}
		nonce := base64.RawURLEncoding.EncodeToString(nonceRaw)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", fmt.Sprintf("default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action %s; script-src 'nonce-%s'", formAction, nonce))
		var b strings.Builder
		if err := initManifestFormTemplate.Execute(&b, struct {
			Action   string
			Manifest string
			Nonce    string
		}{Action: action, Manifest: string(manifestJSON), Nonce: nonce}); err != nil {
			http.Error(w, "could not render form", http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, b.String())
	})
	mux.HandleFunc(gh.ManifestRedirectPath, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		q := r.URL.Query()
		gotState := q.Get("state")
		if subtle.ConstantTimeCompare([]byte(gotState), []byte(state)) != 1 {
			http.Error(w, "invalid state", http.StatusBadRequest)
			return
		}
		code := q.Get("code")
		if !initManifestCodePattern.MatchString(code) {
			http.Error(w, "invalid code", http.StatusBadRequest)
			return
		}
		mu.Lock()
		if received {
			mu.Unlock()
			http.Error(w, "callback already received", http.StatusConflict)
			return
		}
		received = true
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, initManifestCallbackDone)
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		select {
		case callbackCh <- code:
		default:
		}
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(listener) }()
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	localURL := fmt.Sprintf("http://127.0.0.1:%d/manifest/start", addr.Port)
	fmt.Fprintf(stderr, "manifest_url=%s\ngithub_manifest_url=%s\n", localURL, action)
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case code := <-callbackCh:
		return code, nil
	case <-timer.C:
		return "", errors.New("timed out waiting for the manifest callback")
	case <-ctx.Done():
		return "", errors.New("manifest flow cancelled")
	}
}

func sealInitSecrets(dir string, signerSealer, appSealer sopsage.Sealer, conv *gh.ManifestConversion) error {
	if err := ensureInitSecretsAbsent(dir); err != nil {
		return err
	}
	// Track the exact file identity created by this run per service. Rollback
	// removes a file only when the path still names the file this run created,
	// so a pre-existing or concurrently created/replaced file is never removed.
	createdFiles := make(map[secrets.Service]os.FileInfo, 2)
	createdOrder := make([]secrets.Service, 0, 2)
	rollback := func(cause error) error {
		errs := []error{cause}
		for i := len(createdOrder) - 1; i >= 0; i-- {
			svc := createdOrder[i]
			info := createdFiles[svc]
			path := filepath.Join(dir, svc.FileName())
			cur, statErr := os.Lstat(path)
			if os.IsNotExist(statErr) {
				continue
			}
			if statErr != nil {
				errs = append(errs, fmt.Errorf("rollback %s: %w", svc.FileName(), statErr))
				continue
			}
			if cur.Mode()&os.ModeSymlink != 0 || !cur.Mode().IsRegular() || !os.SameFile(info, cur) {
				// The path no longer names the file this run created.
				continue
			}
			if rmErr := os.Remove(path); rmErr != nil && !os.IsNotExist(rmErr) {
				errs = append(errs, fmt.Errorf("rollback %s: %w", svc.FileName(), rmErr))
			}
		}
		return errors.Join(errs...)
	}
	seal := func(sealer sopsage.Sealer, svc secrets.Service, values map[string][]byte) error {
		createdBySeal, err := initGithubSealOne(sealer, svc, values)
		if createdBySeal {
			info, statErr := os.Lstat(filepath.Join(dir, svc.FileName()))
			if statErr != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				if err == nil {
					err = fmt.Errorf("sealed %s is not a regular file", svc.FileName())
				}
			} else {
				createdFiles[svc] = info
				createdOrder = append(createdOrder, svc)
			}
		}
		return err
	}
	pem := conv.PEM.Bytes()
	defer clear(pem)
	webhook := conv.WebhookSecret.Bytes()
	defer clear(webhook)
	oauthSecret := conv.ClientSecret.Bytes()
	defer clear(oauthSecret)
	clientID := []byte(conv.ClientID)
	if err := seal(signerSealer, secrets.Signer, map[string][]byte{
		secrets.AppPrivateKey: pem,
	}); err != nil {
		return rollback(fmt.Errorf("seal signer secrets: %w", err))
	}
	if err := seal(appSealer, secrets.App, map[string][]byte{
		secrets.GitHubWebhookSecret:     webhook,
		secrets.GitHubOAuthClientID:     clientID,
		secrets.GitHubOAuthClientSecret: oauthSecret,
	}); err != nil {
		// A late write failure can leave app.sops.yaml behind even though the
		// sealer returned an error, so remove every file created by this run.
		return rollback(fmt.Errorf("seal app secrets: %w", err))
	}
	return nil
}

func pollInitInstallation(ctx context.Context, appClient *gh.AppClient, org string, timeout time.Duration) (*gogithub.Installation, error) {
	deadline := time.Now().Add(timeout)
	for {
		inst, err := appClient.OrgInstallation(ctx, org)
		if err == nil {
			return inst, nil
		}
		if !gh.IsNotFound(err) {
			return nil, fmt.Errorf("could not read the App installation (GitHub status %d)", gh.StatusOf(err))
		}
		if !time.Now().Before(deadline) {
			return nil, errors.New("timed out waiting for the App installation")
		}
		select {
		case <-ctx.Done():
			return nil, errors.New("installation wait cancelled")
		case <-time.After(initGithubInstallPollInterval):
		}
	}
}

func checkInitProductPermissions(perms map[string]string) error {
	expected := gh.GateAppPermissions()
	for k, want := range expected {
		got, ok := perms[k]
		if !ok {
			return fmt.Errorf("the App is missing required permission %s=%s", k, want)
		}
		if strings.ToLower(got) != want {
			return fmt.Errorf("the App permission %s is not %s", k, want)
		}
	}
	for k, v := range perms {
		if _, ok := expected[k]; ok {
			continue
		}
		if k == "metadata" && strings.ToLower(v) == "read" {
			continue
		}
		return errors.New("the App has permissions outside the product permission set")
	}
	return nil
}

func checkInitProductEvents(events []string) error {
	expected := gh.GateAppEvents()
	want := map[string]bool{}
	for _, e := range expected {
		want[e] = true
	}
	if len(events) != len(expected) {
		return errors.New("the App event subscriptions are not exactly the M1 event set")
	}
	seen := map[string]bool{}
	for _, e := range events {
		if !want[e] || seen[e] {
			return errors.New("the App event subscriptions are not exactly the M1 event set")
		}
		seen[e] = true
	}
	if len(seen) != len(want) {
		return errors.New("the App event subscriptions are not exactly the M1 event set")
	}
	return nil
}

func verifyInitInstallation(ctx context.Context, appClient *gh.AppClient, conv *gh.ManifestConversion, inst *gogithub.Installation, explicitRepos, adminRepos []string, adminReposKnown bool, org string) error {
	appInfo, err := appClient.GetAuthenticatedApp(ctx)
	if err != nil {
		return errors.New("could not read the App configuration from GitHub")
	}
	if appInfo.ID != conv.ID {
		return errors.New("the App configuration id does not match the manifest conversion")
	}
	if appInfo.Slug != conv.Slug {
		return errors.New("the App slug does not match the manifest conversion")
	}
	if err := checkInitProductPermissions(appInfo.Permissions); err != nil {
		return err
	}
	if err := checkInitProductEvents(appInfo.Events); err != nil {
		return err
	}
	if inst == nil || inst.GetID() <= 0 {
		return errors.New("the App installation response is incomplete")
	}
	if inst.GetAppID() != conv.ID {
		return errors.New("the installation does not belong to the created App")
	}
	account := inst.GetAccount()
	if account == nil || !strings.EqualFold(account.GetLogin(), org) {
		return errors.New("the App installation is not on the organization")
	}
	if !strings.EqualFold(account.GetType(), "Organization") {
		return errors.New("the App installation is not on an organization")
	}
	if !inst.GetSuspendedAt().Time.IsZero() {
		return errors.New("the App installation is suspended")
	}
	selection := inst.GetRepositorySelection()
	if selection != "all" && selection != "selected" {
		return errors.New("the App installation has an unknown repository selection")
	}
	instPerms, err := appClient.InstallationPermissions(ctx, inst.GetID())
	if err != nil {
		return errors.New("could not read the App installation permissions from GitHub")
	}
	if err := checkInitProductPermissions(instPerms); err != nil {
		return err
	}
	if err := checkInitProductEvents(inst.GetEvents()); err != nil {
		return err
	}

	verifyCovered := func(full string) error {
		owner, name, ok := strings.Cut(full, "/")
		if !ok || !strings.EqualFold(owner, org) {
			return errors.New("target repository must belong to the organization")
		}
		ri, err := appClient.RepoInstallation(ctx, owner, name)
		if err != nil {
			if gh.IsNotFound(err) {
				return fmt.Errorf("the App installation does not cover repository %s", full)
			}
			return errors.New("could not verify installation repository coverage")
		}
		if ri.GetID() != inst.GetID() {
			return fmt.Errorf("the App installation does not cover repository %s", full)
		}
		return nil
	}
	if selection == "selected" {
		targets := explicitRepos
		if len(targets) == 0 && adminReposKnown {
			targets = adminRepos
		}
		if len(targets) == 0 && !(adminReposKnown && len(adminRepos) == 0) {
			return errors.New("the installation covers selected repositories; pass --repo or --admin-token-file to verify coverage")
		}
		for _, full := range targets {
			if err := verifyCovered(full); err != nil {
				return err
			}
		}
		return nil
	}
	for _, full := range explicitRepos {
		if err := verifyCovered(full); err != nil {
			return err
		}
	}
	return nil
}

func initDoctorPermissions() map[string]string {
	out := make(map[string]string, len(initDoctorPermissionSet))
	for k, v := range initDoctorPermissionSet {
		out[k] = v
	}
	return out
}

// initDoctorTokens mints short-lived in-memory installation tokens for the
// advisory review. No token is stored or persisted. Each advisory repository
// mints about two installation tokens (one for branch discovery and one for
// doctor.Run), bounded by initGithubMaxRepos, so large organizations can be
// slower or hit GitHub rate limits.
type initDoctorTokens struct {
	api       *gh.Client
	appClient *gh.AppClient
}

func (s initDoctorTokens) MintDoctorToken(ctx context.Context, repo string) (doctor.Token, error) {
	owner, name, ok := strings.Cut(repo, "/")
	if !ok || owner == "" || name == "" {
		return doctor.Token{}, &doctor.TokenError{Kind: doctor.TokenRefused, Detail: "invalid repository"}
	}
	inst, err := s.appClient.RepoInstallation(ctx, owner, name)
	if err != nil {
		if gh.IsNotFound(err) {
			return doctor.Token{}, &doctor.TokenError{Kind: doctor.TokenNotFound, Detail: "App is not installed on the repository"}
		}
		return doctor.Token{}, &doctor.TokenError{Kind: doctor.TokenUnavailable, Detail: "GitHub is unavailable"}
	}
	tok, err := s.appClient.CreateInstallationToken(ctx, inst.GetID(), initDoctorPermissions(), []string{name})
	if err != nil {
		if gh.IsNotFound(err) {
			return doctor.Token{}, &doctor.TokenError{Kind: doctor.TokenNotFound, Detail: "App is not installed on the repository"}
		}
		return doctor.Token{}, &doctor.TokenError{Kind: doctor.TokenRefused, Detail: "GitHub refused the doctor read token"}
	}
	value := tok.GetToken()
	tok.Token = ""
	if value == "" {
		return doctor.Token{}, &doctor.TokenError{Kind: doctor.TokenRefused, Detail: "GitHub returned an empty doctor read token"}
	}
	return doctor.Token{Value: value, Permissions: tok.GetPermissions(), Repository: repo}, nil
}

func (s initDoctorTokens) readClient(ctx context.Context, installationID int64) (*gh.InstallationClient, func(), error) {
	tok, err := s.appClient.CreateInstallationToken(ctx, installationID, initDoctorPermissions(), nil)
	if err != nil {
		return nil, nil, err
	}
	value := tok.GetToken()
	tok.Token = ""
	if value == "" {
		return nil, nil, errors.New("empty temporary installation token")
	}
	// value is an immutable Go string and cannot be zeroed here; the
	// InstallationClient keeps a clearable byte copy that cleanup zeroes.
	ic, err := s.api.InstallationClient(value)
	if err != nil {
		return nil, nil, err
	}
	return ic, ic.Clear, nil
}

func discoverInitBranches(ctx context.Context, tokens initDoctorTokens, installationID int64, owner, name string, explicit []string) ([]string, error) {
	ic, cleanup, err := tokens.readClient(ctx, installationID)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	branches := map[string]bool{}
	sorted := func() []string {
		out := make([]string, 0, len(branches))
		for b := range branches {
			out = append(out, b)
		}
		sort.Strings(out)
		return out
	}
	for _, b := range explicit {
		if doctor.ValidBranch(b) {
			branches[b] = true
		}
	}
	if info, err := ic.GetRepo(ctx, owner, name); err == nil && info.DefaultBranch != "" && doctor.ValidBranch(info.DefaultBranch) {
		branches[info.DefaultBranch] = true
	}
	rulesets, _, err := ic.ListRepoRulesets(ctx, owner, name, true)
	if err != nil {
		return sorted(), errors.New("could not list applicable rulesets")
	}
	for _, rs := range rulesets {
		if rs.Target != "" && rs.Target != "branch" {
			continue
		}
		if !rs.FullyRead() {
			if rs.ID <= 0 {
				return sorted(), errors.New("a ruleset summary has no id")
			}
			includesParents := rs.SourceType == "Organization" || rs.SourceType == "Enterprise"
			detail, _, detailErr := ic.GetRepoRuleset(ctx, owner, name, rs.ID, includesParents)
			if detailErr != nil {
				return sorted(), errors.New("could not read a ruleset detail")
			}
			if !detail.FullyRead() {
				return sorted(), errors.New("a ruleset detail is incomplete or uses an unmodelled condition")
			}
			rs = detail
		}
		if rs.Conditions.RefName == nil {
			continue
		}
		for _, pattern := range rs.Conditions.RefName.Include {
			if !strings.HasPrefix(pattern, "refs/heads/") {
				continue
			}
			b := strings.TrimPrefix(pattern, "refs/heads/")
			if strings.ContainsAny(b, "*?[]") || !doctor.ValidBranch(b) {
				continue
			}
			branches[b] = true
		}
	}
	return sorted(), nil
}

func validateInitHint(hint initGithubHint, org string) error {
	if hint.AppID <= 0 || hint.AppID > initGithubHintMaxAppID {
		return errors.New("init hint app id is invalid")
	}
	if !initHintSlugPattern.MatchString(hint.Slug) {
		return errors.New("init hint slug is invalid")
	}
	switch hint.Plan {
	case "", "free", "team", "enterprise":
	default:
		return errors.New("init hint plan is invalid")
	}
	switch hint.RulesetScope {
	case "", "org", "repo":
	default:
		return errors.New("init hint ruleset_scope is invalid")
	}
	if hint.Plan == "free" && hint.RulesetScope != "repo" {
		return errors.New("init hint ruleset_scope is inconsistent with plan")
	}
	if (hint.Plan == "team" || hint.Plan == "enterprise") && hint.RulesetScope != "org" {
		return errors.New("init hint ruleset_scope is inconsistent with plan")
	}
	if len(hint.Repos) > initGithubMaxRepos {
		return errors.New("init hint has too many repositories")
	}
	seen := map[string]bool{}
	for _, full := range hint.Repos {
		if !doctor.ValidRepo(full) {
			return errors.New("init hint repository is invalid")
		}
		owner, _, _ := strings.Cut(full, "/")
		if !strings.EqualFold(owner, org) {
			return errors.New("init hint repository must belong to the organization")
		}
		key := strings.ToLower(full)
		if seen[key] {
			return errors.New("init hint has duplicate repositories")
		}
		seen[key] = true
	}
	return nil
}

func writeInitHintAtomic(path string, data []byte) error {
	parent := filepath.Dir(path)
	if parent != "" && parent != "." {
		if err := os.MkdirAll(parent, 0o700); err != nil {
			return errors.New("could not create hint directory")
		}
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return errors.New("hint output path is not a regular file")
		}
	} else if !os.IsNotExist(err) {
		return errors.New("could not inspect hint output path")
	}
	tmp, err := os.CreateTemp(parent, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return errors.New("could not create hint temp file")
	}
	tmpName := tmp.Name()
	done := false
	defer func() {
		if !done {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return errors.New("could not set hint file mode")
	}
	if _, err := tmp.Write(data); err != nil {
		return errors.New("could not write hint file")
	}
	if err := tmp.Sync(); err != nil {
		return errors.New("could not sync hint file")
	}
	if err := tmp.Close(); err != nil {
		return errors.New("could not close hint file")
	}
	if err := os.Rename(tmpName, path); err != nil {
		return errors.New("could not replace hint file")
	}
	done = true
	return nil
}
