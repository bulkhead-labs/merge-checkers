package ghfake

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

type RefUpdate struct {
	Old string
	New string
	Ref string
}

type PushRefusal struct {
	Ref    string
	Reason string
}

type pushActor struct {
	Login          string
	Kind           authKind
	Permissions    map[string]string
	RepoRole       string
	InstallationID int64
	AppID          int64
}

func (f *Fake) isSmartHTTPPath(path string) bool {
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(parts) < 3 {
		return false
	}
	if !strings.HasSuffix(parts[1], ".git") || len(parts[1]) <= len(".git") {
		return false
	}
	rest := strings.Join(parts[2:], "/")
	return rest == "info/refs" || rest == "git-upload-pack" || rest == "git-receive-pack"
}

func parseSmartHTTPPath(path string) (owner, repoName, rest string, ok bool) {
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(parts) < 3 {
		return "", "", "", false
	}
	owner = parts[0]
	repoGit := parts[1]
	if !strings.HasSuffix(repoGit, ".git") {
		return "", "", "", false
	}
	repoName = strings.TrimSuffix(repoGit, ".git")
	rest = strings.Join(parts[2:], "/")
	return owner, repoName, rest, true
}

func gitBasicAuth(r *http.Request) (string, bool) {
	raw := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(strings.ToLower(raw), "basic ") {
		return "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw[6:]))
	if err != nil {
		return "", false
	}
	_, password, ok := strings.Cut(string(decoded), ":")
	if !ok || password == "" {
		return "", false
	}
	return password, true
}

func writeGitAuthError(w http.ResponseWriter, apiErr *apiError) {
	if apiErr.Status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Basic realm="GitHub"`)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(apiErr.Status)
	_, _ = w.Write([]byte(`{"message":` + fmt.Sprintf("%q", apiErr.Message) + `,"status":` + fmt.Sprintf("%d", apiErr.Status) + `}`))
}

func (f *Fake) authenticateGit(r *http.Request, owner, repoName string, needWrite bool) (*Repo, *pushActor, *apiError) {
	token, ok := gitBasicAuth(r)
	if !ok {
		return nil, nil, refusalMissingAuth
	}
	now := f.nowFunc()
	prefix := tokenPrefix(token)
	if prefix == "" {
		return nil, nil, refusalBadCredentials
	}
	hash := hashToken(token)
	f.mu.Lock()
	rec := f.store.state.Tokens[hash]
	if rec == nil {
		f.mu.Unlock()
		return nil, nil, refusalBadCredentials
	}
	recCopy := *rec
	repo := f.repoByOwnerNameLocked(owner, repoName)
	var repoCopy *Repo
	if repo != nil {
		repoCopy = copyRepo(repo)
	}
	var instCopy *Installation
	if rec.Kind == "installation" {
		if inst := f.store.state.Installations[rec.InstallationID]; inst != nil {
			instCopy = copyInstallation(inst)
		}
	}
	var user *User
	if rec.Kind == "user" {
		if u := f.userLocked(rec.UserLogin); u != nil {
			c := *u
			user = &c
		}
	}
	var repoRole string
	if user != nil && repoCopy != nil {
		repoRole = effectiveRepoRoleLocked(f.store.state, repoCopy, user.Login)
	}
	var scopeOK bool
	if rec.Kind == "installation" && instCopy != nil && repoCopy != nil {
		tokenCopy := TokenRecord{Kind: "installation", InstallationID: rec.InstallationID, AppID: rec.AppID, Permissions: copyPermissions(rec.Permissions), AllRepos: rec.AllRepos, RepoIDs: append([]int64(nil), rec.RepoIDs...)}
		scopeOK = installationCoversRepoLocked(instCopy, repoCopy) && tokenCoversRepoLocked(f.store.state, &tokenCopy, repoCopy)
	}
	f.mu.Unlock()

	if !recCopy.ExpiresAt.After(now) {
		return nil, nil, refusalBadCredentials
	}
	if repoCopy == nil {
		return nil, nil, refusalNotFound
	}
	switch prefix {
	case tokenPrefixInstallation:
		if recCopy.Kind != "installation" {
			return nil, nil, refusalBadCredentials
		}
		if instCopy == nil {
			return nil, nil, refusalBadCredentials
		}
		if instCopy.Suspended {
			return nil, nil, refusalInstallSuspended
		}
		if !scopeOK {
			return nil, nil, refusalNotFound
		}
		perms := copyPermissions(recCopy.Permissions)
		level := "read"
		if needWrite {
			level = "write"
		}
		if !permissionAtLeast(perms, "contents", level) {
			return nil, nil, refusalPermission("contents", level)
		}
		return repoCopy, &pushActor{Kind: authInstallation, Permissions: perms, InstallationID: recCopy.InstallationID, AppID: recCopy.AppID}, nil
	case tokenPrefixUser:
		if recCopy.Kind != "user" || user == nil {
			return nil, nil, refusalBadCredentials
		}
		if repoRole == "" {
			return nil, nil, refusalNotFound
		}
		level := "read"
		if needWrite {
			level = "write"
		}
		if !roleAtLeast(repoRole, level) {
			return nil, nil, refusalPermission("contents", level)
		}
		return repoCopy, &pushActor{Kind: authUser, Login: user.Login, RepoRole: repoRole}, nil
	}
	return nil, nil, refusalBadCredentials
}

func (f *Fake) handleSmartHTTP(w http.ResponseWriter, r *http.Request) {
	owner, repoName, rest, ok := parseSmartHTTPPath(r.URL.Path)
	if !ok || validateOwnerOrRepoName("owner", owner) != nil || validateOwnerOrRepoName("repo", repoName) != nil {
		writeGitAuthError(w, refusalNotFound)
		return
	}
	needWrite := rest == "git-receive-pack"
	if rest == "info/refs" {
		service := r.URL.Query().Get("service")
		if service == "git-receive-pack" {
			needWrite = true
		} else {
			needWrite = false
		}
	}
	var repo *Repo
	var actor *pushActor
	var apiErr *apiError
	switch r.Method {
	case http.MethodGet:
		if rest != "info/refs" {
			writeAPIError(w, refusalNotFound)
			return
		}
		service := r.URL.Query().Get("service")
		if service != "git-upload-pack" && service != "git-receive-pack" {
			writeAPIError(w, newAPIError(http.StatusBadRequest, "unsupported service"))
			return
		}
		repo, actor, apiErr = f.authenticateGit(r, owner, repoName, needWrite)
		if apiErr != nil {
			writeGitAuthError(w, apiErr)
			return
		}
		_ = actor
		f.serveInfoRefs(w, r, repo, service)
	case http.MethodPost:
		if rest != "git-upload-pack" && rest != "git-receive-pack" {
			writeAPIError(w, refusalNotFound)
			return
		}
		repo, actor, apiErr = f.authenticateGit(r, owner, repoName, needWrite)
		if apiErr != nil {
			writeGitAuthError(w, apiErr)
			return
		}
		if rest == "git-upload-pack" {
			f.serveUploadPack(w, r, repo)
		} else {
			f.serveReceivePack(w, r, repo, actor)
		}
	default:
		writeAPIError(w, refusalNotFound)
	}
}

func gitProtocolEnv(r *http.Request) []string {
	proto := strings.TrimSpace(r.Header.Get("Git-Protocol"))
	if proto == "" {
		return nil
	}
	if !regexp.MustCompile(`^version=[0-9]+$`).MatchString(proto) {
		return nil
	}
	return []string{"GIT_PROTOCOL=" + proto}
}

func pktLine(s string) string {
	n := len(s) + 4
	return fmt.Sprintf("%04x", n) + s
}

func (f *Fake) serveInfoRefs(w http.ResponseWriter, r *http.Request, repo *Repo, service string) {
	out, err := f.advertiseGitRefs(repo, service, gitProtocolEnv(r))
	if service == "git-upload-pack" {
		w.Header().Set("Content-Type", "application/x-git-upload-pack-advertisement")
	} else {
		w.Header().Set("Content-Type", "application/x-git-receive-pack-advertisement")
	}
	if err != nil {
		writeGitAuthError(w, newAPIError(http.StatusInternalServerError, "git advertise-refs failed"))
		return
	}
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(pktLine("# service="+service+"\n") + "0000"))
	_, _ = w.Write(out)
}

func (f *Fake) serveUploadPack(w http.ResponseWriter, r *http.Request, repo *Repo) {
	data, err := readAllBody(r)
	if err != nil {
		writeAPIError(w, newAPIError(http.StatusBadRequest, "bad request body"))
		return
	}
	dir := f.store.repoDir(repo.Owner, repo.Name)
	out, errOut, err := f.git.run("", data, gitProtocolEnv(r), "upload-pack", "--stateless-rpc", dir)
	if err != nil {
		_ = errOut
		writeAPIError(w, newAPIError(http.StatusInternalServerError, "git upload-pack failed"))
		return
	}
	w.Header().Set("Content-Type", "application/x-git-upload-pack-result")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out)
}

func (f *Fake) serveReceivePack(w http.ResponseWriter, r *http.Request, repo *Repo, actor *pushActor) {
	data, err := readAllBody(r)
	if err != nil {
		writeAPIError(w, newAPIError(http.StatusBadRequest, "bad request body"))
		return
	}
	updates, caps, packOffset, err := parseReceivePackCommandsAt(data)
	if err != nil {
		writeAPIError(w, newAPIError(http.StatusBadRequest, "bad receive-pack request"))
		return
	}
	res := f.updateRefs(repo, refUpdateCtx{
		Actor:          actor,
		Path:           "push",
		PushData:       data,
		PushPackOffset: packOffset,
		PushExtraEnv:   gitProtocolEnv(r),
	}, updates)
	if res.Err != nil {
		writeAPIError(w, res.Err)
		return
	}
	if len(res.Refusals) > 0 {
		w.Header().Set("Content-Type", "application/x-git-receive-pack-result")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(buildReceiveReport(updates, res.Refusals, caps)))
		return
	}
	w.Header().Set("Content-Type", "application/x-git-receive-pack-result")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(res.Output)
}

func readAllBody(r *http.Request) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r.Body, 64<<20))
}

func parsePktLine(data []byte, offset int) (payload []byte, next int, flush bool, err error) {
	if offset+4 > len(data) {
		return nil, offset, false, errors.New("truncated pkt-line")
	}
	hexLen := string(data[offset : offset+4])
	parsed, err := strconv.ParseUint(hexLen, 16, 16)
	if err != nil {
		return nil, offset, false, fmt.Errorf("bad pkt-line length")
	}
	length := int(parsed)
	if length == 0 {
		return nil, offset + 4, true, nil
	}
	if length < 4 || offset+length > len(data) {
		return nil, offset, false, errors.New("bad pkt-line length")
	}
	return data[offset+4 : offset+length], offset + length, false, nil
}

func parseReceivePackCommandsAt(data []byte) ([]RefUpdate, string, int, error) {
	var updates []RefUpdate
	var caps string
	offset := 0
	first := true
	for {
		line, next, flush, err := parsePktLine(data, offset)
		if err != nil {
			return nil, "", 0, err
		}
		if flush {
			offset = next
			break
		}
		offset = next
		text := string(line)
		if first {
			first = false
			if idx := strings.IndexByte(text, 0); idx >= 0 {
				caps = text[idx+1:]
				text = text[:idx]
			}
		}
		text = strings.TrimRight(text, "\n")
		fields := strings.Fields(text)
		if len(fields) != 3 {
			return nil, "", 0, fmt.Errorf("malformed ref update")
		}
		if !isZeroOrSHA(fields[0]) || !isZeroOrSHA(fields[1]) || !strings.HasPrefix(fields[2], "refs/") {
			return nil, "", 0, fmt.Errorf("malformed ref update")
		}
		updates = append(updates, RefUpdate{Old: fields[0], New: fields[1], Ref: fields[2]})
		if len(updates) > 1000 {
			return nil, "", 0, errors.New("too many ref updates")
		}
	}
	if len(updates) == 0 {
		return nil, "", 0, errors.New("no ref updates")
	}
	return updates, caps, offset, nil
}

func isZeroOrSHA(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	allZero := true
	for _, c := range s {
		if c != '0' {
			allZero = false
		}
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	_ = allZero
	return true
}

func buildReceiveReport(updates []RefUpdate, refusals []PushRefusal, caps string) string {
	refused := map[string]string{}
	for _, r := range refusals {
		refused[r.Ref] = r.Reason
	}
	var inner strings.Builder
	inner.WriteString(pktLine("unpack ok\n"))
	for _, u := range updates {
		if reason, bad := refused[u.Ref]; bad {
			inner.WriteString(pktLine("ng " + u.Ref + " " + reason + "\n"))
		} else if len(refusals) > 0 {
			inner.WriteString(pktLine("ng " + u.Ref + " " + pushDeclinedReason + "\n"))
		} else {
			inner.WriteString(pktLine("ok " + u.Ref + "\n"))
		}
	}
	inner.WriteString("0000")
	payload := inner.String()
	if strings.Contains(caps, "side-band-64k") {
		var b strings.Builder
		const chunk = 65000
		for len(payload) > 0 {
			n := len(payload)
			if n > chunk {
				n = chunk
			}
			b.WriteString(pktLine("\x01" + payload[:n]))
			payload = payload[n:]
		}
		b.WriteString("0000")
		return b.String()
	}
	if strings.Contains(caps, "side-band") {
		var b strings.Builder
		const chunk = 900
		for len(payload) > 0 {
			n := len(payload)
			if n > chunk {
				n = chunk
			}
			b.WriteString(pktLine("\x01" + payload[:n]))
			payload = payload[n:]
		}
		b.WriteString("0000")
		return b.String()
	}
	return payload
}

// afterPush is the git receive-pack path into afterRefChange.
func (f *Fake) afterPush(repo *Repo, updates []RefUpdate, actor *pushActor) {
	f.afterRefChange(repo, updates, actor)
}

// afterRefChange runs after any successful ref write (git receive-pack or
// REST ref create/update/delete). It records repository activity for branch
// changes, updates open PR head/base SHAs, and emits push and
// pull_request.synchronize webhook events with the real pusher as sender.
func (f *Fake) afterRefChange(repo *Repo, updates []RefUpdate, actor *pushActor) {
	changed := false
	for _, u := range updates {
		if !strings.EqualFold(u.Old, u.New) {
			changed = true
			break
		}
	}
	if !changed {
		return
	}
	now := f.nowFunc()
	rk := repoKey(repo.Owner, repo.Name)
	dir := f.store.repoDir(repo.Owner, repo.Name)

	// Classify each ref change before taking the state lock. Activity types
	// are only recorded for branch refs; forced is reported for every ref,
	// and moving an existing tag is always a forced update.
	types := make([]string, len(updates))
	forced := make([]bool, len(updates))
	for i, u := range updates {
		if strings.EqualFold(u.Old, u.New) {
			continue
		}
		if !strings.HasPrefix(u.Ref, "refs/heads/") {
			if strings.HasPrefix(u.Ref, "refs/tags/") && !isZeroSHA(u.Old) && !isZeroSHA(u.New) {
				forced[i] = true
			}
			continue
		}
		switch {
		case isZeroSHA(u.Old):
			types[i] = "branch_creation"
		case isZeroSHA(u.New):
			types[i] = "branch_deletion"
		default:
			if ok, err := f.git.isAncestor(dir, nil, u.Old, u.New); err == nil && ok {
				types[i] = "push"
			} else {
				types[i] = "force_push"
				forced[i] = true
			}
		}
	}

	type syncEvent struct {
		pr  PullRequest
		ref string
	}
	var syncs []syncEvent
	f.mu.Lock()
	ident := f.consumeRefIdentityLocked(actor)
	storedRepo := f.store.state.Repos[rk]
	if storedRepo != nil {
		storedRepo.PushedAt = &now
		storedRepo.UpdatedAt = now
	}
	for i, u := range updates {
		if strings.EqualFold(u.Old, u.New) || !strings.HasPrefix(u.Ref, "refs/heads/") {
			continue
		}
		branch := strings.TrimPrefix(u.Ref, "refs/heads/")
		for _, p := range f.store.state.PullRequests {
			if p.Repo != rk || p.State != "open" {
				continue
			}
			if p.BaseRef == branch && p.BaseSHA != u.New && !isZeroSHA(u.New) {
				p.BaseSHA = u.New
				p.UpdatedAt = now
			}
			// A fork's head branch lives in another repo; a same-named
			// branch in the base repo is unrelated.
			if p.HeadRepo == "" && p.HeadRef == branch && p.HeadSHA != u.New && !isZeroSHA(u.New) {
				p.HeadSHA = u.New
				p.UpdatedAt = now
				cp := *p
				if p.Body != nil {
					b := *p.Body
					cp.Body = &b
				}
				syncs = append(syncs, syncEvent{pr: cp, ref: u.Ref})
			}
		}
		if types[i] != "" {
			f.appendActivityLocked(rk, u.Old, u.New, u.Ref, types[i], ident, now)
		}
	}
	_ = f.persistLocked()
	f.mu.Unlock()

	for i, u := range updates {
		if strings.EqualFold(u.Old, u.New) {
			continue
		}
		payload := map[string]any{
			"ref":        u.Ref,
			"before":     u.Old,
			"after":      u.New,
			"created":    isZeroSHA(u.Old) && !isZeroSHA(u.New),
			"deleted":    !isZeroSHA(u.Old) && isZeroSHA(u.New),
			"forced":     forced[i],
			"repository": repoEventPayload(repo),
			"sender":     ident.webhookUser(),
			"pusher":     ident.pusherPayload(),
		}
		f.emit(Event{Type: "push", Repo: rk, Payload: payload})
	}
	for _, s := range syncs {
		payload := f.prEventPayload(&s.pr, repo)
		payload["action"] = "synchronize"
		payload["sender"] = ident.webhookUser()
		f.emit(Event{Type: "pull_request", Action: "synchronize", Repo: rk, Payload: payload})
	}
}
