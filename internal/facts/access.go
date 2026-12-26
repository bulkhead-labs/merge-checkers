package facts

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
)

// Roster and repo identity event types written by mc_app.
const (
	TypePersonRolesSet = "person.roles_set"
	TypePersonRemoved  = "person.removed"
	TypeRepoIdentified = "repo.identified"
)

// A3 role IDs. RoleAdmin and RoleMember are shared with the legacy
// person.added form.
const (
	RoleViewer         = "viewer"
	RoleSigner         = "signer"
	RoleRepoManager    = "repo_manager"
	RoleBacktestRunner = "backtest_runner"
	RoleHostManager    = "host_manager"
	RoleAuditor        = "auditor"
)

// A3 permissions. The four role-only permissions can come only from a role
// and cannot be switched. org.read is switchable alongside #233's ten.
const (
	PermissionGateRead        = "gate.read"
	PermissionCodeRead        = "code.read"
	PermissionAuditRead       = "audit.read"
	PermissionReleaseRequest  = "release.request"
	PermissionPolicyPropose   = "policy.propose"
	PermissionSettingsPropose = "settings.propose"
	PermissionPeoplePropose   = "people.propose"
	PermissionPeopleInvite    = "people.invite"
	PermissionBacktestRead    = "backtest.read"
	PermissionBacktestRun     = "backtest.run"
	PermissionOrgRead         = "org.read"

	PermissionReleaseSign     = "release.sign"
	PermissionPeopleApprove   = "people.approve"
	PermissionSettingsApprove = "settings.approve"
	PermissionPolicyApprove   = "policy.approve"

	// MaxGrantRepos bounds one grant or switch repo list.
	MaxGrantRepos = 100
)

var (
	orgScopeRoles = map[string]bool{
		RoleAdmin:       true,
		RoleAuditor:     true,
		RoleHostManager: true,
	}
	repoScopeRoles = map[string]bool{
		RoleViewer:         true,
		RoleMember:         true,
		RoleSigner:         true,
		RoleRepoManager:    true,
		RoleBacktestRunner: true,
	}
	roleOnlyPermissions = map[string]bool{
		PermissionReleaseSign:     true,
		PermissionPeopleApprove:   true,
		PermissionSettingsApprove: true,
		PermissionPolicyApprove:   true,
	}
	switchablePermissions = map[string]bool{
		PermissionGateRead:        true,
		PermissionCodeRead:        true,
		PermissionAuditRead:       true,
		PermissionReleaseRequest:  true,
		PermissionPolicyPropose:   true,
		PermissionSettingsPropose: true,
		PermissionPeoplePropose:   true,
		PermissionPeopleInvite:    true,
		PermissionBacktestRead:    true,
		PermissionBacktestRun:     true,
		PermissionOrgRead:         true,
	}
)

// RepoRef is one identified repository inside a grant or switch.
type RepoRef struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// Grant gives one role for all repos or a picked list, optionally ending at
// EndsAt Unix seconds.
type Grant struct {
	Role     string    `json:"role"`
	AllRepos bool      `json:"all_repos,omitempty"`
	Repos    []RepoRef `json:"repos,omitempty"`
	EndsAt   int64     `json:"ends_at,omitempty"`
}

// PermissionSwitch turns one permission on or off for all repos or a picked
// list. Off beats on when both match.
type PermissionSwitch struct {
	Permission string    `json:"permission"`
	On         bool      `json:"on"`
	AllRepos   bool      `json:"all_repos,omitempty"`
	Repos      []RepoRef `json:"repos,omitempty"`
}

// Access is a person's complete role and switch set.
type Access struct {
	Grants   []Grant            `json:"grants"`
	Switches []PermissionSwitch `json:"switches"`
}

// Authority is the permission and actor access-event position used to write
// a roster change.
type Authority struct {
	Permission string `json:"permission"`
	Seq        int64  `json:"seq"`
}

// PersonRolesSet is the payload of person.roles_set. Subject is person_id.
type PersonRolesSet struct {
	PersonID    string    `json:"person_id"`
	PreviousSeq int64     `json:"previous_seq"`
	Access      Access    `json:"access"`
	ProposalID  string    `json:"proposal_id"`
	Authority   Authority `json:"authority"`
}

// PersonRemoved is the payload of person.removed. Subject is person_id.
type PersonRemoved struct {
	PersonID             string    `json:"person_id"`
	PreviousSeq          int64     `json:"previous_seq"`
	RevokedCredentialIDs []string  `json:"revoked_credential_ids"`
	ProposalID           string    `json:"proposal_id"`
	Authority            Authority `json:"authority"`
}

// RepoIdentified is the payload of repo.identified. Subject is Name.
type RepoIdentified struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

func payloadObject(body []byte) (map[string]any, error) {
	env, err := events.Decode(body)
	if err != nil {
		return nil, err
	}
	obj, ok := env.Payload.(map[string]any)
	if !ok {
		return nil, errors.New("payload is not an object")
	}
	return obj, nil
}

func requireExactFields(obj map[string]any, required []string, optional ...string) error {
	allowed := make(map[string]bool, len(required)+len(optional))
	for _, k := range required {
		allowed[k] = true
		if _, ok := obj[k]; !ok {
			return fmt.Errorf("payload missing field %q", k)
		}
	}
	for _, k := range optional {
		if allowed[k] {
			return fmt.Errorf("duplicate optional field %q", k)
		}
		allowed[k] = true
	}
	for k := range obj {
		if !allowed[k] {
			return fmt.Errorf("payload has unknown field %q", k)
		}
	}
	return nil
}

func jsonStringField(obj map[string]any, key string) (string, error) {
	v, ok := obj[key]
	if !ok {
		return "", fmt.Errorf("payload missing field %q", key)
	}
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("payload field %q must be a JSON string", key)
	}
	return s, nil
}

func jsonBoolField(obj map[string]any, key string) (bool, error) {
	v, ok := obj[key]
	if !ok {
		return false, fmt.Errorf("payload missing field %q", key)
	}
	b, ok := v.(bool)
	if !ok {
		return false, fmt.Errorf("payload field %q must be a JSON boolean", key)
	}
	return b, nil
}

func jsonIntField(obj map[string]any, key string) (int64, error) {
	v, ok := obj[key]
	if !ok {
		return 0, fmt.Errorf("payload missing field %q", key)
	}
	num, ok := v.(interface{ String() string })
	if !ok {
		return 0, fmt.Errorf("payload field %q must be a JSON integer", key)
	}
	raw := num.String()
	if strings.ContainsAny(raw, ".eE") {
		return 0, fmt.Errorf("payload field %q must be a JSON integer", key)
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("payload field %q must be a JSON integer", key)
	}
	return n, nil
}

func jsonArrayField(obj map[string]any, key string) ([]any, error) {
	v, ok := obj[key]
	if !ok {
		return nil, fmt.Errorf("payload missing field %q", key)
	}
	arr, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("payload field %q must be a JSON array", key)
	}
	return arr, nil
}

func jsonObjectField(obj map[string]any, key string) (map[string]any, error) {
	v, ok := obj[key]
	if !ok {
		return nil, fmt.Errorf("payload missing field %q", key)
	}
	o, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("payload field %q must be a JSON object", key)
	}
	return o, nil
}

func parseRepoRef(raw any) (RepoRef, error) {
	obj, ok := raw.(map[string]any)
	if !ok {
		return RepoRef{}, errors.New("repo ref must be a JSON object")
	}
	if err := requireExactFields(obj, []string{"id", "name"}); err != nil {
		return RepoRef{}, err
	}
	id, err := jsonIntField(obj, "id")
	if err != nil {
		return RepoRef{}, err
	}
	name, err := jsonStringField(obj, "name")
	if err != nil {
		return RepoRef{}, err
	}
	return RepoRef{ID: id, Name: name}, nil
}

func parseRepoRefs(raw []any) ([]RepoRef, error) {
	if len(raw) == 0 {
		return nil, errors.New("repos must not be empty")
	}
	if len(raw) > MaxGrantRepos {
		return nil, fmt.Errorf("repos has %d entries, over the %d limit", len(raw), MaxGrantRepos)
	}
	out := make([]RepoRef, 0, len(raw))
	for _, item := range raw {
		ref, err := parseRepoRef(item)
		if err != nil {
			return nil, err
		}
		out = append(out, ref)
	}
	return out, nil
}

func parseScope(obj map[string]any) (bool, []RepoRef, error) {
	_, hasAll := obj["all_repos"]
	_, hasRepos := obj["repos"]
	if hasAll == hasRepos {
		return false, nil, errors.New("scope must have exactly one of all_repos or repos")
	}
	if hasAll {
		all, err := jsonBoolField(obj, "all_repos")
		if err != nil {
			return false, nil, err
		}
		if !all {
			return false, nil, errors.New("all_repos must be true when present")
		}
		return true, nil, nil
	}
	raw, err := jsonArrayField(obj, "repos")
	if err != nil {
		return false, nil, err
	}
	refs, err := parseRepoRefs(raw)
	if err != nil {
		return false, nil, err
	}
	return false, refs, nil
}

func parseAccess(raw any) (Access, error) {
	obj, ok := raw.(map[string]any)
	if !ok {
		return Access{}, errors.New("access must be a JSON object")
	}
	if err := requireExactFields(obj, []string{"grants", "switches"}); err != nil {
		return Access{}, err
	}
	rawGrants, err := jsonArrayField(obj, "grants")
	if err != nil {
		return Access{}, err
	}
	rawSwitches, err := jsonArrayField(obj, "switches")
	if err != nil {
		return Access{}, err
	}
	out := Access{
		Grants:   make([]Grant, 0, len(rawGrants)),
		Switches: make([]PermissionSwitch, 0, len(rawSwitches)),
	}
	for i, item := range rawGrants {
		gobj, ok := item.(map[string]any)
		if !ok {
			return Access{}, fmt.Errorf("grants[%d] must be a JSON object", i)
		}
		if err := requireExactFields(gobj, []string{"role"}, "all_repos", "repos", "ends_at"); err != nil {
			return Access{}, fmt.Errorf("grants[%d]: %w", i, err)
		}
		role, err := jsonStringField(gobj, "role")
		if err != nil {
			return Access{}, fmt.Errorf("grants[%d]: %w", i, err)
		}
		all, refs, err := parseScope(gobj)
		if err != nil {
			return Access{}, fmt.Errorf("grants[%d]: %w", i, err)
		}
		var endsAt int64
		if _, ok := gobj["ends_at"]; ok {
			endsAt, err = jsonIntField(gobj, "ends_at")
			if err != nil {
				return Access{}, fmt.Errorf("grants[%d]: %w", i, err)
			}
			if endsAt < 1 || endsAt > MaxSafeInteger {
				return Access{}, fmt.Errorf("grants[%d]: ends_at must be a positive integer within +/-2^53", i)
			}
		}
		out.Grants = append(out.Grants, Grant{Role: role, AllRepos: all, Repos: refs, EndsAt: endsAt})
	}
	for i, item := range rawSwitches {
		sobj, ok := item.(map[string]any)
		if !ok {
			return Access{}, fmt.Errorf("switches[%d] must be a JSON object", i)
		}
		if err := requireExactFields(sobj, []string{"permission", "on"}, "all_repos", "repos"); err != nil {
			return Access{}, fmt.Errorf("switches[%d]: %w", i, err)
		}
		perm, err := jsonStringField(sobj, "permission")
		if err != nil {
			return Access{}, fmt.Errorf("switches[%d]: %w", i, err)
		}
		on, err := jsonBoolField(sobj, "on")
		if err != nil {
			return Access{}, fmt.Errorf("switches[%d]: %w", i, err)
		}
		all, refs, err := parseScope(sobj)
		if err != nil {
			return Access{}, fmt.Errorf("switches[%d]: %w", i, err)
		}
		out.Switches = append(out.Switches, PermissionSwitch{Permission: perm, On: on, AllRepos: all, Repos: refs})
	}
	return out, nil
}

func parseAuthority(raw any) (Authority, error) {
	obj, ok := raw.(map[string]any)
	if !ok {
		return Authority{}, errors.New("authority must be a JSON object")
	}
	if err := requireExactFields(obj, []string{"permission", "seq"}); err != nil {
		return Authority{}, err
	}
	perm, err := jsonStringField(obj, "permission")
	if err != nil {
		return Authority{}, err
	}
	seq, err := jsonIntField(obj, "seq")
	if err != nil {
		return Authority{}, err
	}
	return Authority{Permission: perm, Seq: seq}, nil
}

// ValidateRepoName checks a GitHub repository name used in repo identities
// and grants.
func ValidateRepoName(name string) error {
	if len(name) < 1 || len(name) > 100 {
		return errors.New("repo name must be 1..100 characters")
	}
	if name == "." || name == ".." {
		return errors.New("repo name must not be . or ..")
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
		if !ok {
			return errors.New("repo name has an invalid character")
		}
	}
	return nil
}

func validateRepoRefs(refs []RepoRef) error {
	if len(refs) < 1 || len(refs) > MaxGrantRepos {
		return fmt.Errorf("repos must have 1..%d entries", MaxGrantRepos)
	}
	for i, ref := range refs {
		if ref.ID < 1 || ref.ID > MaxSafeInteger {
			return errors.New("repo id must be a positive integer within +/-2^53")
		}
		if err := ValidateRepoName(ref.Name); err != nil {
			return err
		}
		if i > 0 {
			prev := refs[i-1]
			if ref.ID < prev.ID {
				return errors.New("repos must be sorted by id")
			}
			if ref.ID == prev.ID {
				return errors.New("repos must not contain duplicate ids")
			}
		}
	}
	return nil
}

// ValidateAccess checks the complete role/switch set: closed role and
// permission sets, unique sorted grants, sorted switches and bounded repo
// lists.
func ValidateAccess(a Access) error {
	if a.Grants == nil {
		return errors.New("grants must be an array")
	}
	if a.Switches == nil {
		return errors.New("switches must be an array")
	}
	seenRoles := map[string]bool{}
	for i, g := range a.Grants {
		if !orgScopeRoles[g.Role] && !repoScopeRoles[g.Role] {
			return fmt.Errorf("unknown role %q", g.Role)
		}
		if seenRoles[g.Role] {
			return fmt.Errorf("duplicate grant for role %q", g.Role)
		}
		if i > 0 && !(a.Grants[i-1].Role < g.Role) {
			return errors.New("grants must be sorted by role and unique")
		}
		seenRoles[g.Role] = true
		if orgScopeRoles[g.Role] {
			if !g.AllRepos || len(g.Repos) != 0 {
				return fmt.Errorf("role %q is org-scoped and must grant all_repos", g.Role)
			}
		} else {
			if g.AllRepos == (len(g.Repos) > 0) {
				return fmt.Errorf("grant %q must have exactly one of all_repos or repos", g.Role)
			}
			if !g.AllRepos {
				if err := validateRepoRefs(g.Repos); err != nil {
					return fmt.Errorf("grant %q: %w", g.Role, err)
				}
			}
		}
		if g.EndsAt != 0 && (g.EndsAt < 1 || g.EndsAt > MaxSafeInteger) {
			return fmt.Errorf("grant %q ends_at is out of range", g.Role)
		}
	}
	hasOrgRead := false
	for _, g := range a.Grants {
		if g.Role == RoleAdmin || g.Role == RoleAuditor || g.Role == RoleHostManager {
			hasOrgRead = true
		}
	}
	for _, s := range a.Switches {
		if s.Permission == PermissionOrgRead && s.On {
			hasOrgRead = true
		}
	}
	seenSwitch := map[string]bool{}
	for i, s := range a.Switches {
		if s.Permission == PermissionPolicyPropose && s.On && !hasOrgRead {
			return errors.New("switching on policy.propose requires org.read")
		}
		if roleOnlyPermissions[s.Permission] {
			return fmt.Errorf("permission %q cannot be switched", s.Permission)
		}
		if !switchablePermissions[s.Permission] {
			return fmt.Errorf("unknown permission %q", s.Permission)
		}
		if s.AllRepos && len(s.Repos) != 0 {
			return fmt.Errorf("switch %q must have exactly one of all_repos or repos", s.Permission)
		}
		scopeKey := "all"
		if !s.AllRepos {
			if len(s.Repos) == 0 {
				return fmt.Errorf("switch %q must have exactly one of all_repos or repos", s.Permission)
			}
			if err := validateRepoRefs(s.Repos); err != nil {
				return fmt.Errorf("switch %q: %w", s.Permission, err)
			}
			var b strings.Builder
			for _, ref := range s.Repos {
				fmt.Fprintf(&b, "%020d:%s;", ref.ID, strings.ToLower(ref.Name))
			}
			scopeKey = b.String()
		}
		key := s.Permission + "\x00" + scopeKey
		if seenSwitch[key] {
			return fmt.Errorf("duplicate switch for permission %q on the same scope", s.Permission)
		}
		seenSwitch[key] = true
		if i > 0 {
			prev := a.Switches[i-1]
			prevScope := "all"
			if !prev.AllRepos {
				var b strings.Builder
				for _, ref := range prev.Repos {
					fmt.Fprintf(&b, "%020d:%s;", ref.ID, strings.ToLower(ref.Name))
				}
				prevScope = b.String()
			}
			prevKey := prev.Permission + "\x00" + prevScope
			if !(prevKey < key) {
				return errors.New("switches must be sorted by permission and scope, without duplicates")
			}
		}
	}
	return nil
}

// ValidateAuthority checks an authority permission and event position.
func ValidateAuthority(a Authority) error {
	if !switchablePermissions[a.Permission] && !roleOnlyPermissions[a.Permission] {
		return fmt.Errorf("unknown permission %q", a.Permission)
	}
	if a.Seq < 1 || a.Seq > MaxSafeInteger {
		return errors.New("authority seq must be a positive integer within +/-2^53")
	}
	return nil
}

// ValidatePersonRolesSet validates a person.roles_set payload.
func ValidatePersonRolesSet(p PersonRolesSet) error {
	if err := ValidatePersonID(p.PersonID); err != nil {
		return err
	}
	if p.PreviousSeq < 0 || p.PreviousSeq > MaxSafeInteger {
		return errors.New("previous_seq is out of range")
	}
	if err := ValidateAccess(p.Access); err != nil {
		return err
	}
	if err := ValidateProposalID(p.ProposalID); err != nil {
		return err
	}
	return ValidateAuthority(p.Authority)
}

// ValidatePersonRemoved validates a person.removed payload.
func ValidatePersonRemoved(p PersonRemoved) error {
	if err := ValidatePersonID(p.PersonID); err != nil {
		return err
	}
	if p.PreviousSeq < 1 || p.PreviousSeq > MaxSafeInteger {
		return errors.New("previous_seq must be a positive integer within +/-2^53")
	}
	if p.RevokedCredentialIDs == nil {
		return errors.New("revoked_credential_ids must be an array")
	}
	for i, id := range p.RevokedCredentialIDs {
		if _, err := ValidateCredentialID(id); err != nil {
			return fmt.Errorf("revoked_credential_ids[%d] %v", i, err)
		}
		if i > 0 && !(p.RevokedCredentialIDs[i-1] < id) {
			return errors.New("revoked_credential_ids must be sorted and unique")
		}
	}
	if err := ValidateProposalID(p.ProposalID); err != nil {
		return err
	}
	return ValidateAuthority(p.Authority)
}

// ValidateRepoIdentified validates a repo.identified payload.
func ValidateRepoIdentified(p RepoIdentified) error {
	if p.ID < 1 || p.ID > MaxSafeInteger {
		return errors.New("repo id must be a positive integer within +/-2^53")
	}
	return ValidateRepoName(p.Name)
}

// CanonicalAccessBytes returns the exact canonical JSON bytes of access.
func CanonicalAccessBytes(a Access) ([]byte, error) {
	return jcs.Marshal(a)
}

// DecodePersonRolesSet strictly decodes and validates a person.roles_set
// payload.
func DecodePersonRolesSet(body []byte) (PersonRolesSet, error) {
	obj, err := payloadObject(body)
	if err != nil {
		return PersonRolesSet{}, err
	}
	if err := requireExactFields(obj, []string{"person_id", "previous_seq", "access", "proposal_id", "authority"}); err != nil {
		return PersonRolesSet{}, err
	}
	personID, err := jsonStringField(obj, "person_id")
	if err != nil {
		return PersonRolesSet{}, err
	}
	prev, err := jsonIntField(obj, "previous_seq")
	if err != nil {
		return PersonRolesSet{}, err
	}
	rawAccess, err := jsonObjectField(obj, "access")
	if err != nil {
		return PersonRolesSet{}, err
	}
	access, err := parseAccess(rawAccess)
	if err != nil {
		return PersonRolesSet{}, fmt.Errorf("access: %w", err)
	}
	proposalID, err := jsonStringField(obj, "proposal_id")
	if err != nil {
		return PersonRolesSet{}, err
	}
	rawAuthority, err := jsonObjectField(obj, "authority")
	if err != nil {
		return PersonRolesSet{}, err
	}
	authority, err := parseAuthority(rawAuthority)
	if err != nil {
		return PersonRolesSet{}, fmt.Errorf("authority: %w", err)
	}
	p := PersonRolesSet{
		PersonID: personID, PreviousSeq: prev, Access: access,
		ProposalID: proposalID, Authority: authority,
	}
	if err := ValidatePersonRolesSet(p); err != nil {
		return PersonRolesSet{}, err
	}
	return p, nil
}

// DecodePersonRemoved strictly decodes and validates a person.removed
// payload.
func DecodePersonRemoved(body []byte) (PersonRemoved, error) {
	obj, err := payloadObject(body)
	if err != nil {
		return PersonRemoved{}, err
	}
	if err := requireExactFields(obj, []string{"person_id", "previous_seq", "revoked_credential_ids", "proposal_id", "authority"}); err != nil {
		return PersonRemoved{}, err
	}
	personID, err := jsonStringField(obj, "person_id")
	if err != nil {
		return PersonRemoved{}, err
	}
	prev, err := jsonIntField(obj, "previous_seq")
	if err != nil {
		return PersonRemoved{}, err
	}
	rawCreds, err := jsonArrayField(obj, "revoked_credential_ids")
	if err != nil {
		return PersonRemoved{}, err
	}
	creds := make([]string, 0, len(rawCreds))
	for i, item := range rawCreds {
		s, ok := item.(string)
		if !ok {
			return PersonRemoved{}, fmt.Errorf("revoked_credential_ids[%d] must be a JSON string", i)
		}
		creds = append(creds, s)
	}
	proposalID, err := jsonStringField(obj, "proposal_id")
	if err != nil {
		return PersonRemoved{}, err
	}
	rawAuthority, err := jsonObjectField(obj, "authority")
	if err != nil {
		return PersonRemoved{}, err
	}
	authority, err := parseAuthority(rawAuthority)
	if err != nil {
		return PersonRemoved{}, fmt.Errorf("authority: %w", err)
	}
	p := PersonRemoved{
		PersonID: personID, PreviousSeq: prev, RevokedCredentialIDs: creds,
		ProposalID: proposalID, Authority: authority,
	}
	if err := ValidatePersonRemoved(p); err != nil {
		return PersonRemoved{}, err
	}
	return p, nil
}

// DecodeRepoIdentified strictly decodes and validates a repo.identified
// payload.
func DecodeRepoIdentified(body []byte) (RepoIdentified, error) {
	obj, err := payloadObject(body)
	if err != nil {
		return RepoIdentified{}, err
	}
	if err := requireExactFields(obj, []string{"id", "name"}); err != nil {
		return RepoIdentified{}, err
	}
	id, err := jsonIntField(obj, "id")
	if err != nil {
		return RepoIdentified{}, err
	}
	name, err := jsonStringField(obj, "name")
	if err != nil {
		return RepoIdentified{}, err
	}
	p := RepoIdentified{ID: id, Name: name}
	if err := ValidateRepoIdentified(p); err != nil {
		return RepoIdentified{}, err
	}
	return p, nil
}
