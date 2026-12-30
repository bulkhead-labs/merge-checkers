package engine

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"strings"
)

type genPerson struct {
	Name     string
	GitHubID int64
}

func genPeople() []genPerson {
	return []genPerson{
		{Name: "alice", GitHubID: 101},
		{Name: "bob", GitHubID: 102},
		{Name: "carol", GitHubID: 103},
	}
}

func genClasses() []ChangeClass {
	return []ChangeClass{ClassOrdinary, ClassSensitive, ClassPrivileged}
}

func genVerdictKinds() []VerdictKind {
	return []VerdictKind{VerdictError, VerdictPass, VerdictDeny, VerdictGrey}
}

func genHex(r *rand.Rand, n int) string {
	const digits = "0123456789abcdef"
	b := make([]byte, n)
	for i := range b {
		b[i] = digits[r.IntN(len(digits))]
	}
	return string(b)
}

func newGenRand(seed uint64) *rand.Rand {
	return rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
}

func randFromBytes(data []byte) *rand.Rand {
	sum := sha256.Sum256(data)
	return rand.New(rand.NewPCG(
		binary.LittleEndian.Uint64(sum[0:8]),
		binary.LittleEndian.Uint64(sum[8:16]),
	))
}

func randPerm(r *rand.Rand, n int) []int {
	p := make([]int, n)
	for i := range p {
		p[i] = i
	}
	for i := n - 1; i > 0; i-- {
		j := r.IntN(i + 1)
		p[i], p[j] = p[j], p[i]
	}
	return p
}

func genPolicy(r *rand.Rand, allowInvalid bool) Policy {
	nchecks := 1 + r.IntN(6)
	checks := make([]Check, 0, nchecks)
	hasRequired := false
	for i := 0; i < nchecks; i++ {
		mode := ModeRequired
		if r.IntN(4) == 0 {
			mode = ModeAdvisory
		}
		if mode == ModeRequired {
			hasRequired = true
		}
		c := Check{
			ID:     fmt.Sprintf("check-%d", i),
			Mode:   mode,
			Weight: 1 + r.IntN(5),
		}
		if r.IntN(3) == 0 {
			cw := make(map[ChangeClass]int)
			for _, cls := range genClasses() {
				if r.IntN(2) == 0 {
					cw[cls] = 1 + r.IntN(5)
				}
			}
			if len(cw) > 0 {
				c.ClassWeights = cw
			}
		}
		checks = append(checks, c)
	}
	if !hasRequired {
		checks[0].Mode = ModeRequired
	}
	p := Policy{
		Checks:     checks,
		Thresholds: make(map[ChangeClass]Thresholds),
	}
	for _, cls := range genClasses() {
		total := totalRequiredWeight(p, cls)
		p.Thresholds[cls] = Thresholds{
			Hold: 1 + r.IntN(total),
			Pass: 1 + r.IntN(total),
		}
	}
	people := genPeople()
	napp := 1 + r.IntN(3)
	approvers := make([]string, napp)
	for i := 0; i < napp; i++ {
		approvers[i] = people[i].Name
	}
	p.Release = ReleaseRule{
		Required:            1 + r.IntN(napp),
		Approvers:           approvers,
		AllowInitiators:     r.IntN(2) == 0,
		AllowSyncedPasskeys: r.IntN(2) == 0,
	}
	if r.IntN(3) == 0 {
		p.Release.AAGUIDs = []string{"aaguid-1", "aaguid-2"}
	}
	if allowInvalid && r.IntN(8) == 0 {
		mutateInvalidPolicy(r, &p)
	}
	return p
}

func mutateInvalidPolicy(r *rand.Rand, p *Policy) {
	switch r.IntN(10) {
	case 0:
		p.Checks = nil
	case 1:
		if len(p.Checks) > 0 {
			p.Checks[0].ID = "BAD"
		}
	case 2:
		if len(p.Checks) > 0 {
			p.Checks = append(p.Checks, p.Checks[0])
		}
	case 3:
		if len(p.Checks) > 0 {
			if r.IntN(2) == 0 {
				p.Checks[0].Weight = 0
			} else {
				p.Checks[0].Weight = 1001
			}
		}
	case 4:
		if len(p.Thresholds) > 0 {
			delete(p.Thresholds, genClasses()[r.IntN(3)])
		}
	case 5:
		cls := genClasses()[r.IntN(3)]
		th := p.Thresholds[cls]
		if r.IntN(2) == 0 {
			th.Hold = 0
		} else {
			th.Pass = 0
		}
		p.Thresholds[cls] = th
	case 6:
		if r.IntN(2) == 0 {
			p.Release.Required = 0
		} else {
			p.Release.Required = len(p.Release.Approvers) + 1
		}
	case 7:
		if len(p.Release.Approvers) > 0 {
			p.Release.Approvers = append(append([]string{}, p.Release.Approvers...), p.Release.Approvers[0])
		}
	case 8:
		if len(p.Release.Approvers) > 0 {
			p.Release.Approvers[0] = "alice\xff"
		} else {
			p.Release.Approvers = []string{"alice\xff"}
		}
	case 9:
		p.Release.AAGUIDs = []string{"aaguid-\xff"}
	}
}

func genInput(r *rand.Rand, allowInvalid bool) Input {
	p := genPolicy(r, allowInvalid)
	key := Key{
		Org:        testOrg,
		Repo:       testRepo,
		Head:       genHex(r, 40),
		Base:       genHex(r, 40),
		BaseRef:    []string{"main", "dev", "release/v1", "Main"}[r.IntN(4)],
		PolicyHash: HashPolicy(p),
	}
	if r.IntN(10) == 0 {
		key.Head = genHex(r, 64)
	}
	if allowInvalid && r.IntN(20) == 0 {
		key.Org = "acme\xff"
	}
	pr := int64(1 + r.IntN(10))
	if r.IntN(10) == 0 {
		pr = 0
	}
	if allowInvalid && r.IntN(24) == 0 {
		pr = maxJCSInteger + 1
	}
	cls := genClasses()[r.IntN(3)]
	people := genPeople()
	var initiators []int64
	for _, person := range people {
		if r.IntN(4) == 0 {
			initiators = append(initiators, person.GitHubID)
		}
	}
	if allowInvalid && r.IntN(24) == 0 {
		initiators = append(initiators, maxJCSInteger+1)
	}
	s := Subject{Key: key, PR: pr, Class: cls, Initiators: initiators, InitiatorsComplete: r.IntN(2) == 0, DeniesKnown: true}
	id := DecisionID(key)

	var verdicts []Verdict
	for _, c := range p.Checks {
		if r.IntN(100) < 15 {
			continue
		}
		kind := genVerdictKinds()[r.IntN(4)]
		v := Verdict{
			Check:    c.ID,
			Decision: id,
			Kind:     kind,
			At:       int64(10 + r.IntN(90)),
			Run:      fmt.Sprintf("run-%d", r.IntN(1000)),
		}
		verdicts = append(verdicts, v)
		if r.IntN(10) == 0 {
			v2 := v
			v2.Kind = genVerdictKinds()[r.IntN(4)]
			v2.Run = fmt.Sprintf("run-%d", r.IntN(1000))
			v2.At = int64(10 + r.IntN(90))
			verdicts = append(verdicts, v2)
		}
	}
	var maxAt int64
	for _, v := range verdicts {
		if v.At > maxAt {
			maxAt = v.At
		}
	}

	nrel := r.IntN(3)
	releases := make([]Release, 0, nrel)
	for i := 0; i < nrel; i++ {
		rel := genValidRelease(r, p, s, i, maxAt)
		if r.IntN(100) < 45 {
			mutateRelease(r, p, &rel, s, maxAt)
		}
		releases = append(releases, rel)
	}
	return Input{Policy: p, Subject: s, Verdicts: verdicts, Releases: releases}
}

func genValidRelease(r *rand.Rand, p Policy, s Subject, idx int, maxAt int64) Release {
	expires := int64(500 + r.IntN(500))
	signedAt := maxAt + int64(r.IntN(int(expires-maxAt)+1))
	action := ReleaseAction{
		Action:     "release",
		Org:        s.Key.Org,
		Repo:       s.Key.Repo,
		PR:         s.PR,
		Head:       s.Key.Head,
		Base:       s.Key.Base,
		BaseRef:    s.Key.BaseRef,
		Decision:   DecisionID(s.Key),
		PolicyHash: s.Key.PolicyHash,
		Nonce:      fmt.Sprintf("nonce-%d", idx),
		Expires:    expires,
	}
	people := genPeople()
	byName := make(map[string]genPerson, len(people))
	for _, pi := range people {
		byName[pi.Name] = pi
	}
	var eligible []genPerson
	for _, name := range p.Release.Approvers {
		pi, ok := byName[name]
		if !ok {
			continue
		}
		if !p.Release.AllowInitiators && (pi.GitHubID == 0 || containsID(s.Initiators, pi.GitHubID)) {
			continue
		}
		eligible = append(eligible, pi)
	}
	required := p.Release.Required
	if required < 1 {
		required = 1
	}
	var signers []genPerson
	if len(eligible) >= required {
		perm := randPerm(r, len(eligible))
		for i := 0; i < required; i++ {
			signers = append(signers, eligible[perm[i]])
		}
	} else {
		names := append([]string(nil), p.Release.Approvers...)
		for i := 0; i < required && len(names) > 0; i++ {
			j := r.IntN(len(names))
			name := names[j]
			names = append(names[:j], names[j+1:]...)
			pi, ok := byName[name]
			if !ok {
				pi = genPerson{Name: name, GitHubID: 100 + int64(i)}
			}
			signers = append(signers, pi)
		}
	}
	digest, _ := action.Digest()
	sigs := make([]Signature, 0, len(signers))
	for _, pi := range signers {
		sig := Signature{
			Person:       pi.Name,
			GitHubID:     pi.GitHubID,
			Credential:   fmt.Sprintf("cred-%s-%d", pi.Name, idx),
			Digest:       digest,
			UserVerified: true,
			AAGUID:       "aaguid-1",
			UsableAfter:  0,
			SignedAt:     signedAt,
		}
		if len(p.Release.AAGUIDs) > 0 {
			sig.AAGUID = p.Release.AAGUIDs[r.IntN(len(p.Release.AAGUIDs))]
		}
		if p.Release.AllowSyncedPasskeys && r.IntN(4) == 0 {
			sig.BackupEligible = true
		}
		if signedAt > 0 && r.IntN(5) == 0 {
			sig.UsableAfter = int64(r.IntN(int(signedAt) + 1))
		}
		if p.Release.AllowInitiators && r.IntN(4) == 0 {
			sig.GitHubID = int64(r.IntN(3))
		}
		sigs = append(sigs, sig)
	}
	return Release{Action: action, Signatures: sigs}
}

func mutateRelease(r *rand.Rand, p Policy, rel *Release, s Subject, maxAt int64) {
	actionMutated := false
	switch r.IntN(24) {
	case 0:
		rel.Action.Action = "approve"
		actionMutated = true
	case 1:
		rel.Action.Org = "other"
		actionMutated = true
	case 2:
		rel.Action.Repo = "other"
		actionMutated = true
	case 3:
		rel.Action.PR++
		actionMutated = true
	case 4:
		rel.Action.Head = genHex(r, 40)
		actionMutated = true
	case 5:
		rel.Action.Base = genHex(r, 40)
		actionMutated = true
	case 6:
		rel.Action.Decision = genHex(r, 64)
		actionMutated = true
	case 7:
		rel.Action.PolicyHash = genHex(r, 64)
		actionMutated = true
	case 8:
		rel.Action.Nonce = ""
		actionMutated = true
	case 9:
		rel.Action.Expires -= 1000
		actionMutated = true
	case 10:
		if len(rel.Signatures) > 0 {
			rel.Signatures[0].UsableAfter = rel.Signatures[0].SignedAt + 1
		}
	case 11:
		if len(rel.Signatures) > 0 {
			rel.Signatures[0].UsableAfter = 0
			rel.Signatures[0].SignedAt = maxAt - 1
		}
	case 12:
		if len(rel.Signatures) > 0 {
			rel.Signatures[0].UserVerified = false
		}
	case 13:
		if len(rel.Signatures) > 0 && !p.Release.AllowSyncedPasskeys {
			rel.Signatures[0].BackupEligible = true
		} else {
			rel.Action.Action = "approve"
			actionMutated = true
		}
	case 14:
		if len(rel.Signatures) > 0 && len(p.Release.AAGUIDs) > 0 {
			rel.Signatures[0].AAGUID = "aaguid-bad"
		} else {
			rel.Action.Action = "approve"
			actionMutated = true
		}
	case 15:
		if len(rel.Signatures) > 0 {
			rel.Signatures[0].Person = "mallory"
			rel.Signatures[0].Credential = "cred-mallory"
		}
	case 16:
		if len(rel.Signatures) > 0 && !p.Release.AllowInitiators {
			rel.Signatures[0].GitHubID = 0
		} else {
			rel.Action.Action = "approve"
			actionMutated = true
		}
	case 17:
		if len(rel.Signatures) > 0 {
			rel.Signatures = rel.Signatures[:len(rel.Signatures)-1]
		} else {
			rel.Action.Action = "approve"
			actionMutated = true
		}
	case 18:
		if len(rel.Signatures) > 0 {
			rel.Signatures[0].Digest = [32]byte{}
		} else {
			rel.Action.Action = "approve"
			actionMutated = true
		}
	case 19:
		rel.Action.Expires = maxJCSInteger + 1
		actionMutated = true
	case 20:
		rel.Action.PR = maxJCSInteger + 1
		actionMutated = true
	case 21:
		rel.Action.Nonce = "nonce-\xff"
		actionMutated = true
	case 22:
		if len(rel.Signatures) > 0 {
			rel.Signatures[0].Person = "alice\xff"
		} else {
			rel.Action.Action = "approve"
			actionMutated = true
		}
	case 23:
		if len(rel.Signatures) > 0 {
			rel.Signatures[0].SignedAt = maxJCSInteger + 1
		} else {
			rel.Action.Action = "approve"
			actionMutated = true
		}
	}
	if actionMutated {
		d, err := rel.Action.Digest()
		if err != nil {
			d = [32]byte{}
		}
		for i := range rel.Signatures {
			rel.Signatures[i].Digest = d
		}
	}
}

func genInvalidInput(r *rand.Rand) Input {
	in := genInput(r, false)
	switch r.IntN(4) {
	case 0:
		in.Policy.Checks = nil
	case 1:
		in.Subject.Key.PolicyHash = strings.Repeat("0", 64)
	case 2:
		in.Subject.Class = "bogus"
	case 3:
		if len(in.Verdicts) > 0 {
			in.Verdicts[0].Decision = "other"
		} else {
			in.Verdicts = []Verdict{{Check: "nope", Decision: "other", Kind: VerdictPass}}
		}
	}
	return in
}

func containsID(ids []int64, id int64) bool {
	for _, v := range ids {
		if v == id {
			return true
		}
	}
	return false
}

func cloneStrings(s []string) []string {
	if s == nil {
		return nil
	}
	out := make([]string, len(s))
	copy(out, s)
	return out
}

func clonePolicy(p Policy) Policy {
	out := p
	if p.Checks != nil {
		out.Checks = make([]Check, len(p.Checks))
		for i, c := range p.Checks {
			out.Checks[i] = c
			if c.ClassWeights != nil {
				out.Checks[i].ClassWeights = make(map[ChangeClass]int, len(c.ClassWeights))
				for k, v := range c.ClassWeights {
					out.Checks[i].ClassWeights[k] = v
				}
			}
		}
	}
	if p.Thresholds != nil {
		out.Thresholds = make(map[ChangeClass]Thresholds, len(p.Thresholds))
		for k, v := range p.Thresholds {
			out.Thresholds[k] = v
		}
	}
	out.Release.Approvers = cloneStrings(p.Release.Approvers)
	out.Release.AAGUIDs = cloneStrings(p.Release.AAGUIDs)
	if p.ClassPaths != nil {
		out.ClassPaths = make(map[ChangeClass][]string, len(p.ClassPaths))
		for k, paths := range p.ClassPaths {
			out.ClassPaths[k] = cloneStrings(paths)
		}
	}
	return out
}

func cloneInput(in Input) Input {
	out := Input{
		Policy:  clonePolicy(in.Policy),
		Subject: in.Subject,
	}
	if in.Subject.Initiators != nil {
		out.Subject.Initiators = make([]int64, len(in.Subject.Initiators))
		copy(out.Subject.Initiators, in.Subject.Initiators)
	}
	if in.Verdicts != nil {
		out.Verdicts = make([]Verdict, len(in.Verdicts))
		copy(out.Verdicts, in.Verdicts)
	}
	if in.Releases != nil {
		out.Releases = make([]Release, len(in.Releases))
		for i, r := range in.Releases {
			out.Releases[i] = r
			if r.Signatures != nil {
				out.Releases[i].Signatures = make([]Signature, len(r.Signatures))
				copy(out.Releases[i].Signatures, r.Signatures)
			}
		}
	}
	return out
}

func shrinkInput(in Input, fails func(Input) bool) Input {
	changed := true
	for changed {
		changed = false
		for i := 0; i < len(in.Verdicts); i++ {
			cand := cloneInput(in)
			cand.Verdicts = append(cand.Verdicts[:i], cand.Verdicts[i+1:]...)
			if fails(cand) {
				in = cand
				changed = true
				i--
			}
		}
		for i := 0; i < len(in.Releases); i++ {
			cand := cloneInput(in)
			cand.Releases = append(cand.Releases[:i], cand.Releases[i+1:]...)
			if fails(cand) {
				in = cand
				changed = true
				i--
			}
		}
		for ri := 0; ri < len(in.Releases); ri++ {
			for si := 0; si < len(in.Releases[ri].Signatures); si++ {
				cand := cloneInput(in)
				sigs := cand.Releases[ri].Signatures
				cand.Releases[ri].Signatures = append(sigs[:si], sigs[si+1:]...)
				if fails(cand) {
					in = cand
					changed = true
					si--
				}
			}
		}
	}
	return in
}
