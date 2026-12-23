package play

import (
	"context"
	"fmt"
	"path/filepath"

	"github.com/bulkhead-labs/merge-checkers/internal/demo"
)

func worldConfig(opts Options, secrets *demo.SecretSet) demo.WorldConfig {
	return demo.WorldConfig{
		GhfakeAPIURL: opts.Stack.GhfakeAPIURL,
		GhfakeGitURL: opts.Stack.GhfakeGitURL,
		ControlToken: opts.ControlToken,
		AppID:        opts.Stack.AppID,
		WorkRoot:     filepath.Join(opts.Stack.Dir, "play-work"),
		Secrets:      secrets,
		Org:          Org,
		Repo:         Repo,
		Users: []demo.WorldUser{
			{Login: OwnerLogin, Role: "owner"},
			{Login: AuthorLogin, Role: "write"},
		},
	}
}

func (r *runner) setupWorld(ctx context.Context) (*demo.World, error) {
	world, err := demo.SetupWorld(ctx, worldConfig(r.opts, r.secrets))
	if err != nil {
		return nil, err
	}
	bobGit, err := world.GitFor(AuthorLogin)
	if err != nil {
		return nil, err
	}
	baseSHA, err := bobGit.Push(ctx, Org, Repo, "main", map[string]string{
		pr2Path: "Merge Checkers playground repository\n",
	}, "initial commit")
	if err != nil {
		return nil, err
	}
	alice, err := world.PersonFor(OwnerLogin)
	if err != nil {
		return nil, err
	}
	rulesetID, err := alice.CreateRuleset(ctx, Org, Repo, world.AppID)
	if err != nil {
		return nil, err
	}
	if rulesetID <= 0 {
		return nil, fmt.Errorf("ruleset id = %d, want positive", rulesetID)
	}
	r.state = &State{
		V:          StateVersion,
		Stage:      StageWorld,
		Org:        Org,
		Repo:       Repo,
		WorldReady: true,
		BaseSHA:    baseSHA,
		RulesetID:  rulesetID,
	}
	if err := r.saveState(); err != nil {
		return nil, err
	}
	return world, nil
}

func (r *runner) ensureWorld(ctx context.Context) (*demo.World, error) {
	if r.world != nil {
		return r.world, nil
	}
	r.setStep("attach ghfake world")
	world, err := demo.AttachWorld(ctx, worldConfig(r.opts, r.secrets))
	if err != nil {
		return nil, err
	}
	r.world = world
	return world, nil
}
