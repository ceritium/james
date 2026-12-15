package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ceritium/james/internal/config"
	"github.com/ceritium/james/internal/protocol"
	"github.com/ceritium/james/internal/provider"
)

const baseConfig = "profiles:\n  restic:\n    secrets:\n      RESTIC_PASSWORD: op://Personal/restic/password\n"

func (h *harness) createItem(_ context.Context, item provider.NewItem) (map[string]string, error) {
	if h.createErr != nil {
		return nil, h.createErr
	}
	h.created = append(h.created, item)
	refs := map[string]string{}
	for env := range item.Fields {
		refs[env] = "op://v1/item1/variables/" + env
	}
	return refs, nil
}

func (h *harness) newProfile(edit func(*protocol.Request)) protocol.Response {
	req := protocol.Request{Op: protocol.OpNewProfile, Profile: "deploy", Cwd: "/tmp", NewProfile: &protocol.NewProfile{
		Title: "deploy keys", TTL: 30 * time.Minute, Values: map[string]string{"API_TOKEN": "hunter2", "API_USER": "hunter3"},
	}}
	if edit != nil {
		edit(&req)
	}
	return h.s.Dispatch(context.Background(), 4242, req)
}

func (h *harness) configFile(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(h.config)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestNewProfile(t *testing.T) {
	h := newHarness(t)
	resp := h.newProfile(nil)
	if resp.Error != "" || len(h.created) != 1 || len(h.prompts) != 1 {
		t.Fatalf("resp=%+v created=%d prompts=%d", resp, len(h.created), len(h.prompts))
	}
	cfg, err := config.Load(h.config, h.s.d.Registry.Parse)
	if err != nil {
		t.Fatal(err)
	}
	p := cfg.Profiles["deploy"]
	if p.EffectiveTTL() != 30*time.Minute || p.Secrets["API_TOKEN"].Ref != "op://v1/item1/variables/API_TOKEN" || len(p.Secrets) != 2 {
		t.Errorf("profile = %+v", p)
	}
	if !strings.HasPrefix(h.configFile(t), baseConfig) {
		t.Errorf("config rewritten:\n%s", h.configFile(t))
	}
	if n := len(h.audit.events); n != 2 || h.audit.events[0].Event != "approved" || h.audit.events[1].Event != "created" {
		t.Errorf("audit = %+v", h.audit.events)
	}

	prompt := fmt.Sprintf("%+v", h.lastPrompt)
	for _, want := range []string{"deploy", "API_TOKEN", "API_USER", "deploy keys", "personal vault", "30m", "claude (pid 100)"} {
		if !strings.Contains(prompt, want) {
			t.Errorf("prompt lacks %q: %s", want, prompt)
		}
	}
	events, _ := json.Marshal(h.audit.events)
	if all := prompt + string(events) + resp.Message + h.configFile(t); strings.Contains(all, "hunter") {
		t.Errorf("a value leaked: %s", all)
	}
	if len(h.s.listGrants()) != 0 {
		t.Error("creating a profile must not grant it")
	}
}

func TestNewProfileStopsBeforeStoring(t *testing.T) {
	cases := map[string]struct {
		setup   func(*harness)
		edit    func(*protocol.Request)
		prompts int
	}{
		"denied":        {setup: func(h *harness) { h.deny = true }, prompts: 1},
		"audit failure": {setup: func(h *harness) { h.audit.fail = true }, prompts: 1},
		"create error":  {setup: func(h *harness) { h.createErr = errors.New("no vault") }, prompts: 1},
		"taken name":    {edit: func(r *protocol.Request) { r.Profile = "restic" }},
		"bad name":      {edit: func(r *protocol.Request) { r.Profile = "Bad Name" }},
		"bad ttl":       {edit: func(r *protocol.Request) { r.NewProfile.TTL = 48 * time.Hour }},
		"bad env":       {edit: func(r *protocol.Request) { r.NewProfile.Values["A-B"] = "x" }},
		"empty value":   {edit: func(r *protocol.Request) { r.NewProfile.Values["API_USER"] = "" }},
		"no values":     {edit: func(r *protocol.Request) { r.NewProfile.Values = nil }},
		"no title":      {edit: func(r *protocol.Request) { r.NewProfile.Title = "" }},
		"spoofed title": {edit: func(r *protocol.Request) { r.NewProfile.Title = "x\nVault: Work" }},
		"no payload":    {edit: func(r *protocol.Request) { r.NewProfile = nil }},
	}
	for name, c := range cases {
		h := newHarness(t)
		if c.setup != nil {
			c.setup(h)
		}
		resp := h.newProfile(c.edit)
		if resp.Error == "" || len(h.created) != 0 || len(h.prompts) != c.prompts {
			t.Errorf("%s: resp=%+v created=%d prompts=%d", name, resp, len(h.created), len(h.prompts))
		}
		if h.configFile(t) != baseConfig {
			t.Errorf("%s: config changed", name)
		}
	}
}

func TestNewProfileTellsTheRefsWhenTheConfigFails(t *testing.T) {
	h := newHarness(t)
	h.s.d.CreateItem = func(ctx context.Context, item provider.NewItem) (map[string]string, error) {
		if err := os.WriteFile(h.config, []byte("profiles: {}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return h.createItem(ctx, item)
	}
	resp := h.newProfile(nil)
	if !strings.Contains(resp.Error, "op://v1/item1/variables/API_TOKEN") || strings.Contains(resp.Error, "hunter") {
		t.Errorf("error = %q", resp.Error)
	}
}
