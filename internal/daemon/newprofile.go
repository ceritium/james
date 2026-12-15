package daemon

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"

	"github.com/ceritium/james/internal/approve"
	"github.com/ceritium/james/internal/audit"
	"github.com/ceritium/james/internal/config"
	"github.com/ceritium/james/internal/protocol"
	"github.com/ceritium/james/internal/provider"
	"github.com/ceritium/james/internal/secret"
)

// newProfile stores secrets in a new 1Password item and adds a profile that reads them.
func (s *Server) newProfile(ctx context.Context, pid int, req protocol.Request) (protocol.Response, error) {
	np := req.NewProfile
	if np == nil || len(np.Values) == 0 {
		return protocol.Response{}, errors.New("no variables to store")
	}
	for _, text := range []string{np.Title, np.Vault, req.Account} {
		if strings.ContainsFunc(text, unicode.IsControl) {
			return protocol.Response{}, fmt.Errorf("control characters in %q", text)
		}
	}
	if np.Title == "" {
		return protocol.Response{}, errors.New("the item needs a title")
	}
	names := slices.Sorted(maps.Keys(np.Values))
	for _, env := range names {
		if np.Values[env] == "" {
			return protocol.Response{}, fmt.Errorf("%s is empty", env)
		}
	}
	// Also refreshes the default 1Password account.
	cfg, err := s.d.LoadConfig()
	if err != nil {
		return protocol.Response{}, err
	}

	s.approvalMu.Lock()
	defer s.approvalMu.Unlock()
	// Find config problems now, not after the item exists.
	draft := make(map[string]string, len(names))
	for _, env := range names {
		draft[env] = "op://vault/item/" + env
	}
	if err := config.CheckAdd(s.d.ConfigPath, req.Profile, profileFrom(req, draft), s.d.Registry.Parse); err != nil {
		return protocol.Response{}, err
	}

	ev := audit.Event{Profile: req.Profile, Env: names, PeerPID: pid, Cwd: req.Cwd, TTL: formatTTL(np.TTL)}
	p := newProfilePrompt(req, names)
	if anchor, ok := s.d.FindAnchor(pid, cfg.Anchors); ok {
		ev.Anchor = anchor.String()
		p.Rows = append(p.Rows, approve.Row{Label: "Asked by", Value: anchor.String()})
		p.Text += "\nasked by " + anchor.String()
	}
	if _, err := s.d.Approve(p); err != nil {
		ev.Event, ev.Error = "denied", err.Error()
		_ = s.d.Audit.Write(ev)
		return protocol.Response{}, err
	}
	ev.Event = "approved"
	if err := s.d.Audit.Write(ev); err != nil {
		return protocol.Response{}, fmt.Errorf("audit log: %w", err)
	}

	item := provider.NewItem{Account: req.Account, Vault: np.Vault, Title: np.Title, Fields: make(map[string]secret.Value, len(names))}
	for env, v := range np.Values {
		item.Fields[env] = secret.FromString(v)
	}
	ctx, cancel := context.WithTimeout(ctx, resolveTimeout)
	defer cancel()
	refs, err := s.d.CreateItem(ctx, item)
	for _, v := range item.Fields {
		v.Wipe()
	}
	if err != nil {
		ev.Event, ev.Error = "error", err.Error()
		_ = s.d.Audit.Write(ev)
		return protocol.Response{}, err
	}
	for _, env := range names {
		ev.Refs = append(ev.Refs, refs[env])
	}
	if err := config.Add(s.d.ConfigPath, req.Profile, profileFrom(req, refs), s.d.Registry.Parse); err != nil {
		ev.Event, ev.Error = "error", err.Error()
		_ = s.d.Audit.Write(ev)
		return protocol.Response{}, fmt.Errorf("the item %q is in 1Password, but the profile is not in the config: %w\nadd it by hand with:\n  %s",
			np.Title, err, strings.Join(ev.Refs, "\n  "))
	}
	ev.Event = "created"
	_ = s.d.Audit.Write(ev)
	return protocol.Response{Message: fmt.Sprintf("saved %d secret(s) to 1Password as %q and added profile %q", len(names), np.Title, req.Profile)}, nil
}

func profileFrom(req protocol.Request, refs map[string]string) config.Profile {
	p := config.Profile{TTL: config.Duration(req.NewProfile.TTL), Secrets: make(map[string]config.Secret, len(refs))}
	for env, ref := range refs {
		p.Secrets[env] = config.Secret{Ref: ref, Account: req.Account}
	}
	return p
}

func newProfilePrompt(req protocol.Request, names []string) approve.Prompt {
	np := req.NewProfile
	vault := np.Vault
	if vault == "" {
		vault = "your personal vault"
	}
	rows := []approve.Row{
		{Label: "Variables", Value: strings.Join(names, "\n"), Mono: true},
		{Label: "Item", Value: shorten(np.Title, 100)},
		{Label: "Vault", Value: shorten(vault, 100)},
	}
	if req.Account != "" {
		rows = append(rows, approve.Row{Label: "Account", Value: shorten(req.Account, 100)})
	}
	rows = append(rows, approve.Row{Label: "Lent for", Value: "up to " + formatTTL(np.TTL)})
	return approve.Prompt{
		Title:    fmt.Sprintf("Create profile %q", req.Profile),
		Subtitle: "Stores new secrets in 1Password and adds a profile that lends them.",
		Rows:     append(rows, contextRows(req)...),
		Text: fmt.Sprintf("create profile %q and store %s in 1Password (%s, item %q)",
			req.Profile, strings.Join(names, ", "), shorten(vault, 100), shorten(np.Title, 100)),
	}
}
