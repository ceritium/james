package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/ceritium/james/internal/client"
	"github.com/ceritium/james/internal/config"
	"github.com/ceritium/james/internal/paths"
	"github.com/ceritium/james/internal/protocol"
	"github.com/ceritium/james/internal/provider"
	"github.com/ceritium/james/internal/provider/onepassword"
)

func newProfile(args []string) error {
	fs := flag.NewFlagSet("new-profile", flag.ExitOnError)
	account := fs.String("account", "", "1Password account (default: the config's default_account)")
	_ = fs.Parse(reorder(args))
	if fs.NArg() > 1 {
		return errors.New("usage: james new-profile [PROFILE] [--account A]")
	}
	t, err := openTerminal()
	if err != nil {
		return err
	}
	defer t.Close()
	name := fs.Arg(0)
	if name == "" {
		if name, err = t.ask("Profile name: ", config.ValidateProfileName); err != nil {
			return err
		}
	}
	// Fail before the user types any secret.
	if _, err := client.Do(protocol.Request{Op: protocol.OpPing}); err != nil {
		return err
	}
	if err := checkAdd(name); err != nil {
		return err
	}
	req, err := askProfile(t, name)
	if err != nil {
		return err
	}
	req.Account = *account
	req.Cwd, _ = os.Getwd()

	t.printf("Approve with Touch ID to store them in 1Password.\n")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	fmt.Println(resp.Message)
	fmt.Printf("use it with: james run -p %s -- COMMAND\n", req.Profile)
	return nil
}

func checkAdd(name string) error {
	reg, err := provider.NewRegistry(onepassword.New(onepassword.Options{}))
	if err != nil {
		return err
	}
	draft := config.Profile{Secrets: map[string]config.Secret{"DRAFT": {Ref: "op://vault/item/field"}}}
	return config.CheckAdd(paths.Config(), name, draft, reg.Parse)
}

func askProfile(t *terminal, name string) (protocol.Request, error) {
	var none protocol.Request
	anything := func(string) error { return nil }
	vault, err := t.ask("1Password vault, by name or ID [your personal vault]: ", anything)
	if err != nil {
		return none, err
	}
	title, err := t.ask(fmt.Sprintf("Item title [%s]: ", name), anything)
	if err != nil {
		return none, err
	}
	if title == "" {
		title = name
	}
	ttl := config.DefaultTTL
	if _, err := t.ask(fmt.Sprintf("Longest grant, e.g. 30m or 8h [%s]: ", config.Duration(ttl)), func(s string) error {
		if s == "" {
			return nil
		}
		d, err := time.ParseDuration(s)
		if err != nil {
			return err
		}
		if err := config.ValidateTTL(d); err != nil {
			return err
		}
		ttl = d
		return nil
	}); err != nil {
		return none, err
	}
	values, err := askValues(t)
	if err != nil {
		return none, err
	}
	return protocol.Request{Op: protocol.OpNewProfile, Profile: name, NewProfile: &protocol.NewProfile{
		Vault: vault, Title: title, TTL: ttl, Values: values,
	}}, nil
}

func askValues(t *terminal) (map[string]string, error) {
	values := map[string]string{}
	t.printf("Variables to set. Values stay hidden; leave the name empty to finish.\n")
	for {
		name, err := t.ask("  Name: ", func(s string) error {
			if s == "" {
				if len(values) == 0 {
					return errors.New("add at least one variable, or press Ctrl-C to give up")
				}
				return nil
			}
			if _, ok := values[s]; ok {
				return fmt.Errorf("%s is already set", s)
			}
			return config.ValidateEnvName(s)
		})
		if err != nil {
			return nil, err
		}
		if name == "" {
			return values, nil
		}
		value, err := t.askSecret(fmt.Sprintf("  Value for %s: ", name))
		switch {
		case errors.Is(err, errMultiline), errors.Is(err, errControl):
			t.printf("  %v\n", err)
		case err != nil:
			return nil, err
		case value == "":
			t.printf("  empty value, skipped\n")
		default:
			values[name] = value
		}
	}
}
