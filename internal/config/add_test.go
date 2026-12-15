package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var added = Profile{TTL: Duration(30 * time.Minute), Secrets: map[string]Secret{
	"TOKEN": {Ref: "op://v/i/variables/TOKEN"},
	"NO":    {Ref: "op://v/i/variables/NO", Account: "Work"},
}}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestAddKeepsTheRestOfTheFile(t *testing.T) {
	cases := map[string]string{
		"two spaces":       "# mine\nnotify: false\n\nprofiles:\n  a: # why\n    secrets: {A: op://v/i/f}\n  # b:\n",
		"four spaces":      "profiles:\n    a:\n        secrets:\n            A: op://v/i/f\n",
		"no final newline": "profiles:\n  a:\n    secrets: {A: op://v/i/f}",
		"empty profiles":   "anchors: [claude]\nprofiles:\n",
		"no profiles":      "providers:\n  1password:\n    default_account: ABC\n",
	}
	for name, body := range cases {
		path := write(t, body, 0o600)
		if err := CheckAdd(path, "new", added, parse); err != nil {
			t.Errorf("%s: CheckAdd: %v", name, err)
		}
		if read(t, path) != body {
			t.Errorf("%s: CheckAdd wrote to the file", name)
		}
		for _, profile := range []string{"new", "123"} {
			if err := Add(path, profile, added, parse); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
		if got := read(t, path); !strings.HasPrefix(got, body) {
			t.Errorf("%s: existing text changed:\n%s", name, got)
		}
		c, err := Load(path, parse)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		p := c.Profiles["new"]
		if p.TTL != added.TTL || p.Secrets["NO"] != added.Secrets["NO"] || p.Secrets["TOKEN"] != added.Secrets["TOKEN"] {
			t.Errorf("%s: added %+v", name, p)
		}
	}
}

func TestAddFormat(t *testing.T) {
	path := write(t, "profiles:\n", 0o600)
	p := Profile{TTL: Duration(time.Hour), Secrets: map[string]Secret{"TOKEN": {Ref: "op://v/i/variables/TOKEN"}}}
	if err := Add(path, "deploy", p, parse); err != nil {
		t.Fatal(err)
	}
	want := "profiles:\n  deploy:\n    ttl: 1h\n    secrets:\n      TOKEN: op://v/i/variables/TOKEN\n"
	if got := read(t, path); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestAddRejectsAndLeavesTheFileAlone(t *testing.T) {
	cases := map[string]struct {
		body, name string
		p          Profile
	}{
		"taken name":        {"profiles:\n  new:\n    secrets: {A: op://v/i/f}\n", "new", added},
		"bad name":          {"profiles:\n", "Bad Name", added},
		"bad ttl":           {"profiles:\n", "new", Profile{TTL: Duration(48 * time.Hour), Secrets: added.Secrets}},
		"profiles not last": {"profiles:\n  a:\n    secrets: {A: op://v/i/f}\nnotify: true\n", "new", added},
		"flow style":        {"profiles: {a: {secrets: {A: op://v/i/f}}}\n", "new", added},
	}
	for name, c := range cases {
		path := write(t, c.body, 0o600)
		if CheckAdd(path, c.name, c.p, parse) == nil || Add(path, c.name, c.p, parse) == nil {
			t.Errorf("%s: accepted", name)
		}
		if read(t, path) != c.body {
			t.Errorf("%s: file changed", name)
		}
	}
}

func TestAddWritesThroughASymlink(t *testing.T) {
	target := write(t, "profiles:\n", 0o600)
	link := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := Add(link, "new", added, parse); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link was replaced: %v %v", info, err)
	}
	info, err := os.Stat(target)
	if err != nil || info.Mode().Perm() != 0o600 || !strings.Contains(read(t, target), "new:") {
		t.Errorf("target not updated: %v %v", info, err)
	}
}
