package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"

	"gopkg.in/yaml.v3"
)

// Add appends a profile to the config at path and leaves the rest of the file untouched.
func Add(path, name string, p Profile, parse Parser) error {
	target, data, err := withProfile(path, name, p, parse)
	if err != nil {
		return err
	}
	return replaceFile(target, data)
}

// CheckAdd reports whether Add would work, without writing anything.
func CheckAdd(path, name string, p Profile, parse Parser) error {
	target, _, err := withProfile(path, name, p, parse)
	if err != nil {
		return err
	}
	const writable = 2 // W_OK
	if err := syscall.Access(filepath.Dir(target), writable); err != nil {
		return fmt.Errorf("%s: %w", filepath.Dir(target), err)
	}
	return nil
}

func withProfile(path, name string, p Profile, parse Parser) (target string, data []byte, err error) {
	// The config can be a symlink into a dotfiles repo; a rename must replace the file, not the link.
	if target, err = filepath.EvalSymlinks(path); err != nil {
		return "", nil, err
	}
	raw, err := os.ReadFile(target)
	if err != nil {
		return "", nil, err
	}
	cur, err := decode(raw, parse)
	if err != nil {
		return "", nil, fmt.Errorf("%s: %w", path, err)
	}
	if _, ok := cur.Profiles[name]; ok {
		return "", nil, fmt.Errorf("profile %q already exists", name)
	}
	want := map[string]Profile{name: p}
	if err := (&Config{Profiles: want}).validate(parse); err != nil {
		return "", nil, err
	}
	for n, old := range cur.Profiles {
		want[n] = old
	}

	if data, err = appendProfile(raw, name, p); err != nil {
		return "", nil, err
	}
	// Appending text only works when profiles is the last key and in block style.
	next, err := decode(data, parse)
	if err != nil || !reflect.DeepEqual(next.Profiles, want) {
		return "", nil, fmt.Errorf("cannot add a profile to %s: profiles must be its last key, one profile per block", path)
	}
	return target, data, nil
}

func appendProfile(raw []byte, name string, p Profile) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if len(doc.Content) == 0 {
		return nil, errors.New("empty config")
	}
	indent, found := 2, false
	root := doc.Content[0].Content
	for i := 0; i+1 < len(root); i += 2 {
		if root[i].Value != "profiles" {
			continue
		}
		found = true
		if v := root[i+1]; v.Kind == yaml.MappingNode && len(v.Content) > 0 {
			indent = v.Content[0].Column - 1
		}
	}

	var block bytes.Buffer
	enc := yaml.NewEncoder(&block)
	enc.SetIndent(2)
	if err := enc.Encode(map[string]Profile{name: p}); err != nil {
		return nil, err
	}

	out := bytes.NewBuffer(bytes.Clone(raw))
	if len(raw) > 0 && raw[len(raw)-1] != '\n' {
		out.WriteByte('\n')
	}
	if !found {
		out.WriteString("profiles:\n")
	}
	for line := range strings.Lines(block.String()) {
		out.WriteString(strings.Repeat(" ", indent) + line)
	}
	return out.Bytes(), nil
}

// replaceFile swaps the file in one step, so the daemon never loads half of it.
func replaceFile(path string, data []byte) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".james-config-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Chmod(info.Mode().Perm()); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
