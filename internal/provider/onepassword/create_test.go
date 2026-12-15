package onepassword

import (
	"context"
	"strings"
	"testing"

	onepassword "github.com/1password/onepassword-sdk-go"

	"github.com/ceritium/james/internal/provider"
	"github.com/ceritium/james/internal/secret"
)

var testVaults = []onepassword.VaultOverview{
	{ID: "v1", Title: "Private", VaultType: onepassword.VaultTypePersonal},
	{ID: "v2", Title: "Scripts", VaultType: onepassword.VaultTypeUserCreated},
	{ID: "v3", Title: "Twin", VaultType: onepassword.VaultTypeUserCreated},
	{ID: "v4", Title: "Twin", VaultType: onepassword.VaultTypeUserCreated},
}

func newItem(vault string) provider.NewItem {
	return provider.NewItem{Vault: vault, Title: "deploy", Fields: map[string]secret.Value{
		"B_TOKEN": secret.FromString("b"), "A_TOKEN": secret.FromString("a"),
	}}
}

func TestCreate(t *testing.T) {
	p, f := newTest("Work")
	f.vaults = testVaults
	f.invalidClients = 1 // a dropped session must not lose the item
	refs, err := p.Create(context.Background(), newItem("scripts"))
	if err != nil {
		t.Fatal(err)
	}
	if refs["A_TOKEN"] != "op://v2/item1/variables/A_TOKEN" || len(refs) != 2 {
		t.Errorf("refs = %v", refs)
	}
	for _, raw := range refs {
		if err := p.Validate(ref(t, raw, "")); err != nil {
			t.Error(err)
		}
	}
	items := f.clients["Work"].items
	if len(items) != 1 || items[0].Title != "deploy" || items[0].VaultID != "v2" {
		t.Fatalf("items = %+v", items)
	}
	for i, want := range []struct{ name, value string }{{"A_TOKEN", "a"}, {"B_TOKEN", "b"}} {
		got := items[0].Fields[i]
		if got.Title != want.name || got.Value != want.value || got.FieldType != onepassword.ItemFieldTypeConcealed || *got.SectionID != items[0].Sections[0].ID {
			t.Errorf("field %d = %+v", i, got)
		}
	}
}

func TestPickVault(t *testing.T) {
	for want, id := range map[string]string{"": "v1", "v4": "v4", "SCRIPTS": "v2"} {
		if got, err := pickVault(testVaults, want); err != nil || got != id {
			t.Errorf("pickVault(%q) = %q, %v", want, got, err)
		}
	}
	for want, msg := range map[string]string{"Twin": "several", "Employee": "Private (v1)"} {
		if _, err := pickVault(testVaults, want); err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("pickVault(%q) error = %v", want, err)
		}
	}
	if _, err := pickVault(testVaults[1:], ""); err == nil {
		t.Error("picked a vault without a personal one")
	}
}
