package onepassword

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	onepassword "github.com/1password/onepassword-sdk-go"

	"github.com/ceritium/james/internal/provider"
)

// The SDK only accepts built-in fields outside a section.
const itemSection = "variables"

// Create stores item as an API credential and returns a reference to each field.
func (p *Provider) Create(ctx context.Context, item provider.NewItem) (map[string]string, error) {
	refs := make(map[string]string, len(item.Fields))
	err := p.withClient(ctx, item.Account, func(c clientAPI) error {
		vaults, err := c.ListVaults(ctx)
		if err != nil {
			return fmt.Errorf("list vaults: %w", err)
		}
		vault, err := pickVault(vaults, item.Vault)
		if err != nil {
			return err
		}
		section := itemSection
		params := onepassword.ItemCreateParams{
			Category: onepassword.ItemCategoryAPICredentials,
			VaultID:  vault,
			Title:    item.Title,
			Sections: []onepassword.ItemSection{{ID: section, Title: section}},
		}
		for name, v := range item.Fields {
			params.Fields = append(params.Fields, onepassword.ItemField{
				ID: name, Title: name, SectionID: &section,
				FieldType: onepassword.ItemFieldTypeConcealed, Value: string(v.Bytes()),
			})
		}
		slices.SortFunc(params.Fields, func(a, b onepassword.ItemField) int { return strings.Compare(a.ID, b.ID) })
		created, err := c.CreateItem(ctx, params)
		if err != nil {
			return fmt.Errorf("create item: %w", err)
		}
		for name := range item.Fields {
			refs[name] = fmt.Sprintf("%s://%s/%s/%s/%s", Scheme, vault, created.ID, section, name)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return refs, nil
}

// pickVault returns the ID of the vault with that ID or title, or of the personal one if want is empty.
func pickVault(vaults []onepassword.VaultOverview, want string) (string, error) {
	var ids, have []string
	for _, v := range vaults {
		if want != "" && v.ID == want {
			return v.ID, nil
		}
		if (want == "" && v.VaultType == onepassword.VaultTypePersonal) || (want != "" && strings.EqualFold(v.Title, want)) {
			ids = append(ids, v.ID)
		}
		have = append(have, fmt.Sprintf("%s (%s)", v.Title, v.ID))
	}
	switch {
	case len(ids) == 1:
		return ids[0], nil
	case len(ids) > 1:
		return "", fmt.Errorf("several vaults match %q; use the vault ID (have: %s)", want, strings.Join(have, ", "))
	case want == "":
		return "", errors.New("no personal vault; name one (have: " + strings.Join(have, ", ") + ")")
	}
	return "", fmt.Errorf("no vault %q (have: %s)", want, strings.Join(have, ", "))
}
