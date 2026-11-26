package main

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/sharqey/terraform-provider-sharqey/internal/client"
)

func TestOIDCBindingRoundTrip(t *testing.T) {
	in := client.OIDCBinding{IssuerURL: "https://i", AllowedAudiences: []string{"b", "a"}, SubjectPattern: "repo:*"}
	out, err := oidcBindingFromClient(in).toClient(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// Zbiór nie ma kolejności — toClient sortuje, żeby żądania były deterministyczne.
	if out.IssuerURL != "https://i" || out.SubjectPattern != "repo:*" || len(out.AllowedAudiences) != 2 || out.AllowedAudiences[0] != "a" {
		t.Fatalf("unexpected: %+v", out)
	}
}

func validate(t *testing.T, authType types.String, binding *oidcBinding, ttl types.Int64) resource.ValidateConfigResponse {
	t.Helper()
	ctx := context.Background()
	r := &serviceAccountResource{}
	var sresp resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &sresp)

	cfg := serviceAccountResourceModel{
		ID: types.StringNull(), Group: types.StringValue("g/x"), Name: types.StringValue("ci"),
		Description: types.StringNull(), Role: types.StringNull(),
		AuthType: authType, OIDCBinding: binding, TTLDays: ttl,
		Token: types.StringNull(), PrivateKey: types.StringNull(), ExpiresAt: types.StringNull(),
	}
	cfgState := tfsdk.Config{Schema: sresp.Schema, Raw: tftypes.NewValue(sresp.Schema.Type().TerraformType(ctx), nil)}
	st := tfsdk.State{Schema: sresp.Schema, Raw: cfgState.Raw}
	if d := st.Set(ctx, &cfg); d.HasError() {
		t.Fatal(d)
	}
	var resp resource.ValidateConfigResponse
	r.ValidateConfig(ctx, resource.ValidateConfigRequest{Config: tfsdk.Config{Schema: sresp.Schema, Raw: st.Raw}}, &resp)
	return resp
}

func testBinding() *oidcBinding {
	return &oidcBinding{
		IssuerURL:        types.StringValue("https://i"),
		AllowedAudiences: types.SetValueMust(types.StringType, []attr.Value{types.StringValue("a")}),
		SubjectPattern:   types.StringValue("repo:*"),
	}
}

func TestServiceAccountValidateConfig(t *testing.T) {
	cases := []struct {
		name    string
		auth    types.String
		binding *oidcBinding
		ttl     types.Int64
		wantErr bool
	}{
		{"token domyślny", types.StringNull(), nil, types.Int64Null(), false},
		{"token z ttl", types.StringValue("token"), nil, types.Int64Value(30), false},
		{"token z bindingiem", types.StringValue("token"), testBinding(), types.Int64Null(), true},
		{"oidc z bindingiem", types.StringValue("oidc"), testBinding(), types.Int64Null(), false},
		{"oidc bez bindingu", types.StringValue("oidc"), nil, types.Int64Null(), true},
		{"oidc z ttl", types.StringValue("oidc"), testBinding(), types.Int64Value(30), true},
		{"zły typ", types.StringValue("jwt"), nil, types.Int64Null(), true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resp := validate(t, c.auth, c.binding, c.ttl)
			if resp.Diagnostics.HasError() != c.wantErr {
				t.Fatalf("wantErr=%v, diagnostics=%v", c.wantErr, resp.Diagnostics)
			}
		})
	}
}
