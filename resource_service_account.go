package main

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/sharqey/terraform-provider-sharqey/internal/client"
	"github.com/sharqey/terraform-provider-sharqey/internal/secretcrypto"
)

var saSlugNonAlnum = regexp.MustCompile(`[^a-z0-9]+`)

// serviceAccountIdentityEmail — email dla UID-a klucza PGP nowego service
// accounta, w formacie "{slug-nazwy}@tokens.{domena-serwera}" zamiast pustego
// emaila (dawniej klucz nie miał w ogóle adresu, co utrudniało rozpoznanie
// czyj to keyring np. w gpg --list-keys). Domena wyprowadzona z ServerURL
// providera (ten sam host co API, niezależnie od tego czy to sharqey.com czy
// dev/self-hosted instancja) — nie ma osobnego configu domeny.
func serviceAccountIdentityEmail(name, serverURL string) string {
	slug := strings.Trim(saSlugNonAlnum.ReplaceAllString(strings.ToLower(name), "-"), "-")
	if slug == "" {
		slug = "sa"
	}
	domain := "tokens.invalid"
	if u, err := url.Parse(serverURL); err == nil && u.Hostname() != "" {
		domain = "tokens." + u.Hostname()
	}
	return slug + "@" + domain
}

// serviceAccountResource — sharqey_service_account. Dwa typy auth:
// "token" (domyślny) — token wraca WYŁĄCZNIE raz, przy Create, i trafia do
// Terraform state jako sensitive, tak jak private_key; "oidc" — workload
// identity federation (np. Gitea Actions): zamiast tokenu jest oidc_binding
// (issuer, audience, wzorzec `sub`), a przy logowaniu CI wymienia swój
// id_token na sesję. Klucz prywatny (private_key) jest w obu typach, bo
// sekrety są E2EE. Nie ma endpointu do zmiany name/role/parenta/auth_type po
// stronie serwera — każda taka zmiana niszczy i tworzy service account na
// nowo (nowy keypair, stary przestaje działać, bo group_keys tej subgrupy
// dla starego usera znika przy Delete). Jedyna zmiana w miejscu to
// oidc_binding (PATCH).
type serviceAccountResource struct {
	pd *providerData
}

func NewServiceAccountResource() resource.Resource {
	return &serviceAccountResource{}
}

type serviceAccountResourceModel struct {
	ID          types.String `tfsdk:"id"`
	Group       types.String `tfsdk:"group"`
	Name        types.String `tfsdk:"name"`
	Description types.String `tfsdk:"description"`
	Role        types.String `tfsdk:"role"`
	AuthType    types.String `tfsdk:"auth_type"`
	OIDCBinding *oidcBinding `tfsdk:"oidc_binding"`
	TTLDays     types.Int64  `tfsdk:"ttl_days"`
	Token       types.String `tfsdk:"token"`
	PrivateKey  types.String `tfsdk:"private_key"`
	ExpiresAt   types.String `tfsdk:"expires_at"`
}

// oidcBinding — blok oidc_binding (tylko dla auth_type = "oidc").
type oidcBinding struct {
	IssuerURL        types.String `tfsdk:"issuer_url"`
	AllowedAudiences types.Set    `tfsdk:"allowed_audiences"`
	SubjectPattern   types.String `tfsdk:"subject_pattern"`
	JWKSJSON         types.String `tfsdk:"jwks_json"`
}

func (b *oidcBinding) toClient(ctx context.Context) (client.OIDCBinding, error) {
	var audiences []string
	if diags := b.AllowedAudiences.ElementsAs(ctx, &audiences, false); diags.HasError() {
		return client.OIDCBinding{}, fmt.Errorf("allowed_audiences: %s", diags.Errors()[0].Detail())
	}
	sort.Strings(audiences)
	return client.OIDCBinding{
		IssuerURL:        b.IssuerURL.ValueString(),
		AllowedAudiences: audiences,
		SubjectPattern:   b.SubjectPattern.ValueString(),
		JWKSJSON:         strings.TrimSpace(b.JWKSJSON.ValueString()),
	}, nil
}

// jwksFromServer — null w stanie, gdy serwer nie ma statycznych kluczy.
// Serwer przycina białe znaki (np. końcowy newline z file()), więc gdy
// przycięta wartość z planu/stanu równa się tej z serwera, zostawiamy tę z
// konfiguracji — inaczej plan pokazywałby wieczny diff.
func jwksFromServer(prior types.String, server string) types.String {
	if server == "" {
		return types.StringNull()
	}
	if !prior.IsNull() && !prior.IsUnknown() && strings.TrimSpace(prior.ValueString()) == server {
		return prior
	}
	return types.StringValue(server)
}

func oidcBindingFromClient(b client.OIDCBinding, prior *oidcBinding) *oidcBinding {
	priorJWKS := types.StringNull()
	if prior != nil {
		priorJWKS = prior.JWKSJSON
	}
	elems := make([]attr.Value, 0, len(b.AllowedAudiences))
	for _, a := range b.AllowedAudiences {
		elems = append(elems, types.StringValue(a))
	}
	return &oidcBinding{
		IssuerURL:        types.StringValue(b.IssuerURL),
		AllowedAudiences: types.SetValueMust(types.StringType, elems),
		SubjectPattern:   types.StringValue(b.SubjectPattern),
		JWKSJSON:         jwksFromServer(priorJWKS, b.JWKSJSON),
	}
}

var _ resource.ResourceWithValidateConfig = (*serviceAccountResource)(nil)

// ValidateConfig — spójność auth_type z resztą: oidc wymaga oidc_binding i
// nie ma ttl_days (nie ma tokenu); token nie przyjmuje oidc_binding.
// Wartości jeszcze nieznane (unknown) pomijamy — sprawdzi je plan/apply.
func (r *serviceAccountResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var cfg serviceAccountResourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() || cfg.AuthType.IsUnknown() {
		return
	}
	switch cfg.AuthType.ValueString() {
	case "", "token":
		if cfg.OIDCBinding != nil {
			resp.Diagnostics.AddAttributeError(path.Root("oidc_binding"), "oidc_binding requires auth_type = \"oidc\"", "Remove oidc_binding or set auth_type = \"oidc\".")
		}
	case "oidc":
		if cfg.OIDCBinding == nil {
			resp.Diagnostics.AddAttributeError(path.Root("oidc_binding"), "oidc_binding is required", "A service account with auth_type = \"oidc\" cannot log in without a binding.")
		}
		if !cfg.TTLDays.IsNull() && !cfg.TTLDays.IsUnknown() {
			resp.Diagnostics.AddAttributeError(path.Root("ttl_days"), "ttl_days is not valid for auth_type = \"oidc\"", "OIDC service accounts have no token to expire; remove ttl_days.")
		}
	default:
		resp.Diagnostics.AddAttributeError(path.Root("auth_type"), "Invalid auth_type", fmt.Sprintf("must be \"token\" or \"oidc\", got %q", cfg.AuthType.ValueString()))
	}
}

func (r *serviceAccountResource) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_service_account"
}

func (r *serviceAccountResource) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "A Sharqey service account (machine identity for CI), scoped to a subgroup. `auth_type = \"token\"` (default) issues a bearer token (SHARQEY_SA_TOKEN); `auth_type = \"oidc\"` uses workload identity federation instead (e.g. Gitea Actions id_token, see `oidc_binding`). Both need the private key (SHARQEY_SA_PRIVATE_KEY) to decrypt secrets. Only `oidc_binding` can be changed in place; any other config change replaces the resource (new keypair, old one revoked).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:    true,
				Description: "Service account user UUID, assigned by the server.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"group": schema.StringAttribute{
				Required:    true,
				Description: "Full path of the subgroup this service account is scoped to. Must NOT be an organization root — the server rejects that.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"name": schema.StringAttribute{
				Required: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"description": schema.StringAttribute{
				Optional: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"role": schema.StringAttribute{
				Optional:    true,
				Description: "Role within the group: \"viewer\" (default) or \"contributor\".",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"auth_type": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString("token"),
				Description: "\"token\" (default) or \"oidc\". With \"oidc\" an `oidc_binding` is required and there is no token. Changing it replaces the service account.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"oidc_binding": schema.SingleNestedAttribute{
				Optional:    true,
				Description: "Workload identity federation for `auth_type = \"oidc\"`: a CI job exchanges its OIDC id_token for a short-lived session (`sharqey ... --web-identity-token`). Updated in place.",
				Attributes: map[string]schema.Attribute{
					"issuer_url": schema.StringAttribute{
						Required:    true,
						Description: "Issuer of the id_token, compared with its `iss` claim. Without `jwks_json` it must serve /.well-known/openid-configuration and be reachable from the Sharqey server. Gitea Actions: `<ROOT_URL>/api/actions/oidc`.",
					},
					"jwks_json": schema.StringAttribute{
						Optional:    true,
						Description: "Public signing keys of the issuer as a JWKS document. When set, Sharqey verifies tokens with these keys and never contacts the issuer — use it for a Gitea/GitLab/Jenkins that is not reachable from the internet (Gitea: `https://<host>/api/actions/oidc/jwks`). Only public keys are accepted. When the issuer rotates its key, update this value, otherwise logins fail.",
					},
					"allowed_audiences": schema.SetAttribute{
						Required:    true,
						ElementType: types.StringType,
						Description: "Accepted `aud` values; the CI job requests one of them (Gitea: `audience` query parameter).",
					},
					"subject_pattern": schema.StringAttribute{
						Required:    true,
						Description: "Glob (`*` is the only wildcard) matched against the id_token `sub`. Gitea Actions: `repo:<owner>@<owner-id>/<repo>@<repo-id>:ref:refs/heads/main`.",
					},
				},
			},
			"ttl_days": schema.Int64Attribute{
				Optional:    true,
				Description: "Token lifetime in days (1-365, default 90 server-side). Only for `auth_type = \"token\"`. Only takes effect when the token is (re)created — changing it alone does not rotate an existing token, since it isn't a RequiresReplace attribute.",
			},
			"token": schema.StringAttribute{
				Computed:    true,
				Sensitive:   true,
				Description: "Raw bearer token, returned once by the server at creation time. Use as SHARQEY_SA_TOKEN. Null for `auth_type = \"oidc\"`.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"private_key": schema.StringAttribute{
				Computed:    true,
				Sensitive:   true,
				Description: "Armored OpenPGP private key generated locally for this service account, without passphrase. Use as SHARQEY_SA_PRIVATE_KEY. Never sent to the server.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"expires_at": schema.StringAttribute{
				Computed:    true,
				Description: "RFC3339 expiry of the token issued at creation time.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
		},
	}
}

func (r *serviceAccountResource) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	pd, ok := req.ProviderData.(*providerData)
	if !ok {
		resp.Diagnostics.AddError("Unexpected provider data type", fmt.Sprintf("%T", req.ProviderData))
		return
	}
	r.pd = pd
}

func (r *serviceAccountResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if !r.pd.requireAPIMode("sharqey_service_account", &resp.Diagnostics) {
		return
	}
	var plan serviceAccountResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	group, err := r.pd.api.ResolveGroup(plan.Group.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Failed to resolve group", err.Error())
		return
	}

	role := plan.Role.ValueString()
	if role == "" {
		role = "viewer"
	}
	authType := plan.AuthType.ValueString()
	if authType == "" {
		authType = "token"
	}
	var binding client.OIDCBinding
	if authType == "oidc" {
		if plan.OIDCBinding == nil {
			resp.Diagnostics.AddError("oidc_binding is required", "auth_type = \"oidc\" needs an oidc_binding block.")
			return
		}
		b, err := plan.OIDCBinding.toClient(ctx)
		if err != nil {
			resp.Diagnostics.AddError("Invalid oidc_binding", err.Error())
			return
		}
		binding = b
	}
	created, err := r.pd.api.CreateServiceAccount(group.ID, plan.Name.ValueString(), plan.Description.ValueString(), role, authType)
	if err != nil {
		resp.Diagnostics.AddError("Failed to create service account", err.Error())
		return
	}

	identityEmail := serviceAccountIdentityEmail(plan.Name.ValueString(), r.pd.api.BaseURL())
	publicKey, privateKey, err := secretcrypto.GenerateIdentityKeypair("Sharqey Service Account", identityEmail)
	if err != nil {
		resp.Diagnostics.AddError("Failed to generate identity keypair", err.Error())
		return
	}
	if err := r.pd.api.SetServiceAccountIdentityKey(created.UserID, publicKey); err != nil {
		resp.Diagnostics.AddError("Failed to set service account identity key", err.Error())
		return
	}

	// Udostępnij service accountowi klucze CAŁEJ gałęzi — rola kaskaduje w dół
	// (floor), więc bez kluczy podgrup SA miałby tam rolę i nic nie mógłby
	// odszyfrować. Ten sam mechanizm co "Add member" w web UI: klucze
	// wywołującego z gałęzi jednym zapytaniem, przepakowane lokalnie do klucza
	// SA, zapisane jedną transakcją. Podgrupy, których klucza wywołujący nie
	// ma, zostają pominięte (serwer ich nie zwraca) — tam musi zrobić Sync
	// ktoś, kto go ma.
	orgID, err := r.pd.api.OrgIDForPath(group.FullPath)
	if err != nil {
		resp.Diagnostics.AddError("Failed to resolve organization for group", err.Error())
		return
	}
	ownPrivateKey, ok := r.pd.privateKeyForOrg(orgID)
	if !ok {
		resp.Diagnostics.AddError("No local key", fmt.Sprintf("no local key for organization %s — run `sharqey login`", orgID))
		return
	}
	subtree, err := r.pd.api.KeyedSubtree(group.ID)
	if err != nil {
		resp.Diagnostics.AddError("Failed to list group keys of the subtree", err.Error())
		return
	}
	keys, err := rewrapGroupKeys(subtree, ownPrivateKey, publicKey)
	if err != nil {
		resp.Diagnostics.AddError("Failed to re-encrypt group keys for service account", err.Error())
		return
	}
	if !containsGroup(keys, group.ID) {
		resp.Diagnostics.AddError("No group key", fmt.Sprintf("you have no key for %s — ask someone who has it to Sync it to you first", group.FullPath))
		return
	}
	if err := r.pd.api.ShareSubtreeGroupKeys(group.ID, created.UserID, keys); err != nil {
		resp.Diagnostics.AddError("Failed to share group keys with service account", err.Error())
		return
	}

	plan.ID = types.StringValue(created.UserID)
	plan.Role = types.StringValue(role)
	plan.AuthType = types.StringValue(authType)
	plan.PrivateKey = types.StringValue(privateKey)
	if authType == "oidc" {
		if err := r.pd.api.SetServiceAccountOIDCBinding(created.UserID, binding); err != nil {
			resp.Diagnostics.AddError("Failed to set OIDC binding", err.Error())
			return
		}
		plan.Token = types.StringNull()
		plan.ExpiresAt = types.StringNull()
	} else {
		ttlDays := int(plan.TTLDays.ValueInt64())
		tokenResult, err := r.pd.api.CreateServiceAccountToken(created.UserID, ttlDays)
		if err != nil {
			resp.Diagnostics.AddError("Failed to create service account token", err.Error())
			return
		}
		plan.Token = types.StringValue(tokenResult.Token)
		plan.ExpiresAt = types.StringValue(tokenResult.ExpiresAt.Format("2006-01-02T15:04:05Z07:00"))
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *serviceAccountResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if !r.pd.requireAPIMode("sharqey_service_account", &resp.Diagnostics) {
		return
	}
	var state serviceAccountResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	group, err := r.pd.api.ResolveGroup(state.Group.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Failed to resolve group", err.Error())
		return
	}
	accounts, err := r.pd.api.ListServiceAccounts(group.ID)
	if err != nil {
		resp.Diagnostics.AddError("Failed to list service accounts", err.Error())
		return
	}
	for _, a := range accounts {
		if a.UserID == state.ID.ValueString() {
			state.Name = types.StringValue(a.Name)
			// Stan sprzed auth_type (i starszy serwer) = konto tokenowe; bez
			// tego domyślne "token" w planie dałoby diff null→"token" z
			// RequiresReplace i Terraform chciałby odtworzyć istniejące SA.
			authType := a.AuthType
			if authType == "" {
				authType = "token"
			}
			state.AuthType = types.StringValue(authType)
			if authType == "oidc" {
				b, err := r.pd.api.GetServiceAccountOIDCBinding(a.UserID)
				switch {
				case err == nil:
					state.OIDCBinding = oidcBindingFromClient(b, state.OIDCBinding)
				case strings.Contains(err.Error(), "API error 404"):
					// Binding jeszcze nie istnieje (przerwany Create) — plan
					// pokaże różnicę i Update go ustawi.
					state.OIDCBinding = nil
				default:
					resp.Diagnostics.AddError("Failed to read OIDC binding", err.Error())
					return
				}
			}
			resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
			return
		}
	}
	// Service account zniknął po drugiej stronie (usunięty ręcznie) —
	// standardowa konwencja frameworka: RemoveResource = "usuń z planu".
	// Token/private_key i tak nie da się odzyskać od serwera (nigdy go nie
	// widzi) — nie ma co tu odświeżać poza samym istnieniem/nazwą.
	resp.State.RemoveResource(ctx)
}

// Update — jedyna zmiana w miejscu to oidc_binding (PATCH, albo POST gdy
// binding jeszcze nie istnieje po przerwanym Create). ttl_days nie rotuje
// istniejącego tokenu (patrz opis atrybutu), więc sam trafia tylko do stanu.
// Reszta atrybutów ma RequiresReplace.
func (r *serviceAccountResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	if !r.pd.requireAPIMode("sharqey_service_account", &resp.Diagnostics) {
		return
	}
	var plan, state serviceAccountResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if plan.AuthType.ValueString() == "oidc" && plan.OIDCBinding != nil {
		b, err := plan.OIDCBinding.toClient(ctx)
		if err != nil {
			resp.Diagnostics.AddError("Invalid oidc_binding", err.Error())
			return
		}
		id := state.ID.ValueString()
		err = r.pd.api.UpdateServiceAccountOIDCBinding(id, b)
		if err != nil && strings.Contains(err.Error(), "API error 404") {
			err = r.pd.api.SetServiceAccountOIDCBinding(id, b)
		}
		if err != nil {
			resp.Diagnostics.AddError("Failed to update OIDC binding", err.Error())
			return
		}
	}
	// Computed atrybuty zostają ze stanu (UseStateForUnknown).
	plan.ID, plan.Token, plan.PrivateKey, plan.ExpiresAt = state.ID, state.Token, state.PrivateKey, state.ExpiresAt
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *serviceAccountResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	if !r.pd.requireAPIMode("sharqey_service_account", &resp.Diagnostics) {
		return
	}
	var state serviceAccountResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	group, err := r.pd.api.ResolveGroup(state.Group.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Failed to resolve group", err.Error())
		return
	}
	if err := r.pd.api.RemoveServiceAccount(group.ID, state.ID.ValueString()); err != nil {
		resp.Diagnostics.AddError("Failed to remove service account", err.Error())
		return
	}
}
