package natsbackend

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/bonesofgiants/openbao-plugin-secrets-nats/pkg/shimtx"
	"github.com/nats-io/jwt/v2"
	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

type userEntry struct {
	userId

	RevokeOnDelete     bool          `json:"revoke_on_delete,omitempty"`
	CredsDefaultTtl    time.Duration `json:"creds_default_ttl,omitempty"`
	CredsMaxTtl        time.Duration `json:"creds_max_ttl,omitempty"`
	DefaultSigningKey  string        `json:"default_signing_key,omitempty"`
	AllowedSigningKeys []string      `json:"allowed_signing_keys,omitempty"`

	RawClaims json.RawMessage `json:"claims,omitempty"`
}

type userId struct {
	op   string
	acc  string
	user string
}

type userPather interface {
	configPather
	operatorId() operatorId
	accountId() accountId
}

func UserId(op, acc, user string) userId {
	return userId{
		op:   op,
		acc:  acc,
		user: user,
	}
}

func UserIdField(d *framework.FieldData) userId {
	return userId{
		op:   d.Get("operator").(string),
		acc:  d.Get("account").(string),
		user: d.Get("user").(string),
	}
}

func (id userId) nkeyName() string {
	return id.user
}

func (id userId) operatorId() operatorId {
	return OperatorId(id.op)
}

func (id userId) accountId() accountId {
	return AccountId(id.op, id.acc)
}

func (id userId) configPath() string {
	return usersPathPrefix + id.op + "/" + id.acc + "/" + id.user
}

func (id userId) credsPath() string {
	return credsPathPrefix + id.op + "/" + id.acc + "/" + id.user
}

func (id userId) nkeyPath() string {
	return userKeysPathPrefix + id.op + "/" + id.acc + "/" + id.user
}

func (id userId) rotatePath() string {
	return rotateUserPathPrefix + id.op + "/" + id.acc + "/" + id.user
}

func pathListUser(b *backend, prefixes []string) []*framework.Path {
	paths := make([]*framework.Path, 0, len(prefixes))

	for _, prefix := range prefixes {
		paths = append(paths, &framework.Path{
			Pattern: prefix + operatorRegex + "/" + accountRegex + "/?$",
			Fields: map[string]*framework.FieldSchema{
				"operator": operatorField,
				"account":  accountField,
				"after":    afterField,
				"limit":    limitField,
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ListOperation: &framework.PathOperation{
					Callback: b.pathUserList,
					Responses: map[int][]framework.Response{
						http.StatusOK: {{
							Description: "OK",
							Fields: map[string]*framework.FieldSchema{
								"keys": {
									Type:     framework.TypeStringSlice,
									Required: true,
								},
							},
						}},
					},
				},
			},
			HelpSynopsis: "List users.",
		})
	}

	return paths
}

func pathConfigUser(b *backend) []*framework.Path {
	responseOK := map[int][]framework.Response{
		http.StatusOK: {{
			Description: "OK",
		}},
	}
	responseNoContent := map[int][]framework.Response{
		http.StatusNoContent: {{
			Description: "No Content",
		}},
	}

	return []*framework.Path{
		{
			Pattern: usersPathPrefix + operatorRegex + "/" + accountRegex + "/" + userRegex + "$",
			Fields: map[string]*framework.FieldSchema{
				"operator": operatorField,
				"account":  accountField,
				"user":     userField,
				"claims": {
					Type:        framework.TypeMap,
					Description: "Specify default claims for the credentials generated for this user. See https://pkg.go.dev/github.com/nats-io/jwt/v2#UserClaims for available fields. Claims are not merged; if the claims parameter is present it will overwrite any previous claims. Passing an explicit `null` to this field will clear the existing claims.",
					Required:    false,
				},
				"creds_default_ttl": {
					Type:        framework.TypeDurationSecond,
					Description: "The default TTL for generated credentials, specified in seconds or as a Go duration format string, e.g. `\"1h\"`. If not set or 0, the system default will be used.",
					Default:     0,
				},
				"creds_max_ttl": {
					Type:        framework.TypeDurationSecond,
					Description: "The maximum TTL for generated credentials, specified in seconds or as a Go duration format string, e.g. `\"1h\"`. If not set or 0, the system default will be used.",
					Default:     0,
				},
				"revoke_on_delete": {
					Type:        framework.TypeBool,
					Description: "Whether this user's identity key should be added to the account revocation list upon deletion.",
					Default:     false,
				},
				"default_signing_key": {
					Type:        framework.TypeString,
					Description: "Specify the name of an account signing key to use by default when generating credentials. If empty or not set, the user will be signed using the account's default signing key. The creds `signing_key` parameter may only select a different key if it is listed in `allowed_signing_keys`. The signing key need not exist when creating the user, but generating credentials will fail if the signing key doesn't exist.",
					Required:    false,
				},
				"allowed_signing_keys": {
					Type:        framework.TypeCommaStringSlice,
					Description: "Names of account signing keys that callers may select with the creds `signing_key` parameter, in addition to the default signing key. A requested signing key that is neither the default nor in this list is rejected.",
					Required:    false,
				},
			},
			ExistenceCheck: b.pathUserExistenceCheck,
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.CreateOperation: &framework.PathOperation{
					Callback:  b.pathUserCreateUpdate,
					Responses: responseOK,
				},
				logical.UpdateOperation: &framework.PathOperation{
					Callback:  b.pathUserCreateUpdate,
					Responses: responseOK,
				},
				logical.ReadOperation: &framework.PathOperation{
					Callback: b.pathUserRead,
					Responses: map[int][]framework.Response{
						http.StatusOK: {{
							Description: "OK",
							Fields: map[string]*framework.FieldSchema{
								"claims": {
									Type:        framework.TypeMap,
									Description: "Custom claims used in the credentials issued for this user.",
								},
								"creds_default_ttl": {
									Type:        framework.TypeInt,
									Description: "The default TTL for generated credentials in seconds.",
								},
								"creds_max_ttl": {
									Type:        framework.TypeInt,
									Description: "The maximum TTL for generated credentials in seconds.",
								},
								"revoke_on_delete": {
									Type:        framework.TypeBool,
									Description: "Whether this user's identity key will be added to the account revocation list upon deletion.",
								},
								"default_signing_key": {
									Type:        framework.TypeString,
									Description: "The name of the specified account signing key used by default when generating credentials.",
								},
								"allowed_signing_keys": {
									Type:        framework.TypeStringSlice,
									Description: "Names of account signing keys that callers may select when generating credentials, in addition to the default signing key.",
								},
							},
						}},
					},
				},
				logical.DeleteOperation: &framework.PathOperation{
					Callback:  b.pathDeleteUserIssue,
					Responses: responseNoContent,
				},
			},
			HelpSynopsis:    `Manages user templates for dynamic credential generation.`,
			HelpDescription: `Create and manage templates that will be used to generate user credentials on-demand.`,
		},
	}
}

func (b *backend) User(ctx context.Context, s logical.Storage, id userId) (*userEntry, error) {
	var user *userEntry
	err := get(ctx, s, id.configPath(), &user)
	if user != nil {
		user.userId = id
	}
	return user, err
}

func NewUser(id userId) *userEntry {
	return &userEntry{
		userId: id,
	}
}

func (b *backend) pathUserCreateUpdate(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	txRollback, err := shimtx.StartTxStorageWithShim(ctx, req)
	if err != nil {
		return nil, err
	}
	defer txRollback()

	id := UserIdField(d)

	accExists, err := b.accountExists(ctx, req.Storage, id.accountId())
	if err != nil {
		return nil, err
	}
	if !accExists {
		return logical.ErrorResponse("account %q does not exist", id.acc), nil
	}

	newUser := false
	user, err := b.User(ctx, req.Storage, id)
	if err != nil {
		return nil, err
	}
	if user == nil {
		newUser = true
		user = NewUser(id)
	}

	if defaultSigningKey, ok := d.GetOk("default_signing_key"); ok {
		user.DefaultSigningKey = defaultSigningKey.(string)
	}

	if allowedSigningKeys, ok := d.GetOk("allowed_signing_keys"); ok {
		user.AllowedSigningKeys = allowedSigningKeys.([]string)
	}

	if credsDefaultTtlRaw, ok := d.GetOk("creds_default_ttl"); ok {
		user.CredsDefaultTtl = time.Duration(credsDefaultTtlRaw.(int)) * time.Second
	}

	if credsMaxTtlRaw, ok := d.GetOk("creds_max_ttl"); ok {
		user.CredsMaxTtl = time.Duration(credsMaxTtlRaw.(int)) * time.Second
	}

	if revokeOnDelete, ok := d.GetOk("revoke_on_delete"); ok {
		user.RevokeOnDelete = revokeOnDelete.(bool)
	}

	if claims, ok := d.GetOk("claims"); ok {
		if claims.(map[string]any) != nil {
			rawClaims, err := json.Marshal(claims.(map[string]any))
			if err != nil {
				return nil, err
			}
			user.RawClaims = rawClaims
		} else {
			user.RawClaims = nil
		}
	}

	resp, err := b.validateUserClaims(user.RawClaims)
	if err != nil {
		return nil, err
	}
	if resp.IsError() {
		// reject the write; nothing has been stored yet
		return resp, nil
	}

	err = storeInStorage(ctx, req.Storage, id.configPath(), user)
	if err != nil {
		return nil, err
	}

	if newUser {
		// create nkey
		nkey, err := NewUserNKey(user.userId)
		if err != nil {
			return nil, err
		}
		storeInStorage(ctx, req.Storage, nkey.nkeyPath(), nkey)
	}

	if err := logical.EndTxStorage(ctx, req); err != nil {
		return nil, err
	}

	return resp, nil
}

func (b *backend) pathUserRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	user, err := b.User(ctx, req.Storage, UserIdField(d))
	if err != nil || user == nil {
		return nil, err
	}

	data := map[string]any{}

	if user.RevokeOnDelete {
		data["revoke_on_delete"] = user.RevokeOnDelete
	}

	if user.CredsDefaultTtl > 0 {
		data["creds_default_ttl"] = user.CredsDefaultTtl.Seconds()
	}

	if user.CredsMaxTtl > 0 {
		data["creds_max_ttl"] = user.CredsMaxTtl.Seconds()
	}

	if user.DefaultSigningKey != "" {
		data["default_signing_key"] = user.DefaultSigningKey
	}

	if len(user.AllowedSigningKeys) > 0 {
		data["allowed_signing_keys"] = user.AllowedSigningKeys
	}

	if user.RawClaims != nil {
		var claims map[string]any
		err := json.Unmarshal(user.RawClaims, &claims)
		if err != nil {
			return nil, err
		}
		data["claims"] = claims
	}

	return &logical.Response{Data: data}, nil
}

func (b *backend) pathUserExistenceCheck(ctx context.Context, req *logical.Request, d *framework.FieldData) (bool, error) {
	user, err := b.User(ctx, req.Storage, UserIdField(d))
	if err != nil {
		return false, err
	}

	return user != nil, nil
}

func (b *backend) pathUserList(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	after := d.Get("after").(string)
	limit := d.Get("limit").(int)
	if limit <= 0 {
		limit = -1
	}

	entries, err := req.Storage.ListPage(ctx, AccountIdField(d).userConfigPrefix(), after, limit)
	if err != nil {
		return nil, err
	}

	return logical.ListResponse(entries), nil
}

func (b *backend) pathDeleteUserIssue(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	txRollback, err := shimtx.StartTxStorageWithShim(ctx, req)
	if err != nil {
		return nil, err
	}
	defer txRollback()

	id := UserIdField(d)
	user, err := b.User(ctx, req.Storage, id)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, nil
	}

	revokeTtl := max(user.CredsMaxTtl, b.System().MaxLeaseTTL())
	jwtDirty, err := b.deleteUser(ctx, req.Storage, id, user.RevokeOnDelete, revokeTtl)
	if err != nil {
		return nil, err
	}

	if err := logical.EndTxStorage(ctx, req); err != nil {
		return nil, err
	}

	resp := &logical.Response{}

	if jwtDirty {
		warnings, err := b.issueAndSaveAccountJWT(ctx, req.Storage, id.accountId())
		if err != nil {
			b.Logger().Warn("failed to reissue account jwt", "operator", id.op, "account", id.acc, "error", err)
			resp.AddWarning(fmt.Sprintf("failed to reissue jwt for account %q: %s", id.acc, err.Error()))
		} else {
			for _, v := range warnings {
				resp.AddWarning(fmt.Sprintf("while reissuing jwt for account %q: %s", id.acc, v))
			}

			err = b.syncAccountUpdate(ctx, id.accountId())
			if err != nil {
				b.Logger().Warn("failed to sync account", "operator", id.op, "account", id.acc, "error", err)
				resp.AddWarning(fmt.Sprintf("unable to sync jwt for account %q: %s", id.acc, err))
			}
		}
	}

	return resp, nil
}

// deleteUser returns true if the user was revoked (meaning the account is dirty), false otherwise.
func (b *backend) deleteUser(ctx context.Context, s logical.Storage, id userId, revoke bool, revokeTtl time.Duration) (bool, error) {
	accDirty := false

	if revoke {
		// account revocation list handling for deleted user
		account, err := b.Account(ctx, s, id.accountId())
		if err != nil {
			return false, err
		}
		if account != nil {
			err = b.addUserToRevocationList(ctx, s, account.accountId, id, revokeTtl)
			if err != nil {
				return false, err
			}

			accDirty = true
		}
	}

	// delete user config
	err := s.Delete(ctx, id.configPath())
	if err != nil {
		return false, err
	}

	// delete user nkey
	err = s.Delete(ctx, id.nkeyPath())
	if err != nil {
		return false, err
	}

	return accDirty, nil
}

func (b *backend) validateUserClaims(claims json.RawMessage) (*logical.Response, error) {
	resp := &logical.Response{}

	if claims != nil {
		var claimsMap map[string]json.RawMessage
		err := json.Unmarshal(claims, &claimsMap)
		if err != nil {
			return nil, err
		}

		innerClaims, ok := claimsMap["nats"]
		if ok {
			// this is an old-style claims
			claims = innerClaims
		}

		var opClaims jwt.User
		err = json.Unmarshal(claims, &opClaims)
		if err != nil {
			return nil, err
		}

		// clear fields we don't want to validate
		opClaims.IssuerAccount = "" // issuer account is overridden during cred generation

		var vr jwt.ValidationResults
		opClaims.Validate(&vr)

		errors := vr.Errors()
		if len(errors) > 0 {
			errResp := logical.ErrorResponse("validation error: %s", sprintErrors(errors))
			errResp.Warnings = append(errResp.Warnings, vr.Warnings()...)

			return errResp, nil
		} else {
			resp.Warnings = append(resp.Warnings, vr.Warnings()...)
		}
	}

	return resp, nil
}
