package natsbackend

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
)

const (
	// An extra bit of time to ensure that under normal circumstances a revoke at the end of a lease is a noop
	revokeDurationBuffer = (time.Duration(5) * time.Second)
)

type credsPather interface {
	credsPath() string
}

func pathUserCreds(b *backend) []*framework.Path {
	return []*framework.Path{
		{
			HelpSynopsis: `Generates credentials for users.`,
			Pattern:      credsPathPrefix + operatorRegex + "/" + accountRegex + "/" + userRegex + "$",
			Fields: map[string]*framework.FieldSchema{
				"operator": operatorField,
				"account":  accountField,
				"user":     userField,
				"signing_key": {
					Type:        framework.TypeString,
					Description: "Specify the name of an account signing key to use when signing these credentials. If empty or not set, the signing key will be the first non-empty value from the user's `default_signing_key`, account's `default_signing_key`, or the account identity key. A different signing key must be listed in the user's `allowed_signing_keys`.",
					Required:    false,
				},
				"ttl": {
					Type:        framework.TypeDurationSecond,
					Description: "Specify the TTL of the generated credentials, specified in seconds or as a Go duration format string, e.g. `\"1h\"`. If empty or not set, the ttl of the generated credentials will be based on the user's `creds_default_ttl` value. This value will be clamped by the `creds_max_ttl` or the system's max TTL.",
					Required:    false,
				},
				"not_before": {
					Type:        framework.TypeTime,
					Description: "Specify a Unix timestamp or valid RFC3339 timestamp to use as the `nbf` time of the generated creds. The TTL of the creds is always calculated from the current time, not from the `not_before` time.",
					Required:    false,
				},
				"tags": {
					Type:        framework.TypeStringSlice,
					Description: "Additional tags to add to the user claims.",
					Required:    false,
				},
			},
			ExistenceCheck: b.pathUserCredsExistenceCheck,
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ReadOperation: &framework.PathOperation{
					Callback: b.pathUserCredsRead,
					Responses: map[int][]framework.Response{
						http.StatusOK: {{
							Description: "OK",
							Fields: map[string]*framework.FieldSchema{
								"operator": {
									Type:        framework.TypeString,
									Description: "The name of the operator.",
									Required:    true,
								},
								"account": {
									Type:        framework.TypeString,
									Description: "The name of the account.",
									Required:    true,
								},
								"user": {
									Type:        framework.TypeString,
									Description: "The name of the user.",
									Required:    true,
								},
								"creds": {
									Type:        framework.TypeString,
									Description: "The decorated credentials including the JWT and seed string.",
									Required:    true,
								},
								"jwt": {
									Type:        framework.TypeString,
									Description: "The undecorated JWT.",
									Required:    true,
								},
								"seed": {
									Type:        framework.TypeString,
									Description: "The undecorated seed string.",
									Required:    true,
								},
								"signing_key": {
									Type:        framework.TypeString,
									Description: "The name of the signing key used to sign these creds, if applicable. If the creds were signed by the account identity key, this field is empty.",
									Required:    true,
								},
								"expires_at": {
									Type:        framework.TypeTime,
									Description: "The expiration time for these creds, formatted as a Unix timestamp.",
									Required:    true,
								},
							},
						}},
					},
				},
			},
		},
	}
}

func (b *backend) userCredsSecretType() *framework.Secret {
	return &framework.Secret{
		Type:   userCredsType,
		Renew:  nil,
		Fields: map[string]*framework.FieldSchema{},
		Revoke: b.userCredsRevoke,
	}
}

func (b *backend) pathUserCredsRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	id := UserIdField(d)
	user, err := b.User(ctx, req.Storage, id)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, nil
	}

	ttl, warnings := b.resolveCredsTtl(d, user.CredsDefaultTtl, user.CredsMaxTtl)

	var tags []string = nil
	if tagsRaw, ok := d.GetOk("tags"); ok {
		tags = tagsRaw.([]string)
	}

	signingKeyName, err := b.resolveSigningKeyName(ctx, req.Storage, id.accountId(), d.Get("signing_key").(string), user.DefaultSigningKey, user.AllowedSigningKeys)
	if err != nil {
		return logical.ErrorResponse("failed to generate user creds: %s", err.Error()), nil
	}

	nbf := int64(0)
	if nbfRaw, ok := d.GetOk("not_before"); ok {
		nbf = nbfRaw.(time.Time).Unix()
	}

	userIdKey, err := b.Nkey(ctx, req.Storage, user)
	if err != nil {
		return nil, err
	}
	if userIdKey == nil {
		return nil, fmt.Errorf("user identity key unexpectedly null")
	}

	idKey, err := userIdKey.keyPair()
	if err != nil {
		return nil, fmt.Errorf("failed to decode user identity key: %w", err)
	}
	sub, err := idKey.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("failed to decode public key: %w", err)
	}

	limitFlags := LimitFlags(0)
	claims := jwt.NewUserClaims(sub)
	if user.RawClaims != nil {
		rawClaims := user.RawClaims

		var claimsMap map[string]json.RawMessage
		err = json.Unmarshal(rawClaims, &claimsMap)
		if err != nil {
			return nil, err
		}

		innerClaims, ok := claimsMap["nats"]
		if ok {
			// this is an old-style claims
			rawClaims = innerClaims
		}

		var opClaims jwt.User
		err = json.Unmarshal(rawClaims, &opClaims)
		if err != nil {
			return nil, err
		}

		claims.User = opClaims
		claims.Subject = sub

		limitFlags, err = readLimitFlags(rawClaims)
		if err != nil {
			return nil, err
		}
	}

	signingKey, enrichWarnings, err := b.enrichUserClaims(ctx, req.Storage, enrichUserParams{
		op:         id.op,
		acc:        id.acc,
		user:       id.user,
		claims:     claims,
		signingKey: signingKeyName,
		tags:       tags,
		limitFlags: limitFlags,
		nbf:        nbf,
	})
	if err != nil {
		return logical.ErrorResponse("failed to generate user creds: %s", err.Error()), nil
	}

	result := b.generateUserCreds(idKey, signingKey, claims, ttl)
	if len(result.errors) > 0 {
		errResp := logical.ErrorResponse("failed to generate user creds: %s", sprintErrors(result.errors))
		for _, w := range result.warnings {
			errResp.AddWarning(w)
		}

		return errResp, nil
	}

	resp := b.Secret(userCredsType).Response(map[string]any{
		"operator":   id.op,
		"account":    id.acc,
		"user":       id.user,
		"creds":      result.creds,
		"jwt":        result.jwt,
		"seed":       string(userIdKey.Seed),
		"expires_at": result.expiresAt.Unix(),
	}, map[string]any{
		"op":  id.op,
		"acc": id.acc,
		"sub": sub,
		"exp": result.expiresAt.Unix(),
	})

	if signingKeyName != "" {
		resp.Data["signing_key"] = signingKeyName
	}

	resp.Warnings = append(resp.Warnings, warnings...)
	resp.Warnings = append(resp.Warnings, enrichWarnings...)
	resp.Warnings = append(resp.Warnings, result.warnings...)

	resp.Secret.LeaseOptions.TTL = ttl
	resp.Secret.LeaseOptions.MaxTTL = resp.Secret.TTL

	return resp, nil
}

// resolveSigningKeyName picks the name of the account signing key used to sign
// generated creds: the user's default signing key, else the account's. A caller
// may request a different key only if the user lists it in allowed_signing_keys;
// otherwise anyone able to generate creds could pick a key whose scope or
// claims grant broader permissions.
func (b *backend) resolveSigningKeyName(ctx context.Context, s logical.Storage, accId accountId, requested, userDefault string, allowed []string) (string, error) {
	defaultKey := userDefault
	if defaultKey == "" {
		account, err := b.Account(ctx, s, accId)
		if err != nil {
			return "", err
		}
		if account != nil {
			defaultKey = account.DefaultSigningKey
		}
	}

	if requested == "" || requested == defaultKey {
		return defaultKey, nil
	}

	if slices.Contains(allowed, requested) {
		return requested, nil
	}

	return "", fmt.Errorf("signing key %q is not allowed; add it to the user's allowed_signing_keys to permit it", requested)
}

// internalDataInt64 reads an integer stored in lease internal data, which is
// a float64 after a JSON round trip but may be an int64 when passed in-process.
func internalDataInt64(raw any) (int64, error) {
	switch v := raw.(type) {
	case float64:
		return int64(v), nil
	case int64:
		return v, nil
	case int:
		return int64(v), nil
	case json.Number:
		return v.Int64()
	default:
		return 0, fmt.Errorf("unexpected type %T", raw)
	}
}

// resolveCredsTtl determines the ttl of generated creds. A requested ttl that is
// unset or not positive falls back to the default ttl, then to the system
// default. The result is clamped by maxTtl and the system max ttl, and is
// always positive: a ttl of 0 would produce a JWT that never expires.
func (b *backend) resolveCredsTtl(d *framework.FieldData, defaultTtl, maxTtl time.Duration) (time.Duration, []string) {
	var warnings []string

	ttl := time.Duration(0)
	if ttlRaw, ok := d.GetOk("ttl"); ok {
		ttl = time.Duration(ttlRaw.(int)) * time.Second
	}
	if ttl <= 0 {
		ttl = defaultTtl
	}
	if ttl <= 0 {
		ttl = b.System().DefaultLeaseTTL()
	}

	if maxTtl > 0 && ttl > maxTtl {
		warnings = append(warnings, fmt.Sprintf("ttl of %s is greater than the user's creds_max_ttl of %s; capping accordingly", ttl.String(), maxTtl.String()))
		ttl = maxTtl
	}

	systemMaxTtl := b.System().MaxLeaseTTL()
	if systemMaxTtl > 0 && ttl > systemMaxTtl {
		warnings = append(warnings, fmt.Sprintf("ttl of %s is greater than OpenBao's max lease ttl %s; capping accordingly", ttl.String(), systemMaxTtl.String()))
		ttl = systemMaxTtl
	}

	if ttl <= 0 {
		// no usable default was configured anywhere; fall back to the largest allowed ttl
		ttl = maxTtl
		if ttl <= 0 || (systemMaxTtl > 0 && ttl > systemMaxTtl) {
			ttl = systemMaxTtl
		}
	}

	return ttl, warnings
}

func (b *backend) pathUserCredsExistenceCheck(ctx context.Context, req *logical.Request, d *framework.FieldData) (bool, error) {
	user, err := b.User(ctx, req.Storage, UserIdField(d))
	if err != nil {
		return false, err
	}

	return user != nil, nil
}

func readLimitFlags(claims json.RawMessage) (LimitFlags, error) {
	// we need to futz with the raw mapping
	// because the claims can't differentiate
	// between missing and 0
	var nats map[string]any
	err := json.Unmarshal(claims, &nats)
	if err != nil {
		return 0, err
	}

	var flags LimitFlags
	for k := range nats {
		switch k {
		case "pub", "sub", "resp", "times", "times_location",
			"bearer_token", "proxy_required", "allowed_connection_types":
			flags |= LimitFlagsOther
		case "src":
			flags |= LimitFlagsSrc
		case "subs":
			flags |= LimitFlagsSubs
		case "data":
			flags |= LimitFlagsData
		case "payload":
			flags |= LimitFlagsPayload
		}
	}

	return flags, nil
}

type userCredsResult struct {
	warnings  []string
	errors    []error
	creds     string
	jwt       string
	seed      string
	expiresAt time.Time
}

func (r *userCredsResult) AddWarning(warning ...string) {
	r.warnings = append(r.warnings, warning...)
}

func (r *userCredsResult) AddError(err ...error) {
	r.errors = append(r.errors, err...)
}

func (b *backend) generateUserCreds(idKey nkeys.KeyPair, signingKey nkeys.KeyPair, claims *jwt.UserClaims, ttl time.Duration) *userCredsResult {
	res := &userCredsResult{}

	jwtResult := encodeUserJWT(signingKey, claims, ttl)
	res.expiresAt = jwtResult.expiresAt
	res.warnings = jwtResult.warnings
	res.errors = jwtResult.errors
	if len(res.errors) > 0 {
		return res
	}
	res.jwt = jwtResult.jwt

	seed, err := idKey.Seed()
	if err != nil {
		res.AddError(fmt.Errorf("failed to decode seed: %w", err))
		return res
	}
	res.seed = string(seed)

	creds, err := jwt.FormatUserConfig(jwtResult.jwt, seed)
	if err != nil {
		res.AddError(fmt.Errorf("failed to format user creds: %w", err))
		return res
	}
	res.creds = string(creds)

	return res
}

func (b *backend) userCredsRevoke(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	expUnix, err := internalDataInt64(req.Secret.InternalData["exp"])
	if err != nil {
		return nil, fmt.Errorf("invalid lease internal data: %w", err)
	}

	exp := time.Unix(expUnix, 0)
	now := time.Now()
	ttl := exp.Sub(now)

	if ttl <= revokeDurationBuffer {
		// jwt is already (nearly) expired, no need to do anything
		return nil, nil
	}

	b.writeLock.Lock()
	defer b.writeLock.Unlock()

	id := AccountRevocationId(
		req.Secret.InternalData["op"].(string),
		req.Secret.InternalData["acc"].(string),
		req.Secret.InternalData["sub"].(string),
	)

	account, err := b.Account(ctx, req.Storage, id.accountId())
	if err != nil {
		return nil, err
	}
	if account == nil {
		// target account does not exist, no need to do anything
		return nil, nil
	}

	revocation, err := b.AccountRevocation(ctx, req.Storage, id)
	if err != nil {
		return nil, err
	}
	if revocation != nil {
		expirationTime := revocation.CreationTime.Add(revocation.Ttl)
		remainingTtl := expirationTime.Sub(now)

		if remainingTtl < ttl {
			revocation.Ttl = ttl
			revocation.CreationTime = now
		}
	} else {
		revocation = NewAccountRevocationWithParams(id, now, ttl)
	}

	err = storeInStorage(ctx, req.Storage, id.configPath(), revocation)
	if err != nil {
		return nil, err
	}

	// the revocation only takes effect once it is part of the account jwt
	_, err = b.issueAndSaveAccountJWT(ctx, req.Storage, id.accountId())
	if err != nil {
		return nil, fmt.Errorf("failed to reissue jwt for account %q: %w", id.acc, err)
	}

	err = b.syncAccountUpdate(ctx, id.accountId())
	if err != nil {
		// todo is this a failed revocation that needs to be retried?
		return nil, fmt.Errorf("unable to sync jwt for account %q: %s", id.acc, err)
	}

	return nil, nil
}
