package auth

// JWTKeySize is the key size for JWT signing (256-bit).
const JWTKeySize = 32

const (
	keyClientID    = "client_id"
	keyRequestedAt = "requested_at"
	keyScopes      = "scopes"
	keySession     = "session"
)
