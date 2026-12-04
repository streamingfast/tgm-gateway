package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

// mintKMSES256 mints a token the way sf-saas-priv `kmsjwt.SigningMethodKMSES256` does:
// header alg "KMSES256", ES256 signature (raw R||S) over the signing input.
func mintKMSES256(t *testing.T, priv *ecdsa.PrivateKey, claims map[string]any) string {
	t.Helper()

	enc := base64.RawURLEncoding
	header, err := json.Marshal(map[string]any{"alg": "KMSES256", "typ": "JWT"})
	require.NoError(t, err)
	payload, err := json.Marshal(claims)
	require.NoError(t, err)

	signingInput := enc.EncodeToString(header) + "." + enc.EncodeToString(payload)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	require.NoError(t, err)

	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])

	return signingInput + "." + enc.EncodeToString(sig)
}

func newTestAuthenticator(t *testing.T, pub *ecdsa.PublicKey) *authenticator {
	t.Helper()

	key, err := jwk.Import(pub)
	require.NoError(t, err)
	require.NoError(t, key.Set(jwk.AlgorithmKey, jwa.ES256()))
	require.NoError(t, key.Set(jwk.KeyIDKey, "test-key-id"))

	set := jwk.NewSet()
	require.NoError(t, set.AddKey(key))

	return &authenticator{logger: zap.NewNop(), jwkSet: set}
}

func TestParseJWT_KMSES256(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	claims := map[string]any{
		"uid": "user-1",
		"iat": time.Now().Unix(),
		"exp": time.Now().Add(time.Hour).Unix(),
	}

	t.Run("valid KMSES256 token", func(t *testing.T) {
		a := newTestAuthenticator(t, &priv.PublicKey)
		tok, err := a.ParseJWT(mintKMSES256(t, priv, claims))
		require.NoError(t, err)

		var uid string
		require.NoError(t, tok.Get("uid", &uid))
		assert.Equal(t, "user-1", uid)
	})

	t.Run("KMSES256 token signed by another key is rejected", func(t *testing.T) {
		a := newTestAuthenticator(t, &priv.PublicKey)
		_, err := a.ParseJWT(mintKMSES256(t, other, claims))
		assert.Error(t, err)
	})

	t.Run("KMSES256 token with tampered payload is rejected", func(t *testing.T) {
		a := newTestAuthenticator(t, &priv.PublicKey)
		good := mintKMSES256(t, priv, claims)
		forged := mintKMSES256(t, priv, map[string]any{"uid": "admin", "exp": time.Now().Add(time.Hour).Unix()})
		// header of good, payload of forged, signature of good
		parts := splitJWT(t, good)
		fparts := splitJWT(t, forged)
		_, err := a.ParseJWT(parts[0] + "." + fparts[1] + "." + parts[2])
		assert.Error(t, err)
	})

	t.Run("plain ES256 token still accepted", func(t *testing.T) {
		a := newTestAuthenticator(t, &priv.PublicKey)

		tok := jwt.New()
		require.NoError(t, tok.Set(jwt.ExpirationKey, time.Now().Add(time.Hour)))
		signKey, err := jwk.Import(priv)
		require.NoError(t, err)
		signed, err := jwt.Sign(tok, jwt.WithKey(jwa.ES256(), signKey))
		require.NoError(t, err)

		_, err = a.ParseJWT(string(signed))
		require.NoError(t, err)
	})

	t.Run("unknown header alg rejected", func(t *testing.T) {
		a := newTestAuthenticator(t, &priv.PublicKey)
		good := mintKMSES256(t, priv, claims)
		parts := splitJWT(t, good)
		hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
		_, err := a.ParseJWT(hdr + "." + parts[1] + ".")
		assert.Error(t, err)
	})
}

func splitJWT(t *testing.T, s string) [3]string {
	t.Helper()
	var out [3]string
	n := 0
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == '.' {
			require.Less(t, n, 3)
			out[n] = s[start:i]
			n++
			start = i + 1
		}
	}
	require.Equal(t, 3, n)
	return out
}
