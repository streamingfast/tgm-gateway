package auth

import (
	"fmt"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jws/jwsbb"
)

// kmsES256 is the custom JWS algorithm identifier written in the header by the JWT issuer
// (`kmsjwt.SigningMethodKMSES256`). The signature itself is a plain ES256 signature
// (ECDSA P-256 / SHA-256, raw R||S) produced through GCP KMS, only the header `alg` differs.
//
// jwx >= 3.4 enforces that the protected header `alg` equals the caller supplied algorithm, so
// the identifier must be registered with a verifier that performs the real ES256 verification.
var kmsES256 = jwa.NewSignatureAlgorithm("KMSES256")

// kmsES256Verifier verifies a KMSES256 signature as a regular ES256 one.
type kmsES256Verifier struct{}

func (kmsES256Verifier) Verify(key any, payload, signature []byte) error {
	return jwsbb.Verify(key, jwa.ES256().String(), payload, signature)
}

func init() {
	if err := jws.RegisterVerifier(kmsES256, kmsES256Verifier{}); err != nil {
		panic(fmt.Errorf("register KMSES256 verifier: %w", err))
	}
}

// signatureAlgorithmFor returns the algorithm to verify a token with, based on the header `alg`
// of its first signature. Only ES256 and KMSES256 are accepted, anything else is rejected
// (the signature is still fully verified afterwards, this only selects the verifier).
func signatureAlgorithmFor(tokenString string) (jwa.SignatureAlgorithm, error) {
	msg, err := jws.Parse([]byte(tokenString))
	if err != nil {
		return jwa.EmptySignatureAlgorithm(), fmt.Errorf("parse JWS: %w", err)
	}

	sigs := msg.Signatures()
	if len(sigs) != 1 {
		return jwa.EmptySignatureAlgorithm(), fmt.Errorf("expected exactly 1 signature, got %d", len(sigs))
	}

	alg, ok := sigs[0].ProtectedHeaders().Algorithm()
	if !ok {
		return jwa.EmptySignatureAlgorithm(), fmt.Errorf("missing protected header alg")
	}

	switch alg {
	case jwa.ES256(), kmsES256:
		return alg, nil
	default:
		return jwa.EmptySignatureAlgorithm(), fmt.Errorf("unsupported signature algorithm %q", alg)
	}
}
