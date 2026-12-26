package webauthntest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
)

// Curve selects the credential key type. P-256 is the default.
type Curve int

const (
	CurveP256 Curve = iota
	CurveP384
	CurveRSA
)

// Attestation statement formats produced by MakeCredential.
const (
	FormatNone   = "none"
	FormatPacked = "packed"
)

// X5C configures packed full (x5c) attestation with a synthetic certificate
// chain and attestation signing key. Chain holds DER certificates, leaf first.
// Alg is the COSE algorithm identifier for the attestation signature; zero
// infers ES256 for an ECDSA key or RS256 for an RSA key.
type X5C struct {
	Chain  [][]byte
	Signer crypto.Signer
	Alg    int64
}

// Options configure a software authenticator.
type Options struct {
	AAGUID         [16]byte
	BackupEligible bool
	BackupState    bool
	UV             bool
	UP             bool
	Counter        uint32
	CounterStep    uint32
	Curve          Curve
	Format         string // FormatNone (default), FormatPacked (self) or packed with X5C
	X5C            *X5C   // when Format is FormatPacked, emit full x5c attestation
	// CredentialID, when non-empty, pins the credential id (1..1023 bytes)
	// instead of a random 32-byte value. Test-only: lets separation tests
	// attempt to enroll the same credential id in another org.
	CredentialID []byte
}

// Authenticator is a software WebAuthn authenticator with one credential.
type Authenticator struct {
	opts       Options
	curve      Curve
	alg        int64
	key        crypto.Signer
	coseKey    []byte
	spki       []byte
	credID     []byte
	counter    uint32
	userHandle []byte
}

// Registration is the output of MakeCredential.
type Registration struct {
	RPID              string
	Origin            string
	Challenge         []byte
	UserHandle        []byte
	CredentialID      []byte
	ClientDataJSON    []byte
	AttestationObject []byte
	AuthenticatorData []byte
	COSEKey           []byte
	SPKI              []byte
	AAGUID            [16]byte
	Alg               int64
	Format            string
}

// Assertion is the output of GetAssertion, in the shape the verifier takes.
type Assertion struct {
	CredentialID      []byte
	AuthenticatorData []byte
	ClientDataJSON    []byte
	Signature         []byte
	UserHandle        []byte
}

// Mutate overrides fields of a produced assertion. Nil pointer fields and nil
// slices keep the authenticator's default; a non-nil empty slice overrides.
type Mutate struct {
	// Client data JSON.
	Type                   *string
	Origin                 *string
	CrossOrigin            *bool
	TopOrigin              *string // written when non-nil
	Challenge              []byte  // raw challenge bytes to encode
	ChallengeString        *string // exact challenge string, bypassing encoding
	OmitClientDataKeys     []string
	DuplicateClientDataKey string
	ClientDataJSON         []byte // complete raw override

	// Authenticator data.
	RPID                      *string
	UP                        *bool
	UV                        *bool
	BE                        *bool
	BS                        *bool
	AT                        bool
	ED                        bool
	Counter                   *uint32
	TrailingAuthenticatorData []byte
	AuthenticatorData         []byte // complete raw override

	// Signature.
	SignWithAnotherKey bool
	WrongPreimage      bool
	CorruptSignature   bool
	Signature          []byte // complete raw override when non-nil
}

const (
	flagUP byte = 0x01
	flagUV byte = 0x04
	flagBE byte = 0x08
	flagBS byte = 0x10
	flagAT byte = 0x40
	flagED byte = 0x80

	algES256 int64 = -7
	algES384 int64 = -35
	algRS256 int64 = -257
)

// New creates a software authenticator and its credential key.
func New(opts Options) (*Authenticator, error) {
	if opts.Format == "" {
		opts.Format = FormatNone
	}
	if opts.Format != FormatNone && opts.Format != FormatPacked {
		return nil, errors.New("webauthntest: unknown attestation format")
	}
	a := &Authenticator{opts: opts, curve: opts.Curve, counter: opts.Counter}
	switch opts.Curve {
	case CurveP256:
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		a.key, a.alg = key, algES256
	case CurveP384:
		key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return nil, err
		}
		a.key, a.alg = key, algES384
	case CurveRSA:
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, err
		}
		a.key, a.alg = key, algRS256
	default:
		return nil, errors.New("webauthntest: unknown curve")
	}
	var err error
	if a.spki, err = x509.MarshalPKIXPublicKey(a.key.Public()); err != nil {
		return nil, err
	}
	if a.coseKey, err = encodeCOSEKey(a.key.Public(), a.alg); err != nil {
		return nil, err
	}
	if len(opts.CredentialID) > 0 {
		if len(opts.CredentialID) > 1023 {
			return nil, errors.New("webauthntest: credential id must be 1..1023 bytes")
		}
		a.credID = append([]byte(nil), opts.CredentialID...)
	} else {
		a.credID = make([]byte, 32)
		if _, err := rand.Read(a.credID); err != nil {
			return nil, err
		}
	}
	return a, nil
}

func encodeCOSEKey(pub crypto.PublicKey, alg int64) ([]byte, error) {
	e := &cborEncoder{}
	switch p := pub.(type) {
	case *ecdsa.PublicKey:
		size := (p.Curve.Params().BitSize + 7) / 8
		x := make([]byte, size)
		y := make([]byte, size)
		p.X.FillBytes(x)
		p.Y.FillBytes(y)
		var crv int64
		switch p.Curve {
		case elliptic.P256():
			crv = 1
		case elliptic.P384():
			crv = 2
		default:
			return nil, errors.New("webauthntest: unsupported EC curve")
		}
		e.mapHeader(5).
			uint(1).uint(2).
			uint(3).int(alg).
			int(-1).int(crv).
			int(-2).bytes(x).
			int(-3).bytes(y)
	case *rsa.PublicKey:
		e.mapHeader(4).
			uint(1).uint(3).
			uint(3).int(alg).
			int(-1).bytes(p.N.Bytes()).
			int(-2).bytes(big.NewInt(int64(p.E)).Bytes())
	default:
		return nil, errors.New("webauthntest: unsupported public key")
	}
	return e.buf, nil
}

func (a *Authenticator) baseFlags() byte {
	var f byte
	if a.opts.UP {
		f |= flagUP
	}
	if a.opts.UV {
		f |= flagUV
	}
	if a.opts.BackupEligible {
		f |= flagBE
	}
	if a.opts.BackupState {
		f |= flagBS
	}
	return f
}

func signWith(key crypto.Signer, alg int64, data []byte) ([]byte, error) {
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		if alg == algES384 {
			sum := sha512.Sum384(data)
			return ecdsa.SignASN1(rand.Reader, k, sum[:])
		}
		sum := sha256.Sum256(data)
		return ecdsa.SignASN1(rand.Reader, k, sum[:])
	case *rsa.PrivateKey:
		sum := sha256.Sum256(data)
		return rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, sum[:])
	default:
		return nil, errors.New("webauthntest: unsupported private key")
	}
}

func (a *Authenticator) sign(data []byte) ([]byte, error) {
	return signWith(a.key, a.alg, data)
}

// MakeCredential produces a real WebAuthn registration in none or packed
// self-attestation form.
func (a *Authenticator) MakeCredential(rpID, origin string, challenge, userHandle []byte) (Registration, error) {
	a.userHandle = append([]byte(nil), userHandle...)
	challengeStr := base64.RawURLEncoding.EncodeToString(challenge)
	clientDataJSON, err := buildClientDataJSON(clientDataInput{
		typ:         "webauthn.create",
		challenge:   challengeStr,
		origin:      origin,
		crossOrigin: false,
	})
	if err != nil {
		return Registration{}, err
	}
	flags := a.baseFlags() | flagAT
	authData := make([]byte, 0, 37+16+2+len(a.credID)+len(a.coseKey))
	rpHash := sha256.Sum256([]byte(rpID))
	authData = append(authData, rpHash[:]...)
	authData = append(authData, flags)
	authData = binary.BigEndian.AppendUint32(authData, a.counter)
	authData = append(authData, a.opts.AAGUID[:]...)
	credLen := len(a.credID)
	authData = append(authData, byte(credLen>>8), byte(credLen))
	authData = append(authData, a.credID...)
	authData = append(authData, a.coseKey...)

	clientDataHash := sha256.Sum256(clientDataJSON)
	var attStmt []byte
	switch a.opts.Format {
	case FormatNone:
		attStmt = (&cborEncoder{}).mapHeader(0).buf
	case FormatPacked:
		signData := append(append([]byte(nil), authData...), clientDataHash[:]...)
		if a.opts.X5C == nil {
			sig, err := a.sign(signData)
			if err != nil {
				return Registration{}, err
			}
			attStmt = (&cborEncoder{}).
				mapHeader(2).
				text("alg").int(a.alg).
				text("sig").bytes(sig).buf
		} else {
			if len(a.opts.X5C.Chain) == 0 || a.opts.X5C.Signer == nil {
				return Registration{}, errors.New("webauthntest: x5c requires a certificate chain and signer")
			}
			attAlg := a.opts.X5C.Alg
			if attAlg == 0 {
				switch a.opts.X5C.Signer.Public().(type) {
				case *ecdsa.PublicKey:
					attAlg = algES256
				case *rsa.PublicKey:
					attAlg = algRS256
				default:
					return Registration{}, errors.New("webauthntest: unsupported x5c signing key")
				}
			}
			if attAlg != algES256 && attAlg != algES384 && attAlg != algRS256 {
				return Registration{}, errors.New("webauthntest: unsupported x5c attestation algorithm")
			}
			sig, err := signWith(a.opts.X5C.Signer, attAlg, signData)
			if err != nil {
				return Registration{}, err
			}
			chain := &cborEncoder{}
			chain.array(len(a.opts.X5C.Chain))
			for _, certDER := range a.opts.X5C.Chain {
				chain.bytes(certDER)
			}
			attStmt = (&cborEncoder{}).
				mapHeader(3).
				text("alg").int(attAlg).
				text("sig").bytes(sig).
				text("x5c").raw(chain.buf).buf
		}
	default:
		return Registration{}, errors.New("webauthntest: unknown attestation format")
	}
	attObj := (&cborEncoder{}).
		mapHeader(3).
		text("fmt").text(a.opts.Format).
		text("attStmt").raw(attStmt).
		text("authData").bytes(authData).buf
	return Registration{
		RPID:              rpID,
		Origin:            origin,
		Challenge:         append([]byte(nil), challenge...),
		UserHandle:        append([]byte(nil), userHandle...),
		CredentialID:      append([]byte(nil), a.credID...),
		ClientDataJSON:    clientDataJSON,
		AttestationObject: attObj,
		AuthenticatorData: authData,
		COSEKey:           append([]byte(nil), a.coseKey...),
		SPKI:              append([]byte(nil), a.spki...),
		AAGUID:            a.opts.AAGUID,
		Alg:               a.alg,
		Format:            a.opts.Format,
	}, nil
}

// GetAssertion produces a real signed assertion, applying Mutate overrides.
func (a *Authenticator) GetAssertion(rpID, origin string, challenge []byte, m Mutate) (Assertion, error) {
	typ := "webauthn.get"
	if m.Type != nil {
		typ = *m.Type
	}
	orig := origin
	if m.Origin != nil {
		orig = *m.Origin
	}
	crossOrigin := false
	if m.CrossOrigin != nil {
		crossOrigin = *m.CrossOrigin
	}
	challengeStr := base64.RawURLEncoding.EncodeToString(challenge)
	if m.Challenge != nil {
		challengeStr = base64.RawURLEncoding.EncodeToString(m.Challenge)
	}
	if m.ChallengeString != nil {
		challengeStr = *m.ChallengeString
	}
	var clientDataJSON []byte
	if m.ClientDataJSON != nil {
		clientDataJSON = append([]byte(nil), m.ClientDataJSON...)
	} else {
		var err error
		clientDataJSON, err = buildClientDataJSON(clientDataInput{
			typ:          typ,
			challenge:    challengeStr,
			origin:       orig,
			crossOrigin:  crossOrigin,
			topOrigin:    m.TopOrigin,
			omitKeys:     m.OmitClientDataKeys,
			duplicateKey: m.DuplicateClientDataKey,
		})
		if err != nil {
			return Assertion{}, err
		}
	}

	rp := rpID
	if m.RPID != nil {
		rp = *m.RPID
	}
	var authData []byte
	if m.AuthenticatorData != nil {
		authData = append([]byte(nil), m.AuthenticatorData...)
	} else {
		up, uv := a.opts.UP, a.opts.UV
		be, bs := a.opts.BackupEligible, a.opts.BackupState
		if m.UP != nil {
			up = *m.UP
		}
		if m.UV != nil {
			uv = *m.UV
		}
		if m.BE != nil {
			be = *m.BE
		}
		if m.BS != nil {
			bs = *m.BS
		}
		var flags byte
		if up {
			flags |= flagUP
		}
		if uv {
			flags |= flagUV
		}
		if be {
			flags |= flagBE
		}
		if bs {
			flags |= flagBS
		}
		if m.AT {
			flags |= flagAT
		}
		if m.ED {
			flags |= flagED
		}
		a.counter += a.opts.CounterStep
		counter := a.counter
		if m.Counter != nil {
			counter = *m.Counter
		}
		rpHash := sha256.Sum256([]byte(rp))
		authData = make([]byte, 0, 37+len(m.TrailingAuthenticatorData))
		authData = append(authData, rpHash[:]...)
		authData = append(authData, flags)
		authData = binary.BigEndian.AppendUint32(authData, counter)
		authData = append(authData, m.TrailingAuthenticatorData...)
	}

	clientDataHash := sha256.Sum256(clientDataJSON)
	var signData []byte
	if m.WrongPreimage {
		signData = make([]byte, 0, len(authData)+len(clientDataJSON))
		signData = append(signData, authData...)
		signData = append(signData, clientDataJSON...)
	} else {
		signData = make([]byte, 0, len(authData)+len(clientDataHash))
		signData = append(signData, authData...)
		signData = append(signData, clientDataHash[:]...)
	}
	var sig []byte
	var err error
	if m.SignWithAnotherKey {
		var other crypto.Signer
		switch a.curve {
		case CurveP256:
			k, genErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if genErr != nil {
				return Assertion{}, genErr
			}
			other = k
		case CurveP384:
			k, genErr := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
			if genErr != nil {
				return Assertion{}, genErr
			}
			other = k
		case CurveRSA:
			k, genErr := rsa.GenerateKey(rand.Reader, 2048)
			if genErr != nil {
				return Assertion{}, genErr
			}
			other = k
		}
		sig, err = signWith(other, a.alg, signData)
	} else {
		sig, err = a.sign(signData)
	}
	if err != nil {
		return Assertion{}, err
	}
	if m.CorruptSignature && len(sig) > 0 {
		sig = append([]byte(nil), sig...)
		sig[len(sig)-1] ^= 0xff
	}
	if m.Signature != nil {
		sig = append([]byte(nil), m.Signature...)
	}
	return Assertion{
		CredentialID:      append([]byte(nil), a.credID...),
		AuthenticatorData: authData,
		ClientDataJSON:    clientDataJSON,
		Signature:         sig,
		UserHandle:        append([]byte(nil), a.userHandle...),
	}, nil
}

type clientDataInput struct {
	typ          string
	challenge    string
	origin       string
	crossOrigin  bool
	topOrigin    *string
	omitKeys     []string
	duplicateKey string
}

type jsonMember struct {
	key string
	raw []byte
}

func jsonString(s string) ([]byte, error) {
	return json.Marshal(s)
}

func containsKey(keys []string, want string) bool {
	for _, k := range keys {
		if k == want {
			return true
		}
	}
	return false
}

func buildClientDataJSON(in clientDataInput) ([]byte, error) {
	members := make([]jsonMember, 0, 5)
	add := func(key string, valueRaw []byte) error {
		if containsKey(in.omitKeys, key) {
			return nil
		}
		k, err := jsonString(key)
		if err != nil {
			return err
		}
		members = append(members, jsonMember{key: key, raw: append(append(append([]byte(nil), k...), ':'), valueRaw...)})
		return nil
	}
	str := func(v string) ([]byte, error) { return jsonString(v) }
	v, err := str(in.typ)
	if err != nil {
		return nil, err
	}
	if err := add("type", v); err != nil {
		return nil, err
	}
	v, err = str(in.challenge)
	if err != nil {
		return nil, err
	}
	if err := add("challenge", v); err != nil {
		return nil, err
	}
	v, err = str(in.origin)
	if err != nil {
		return nil, err
	}
	if err := add("origin", v); err != nil {
		return nil, err
	}
	if in.crossOrigin {
		if err := add("crossOrigin", []byte("true")); err != nil {
			return nil, err
		}
	} else {
		if err := add("crossOrigin", []byte("false")); err != nil {
			return nil, err
		}
	}
	if in.topOrigin != nil {
		v, err := str(*in.topOrigin)
		if err != nil {
			return nil, err
		}
		if err := add("topOrigin", v); err != nil {
			return nil, err
		}
	}
	if in.duplicateKey != "" {
		for _, m := range members {
			if m.key == in.duplicateKey {
				members = append(members, jsonMember{key: m.key, raw: append([]byte(nil), m.raw...)})
				break
			}
		}
	}
	out := make([]byte, 0, 256)
	out = append(out, '{')
	for i, m := range members {
		if i > 0 {
			out = append(out, ',')
		}
		out = append(out, m.raw...)
	}
	out = append(out, '}')
	return out, nil
}
