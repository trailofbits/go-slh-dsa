package slh_dsa

import (
	"crypto"
	"crypto/rand"
	"errors"
	"io"

	"github.com/trailofbits/go-slh-dsa/slh_dsa/internal"
)

type SecretKey struct {
	params internal.ParamSet
	sk     internal.SLHSecretKey
	pk     PublicKey
}

type PublicKey struct {
	params internal.ParamSet
	pk     internal.SLHPublicKey
}

type Signature struct {
	params internal.ParamSet
	sig    internal.SLHSignature
}

func (k PublicKey) Bytes() []byte {
	return k.pk.Bytes()
}
func (k PublicKey) InternalPublicKey() internal.SLHPublicKey {
	return k.pk
}

func (k SecretKey) Bytes() []byte {
	return k.sk.Bytes()
}

func (k SecretKey) InternalSecretKey() internal.SLHSecretKey {
	return k.sk
}

func (s Signature) Bytes() []byte {
	return s.sig.Bytes()
}

func (s Signature) InternalSignature() internal.SLHSignature {
	return s.sig
}

func LoadPublicKey(params internal.ParamSet, b []byte) (PublicKey, error) {
	pk, err := internal.LoadPublicKey(params, b)
	if err != nil {
		return PublicKey{}, err
	}
	return PublicKey{
		params: params,
		pk:     pk,
	}, nil
}

func LoadSecretKey(params internal.ParamSet, b []byte) (SecretKey, error) {
	sk, err := internal.LoadSecretKey(params, b)
	if err != nil {
		return SecretKey{}, err
	}
	// Re-create the public key
	pk, err := internal.LoadPublicKey(params, sk.PublicKey().Bytes())
	if err != nil {
		return SecretKey{}, err
	}
	return SecretKey{
		params: params,
		sk:     sk,
		pk: PublicKey{
			params: params,
			pk:     pk,
		},
	}, nil
}

func (sk *SecretKey) Public() crypto.PublicKey {
	return &sk.pk
}

func (sk *SecretKey) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	// TODO: we should probably do something with opts
	var ctx []byte
	if opts != nil {
		// TODO: not clear what the standard says about this
		return nil, errors.New("unsupported options")
	}
	sig, err := SLHSign(rand, digest, ctx, *sk)
	if err != nil {
		return nil, err
	}
	return sig.Bytes(), nil
}

func LoadSignature(params internal.ParamSet, b []byte) (Signature, error) {
	internalSig, err := internal.LoadSignature(params, b)
	if err != nil {
		return Signature{}, err
	}
	return Signature{params: params, sig: internalSig}, nil
}

// Algorithm 21
func SLHKeygen(params internal.ParamSet) (SecretKey, PublicKey, error) {
	n := uint32(params.N)
	skseed := make([]byte, n)
	_, err := rand.Read(skseed)
	if err != nil {
		return SecretKey{}, PublicKey{}, err
	}
	skprf := make([]byte, n)
	_, err = rand.Read(skprf)
	if err != nil {
		return SecretKey{}, PublicKey{}, err
	}
	pkseed := make([]byte, n)
	_, err = rand.Read(pkseed)
	if err != nil {
		return SecretKey{}, PublicKey{}, err
	}
	sk, pk := internal.SLHKeygenInternal(params, skseed, skprf, pkseed)
	pkOut := PublicKey{
		params: params,
		pk:     pk,
	}
	return SecretKey{
		params: params,
		sk:     sk,
		pk:     pkOut,
	}, pkOut, nil
}

// Algorithm 22
func MakeMPrime(M, ctx []byte) []byte {
	ctxLen := uint32(len(ctx))
	Mprime := internal.ToByte(uint32(0), uint8(1))
	Mprime = append(Mprime, internal.ToByte(ctxLen, 1)...)
	Mprime = append(Mprime, ctx...)
	Mprime = append(Mprime, M...)
	return Mprime
}

func SLHSign(rand io.Reader, M, ctx []byte, sk SecretKey) (Signature, error) {
	n := uint32(sk.params.N)
	ctxLen := uint32(len(ctx))
	if ctxLen > 255 {
		return Signature{}, errors.New("context string is too long")
	}
	addrnd := make([]byte, n)
	_, err := rand.Read(addrnd)
	if err != nil {
		return Signature{}, err
	}

	Mprime := MakeMPrime(M, ctx)
	sig := internal.SLHSignInternal(sk.params, Mprime, sk.sk, addrnd)
	return Signature{
		params: sk.params,
		sig:    sig,
	}, nil
}

func SLHSignDeterministic(M, ctx []byte, sk SecretKey) (Signature, error) {
	ctxLen := uint32(len(ctx))
	if ctxLen > 255 {
		return Signature{}, errors.New("context string is too long")
	}
	Mprime := MakeMPrime(M, ctx)
	sig := internal.SLHSignInternalDeterministic(sk.params, Mprime, sk.sk)
	return Signature{
		params: sk.params,
		sig:    sig,
	}, nil
}

// Algorithm 24
func SLHVerify(M []byte, sig Signature, ctx []byte, pk PublicKey) bool {
	ctxLen := uint32(len(ctx))
	if ctxLen > 255 {
		return false
	}
	Mprime := MakeMPrime(M, ctx)
	return internal.SLHVerifyInternal(pk.params, Mprime, sig.sig, pk.pk)
}

func (pk PublicKey) Verify(sig Signature, M, ctx []byte) bool {
	return SLHVerify(M, sig, ctx, pk)
}
