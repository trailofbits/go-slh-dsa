package internal

type SLHSecretKey struct {
	skseed []byte
	skprf  []byte
	pkseed []byte
	pkroot []byte
}

type SLHPublicKey struct {
	pkseed []byte
	pkroot []byte
}

type SLHSignature struct {
	R    []byte
	FORS []byte
	HT   []byte
}

// Algorithm 18
func SLHKeygenInternal(params ParamSet, skseed, skprf, pkseed []byte) (SLHSecretKey, SLHPublicKey) {
	d := uint32(params.D)
	hp := uint32(params.Hp)
	adrs := NewAddress()
	adrs.SetLayerAddress(d - 1)
	pkroot := XmssNode(params, skseed, 0, hp, pkseed, adrs)
	return SLHSecretKey{
			skseed: skseed,
			skprf:  skprf,
			pkseed: pkseed,
			pkroot: pkroot,
		}, SLHPublicKey{
			pkseed: pkseed,
			pkroot: pkroot,
		}
}

func SLHSignInternalDeterministic(params ParamSet, M []byte, sk SLHSecretKey) SLHSignature {
	addrnd := append([]byte{}, sk.pkseed...)
	return SLHSignInternal(params, M, sk, addrnd)
}

func SLHSignInternal(params ParamSet, M []byte, sk SLHSecretKey, addrnd []byte) SLHSignature {
	outlen := int(params.N)
	k := uint32(params.K)
	a := uint32(params.A)
	d := uint32(params.D)
	h := uint32(params.H)
	hp := uint32(params.Hp)
	adrs := NewAddress()
	opt_rand := append([]byte{}, addrnd...)
	R := params.Funcs.PrfMsg(sk.skprf, opt_rand, M, outlen)
	digest := params.Funcs.Hmsg(R, sk.pkseed, sk.pkroot, M, outlen)

	// Intermediate values derived from the parameter sets
	// ceil(k * a / 8)
	ka8 := ((k * a) + 7) >> 3
	// ceil((h - (h/d))/8)
	hhd := ((h - h/d) + 7) >> 3
	// ceil(h / 8d)
	h_8d := ((h / d) + 7) >> 3

	md := digest[0:ka8]
	start := ka8
	stop := ka8 + hhd
	tmpIdxTree := digest[start:stop]
	start += hhd
	stop += h_8d
	tmpIdxLeaf := digest[start:stop]
	idxTree := IndexFrom(tmpIdxTree, hhd).ModuloPow2(params.H - params.Hp)
	idxLeaf := ToInt(tmpIdxLeaf) & ((1 << hp) - 1)
	adrs.SetTreeAddress(idxTree)
	adrs.SetTypeAndClear(FORS_TREE)
	adrs.SetKeyPairAddress(idxLeaf)
	sigFors := ForsSign(params, md, sk.skseed, sk.pkseed, adrs)
	// sig = append(sig, sigFors...)

	pkFors := ForsPKFromSig(params, sigFors, md, sk.pkseed, adrs)
	sigHt := HTSign(params, pkFors, sk.skseed, sk.pkseed, idxTree, idxLeaf)
	// sig = append(sig, sigHt.Bytes()...)
	return SLHSignature{
		R:    R,
		FORS: sigFors,
		HT:   sigHt.Bytes(),
	}
}

func SLHVerifyInternal(params ParamSet, M []byte, sig SLHSignature, pk SLHPublicKey) bool {
	outlen := int(params.N)
	k := uint32(params.K)
	a := uint32(params.A)
	d := uint32(params.D)
	h := uint32(params.H)
	hp := uint32(params.Hp)
	// Length check moved to serialization
	adrs := NewAddress()
	digest := params.Funcs.Hmsg(sig.R[:], pk.pkseed, pk.pkroot, M[:], outlen)

	// Intermediate values derived from the parameter sets
	// ceil(k * a / 8)
	ka8 := ((k * a) + 7) >> 3
	// ceil((h - (h/d))/8)
	hhd := ((h - h/d) + 7) >> 3
	// ceil(h / 8d)
	h_8d := ((h / d) + 7) >> 3

	md := digest[0:ka8]
	start := ka8
	stop := ka8 + hhd
	tmpIdxTree := digest[start:stop]
	start += hhd
	stop += h_8d
	tmpIdxLeaf := digest[start:stop]
	idxTree := IndexFrom(tmpIdxTree, hhd).ModuloPow2(params.H - params.Hp)
	idxLeaf := ToInt(tmpIdxLeaf) & ((1 << hp) - 1)
	adrs.SetTreeAddress(idxTree)
	adrs.SetTypeAndClear(FORS_TREE)
	adrs.SetKeyPairAddress(idxLeaf)
	pkFors := ForsPKFromSig(params, sig.FORS, md, pk.pkseed, adrs)
	htsig, err := BytesToHTSignature(params, sig.HT)
	if err != nil {
		return false
	}
	return HTVerify(params, htsig, pkFors, pk.pkseed, idxTree, idxLeaf, pk.pkroot)
}
