package internal_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"trailofbits.com/slh-dsa/slh_dsa/internal"
)

func TestIndexResidue(t *testing.T) {
	idx := internal.Index{0x123, 0x456, 0x789}
	assert.Equal(t, uint32(0x9), idx.Residue(4))
	assert.Equal(t, uint32(0x89), idx.Residue(8))
	assert.Equal(t, uint32(0x789), idx.Residue(12))
}

func TestIndexModuloPow2(t *testing.T) {
	idx := internal.Index{0x11112222, 0x33445566, 0x789abcde}
	tests := []struct {
		b  uint8
		hi uint32
		mi uint32
		lo uint32
	}{
		{1, 0, 0, 0},
		{2, 0, 0, 2},
		{4, 0, 0, 0xe},
		{16, 0, 0, 0xbcde},
		{32, 0, 0, 0x789abcde},
		{36, 0, 0x6, 0x789abcde},
		{64, 0, 0x33445566, 0x789abcde},
		{92, 0x01112222, 0x33445566, 0x789abcde},
	}
	for _, tt := range tests {
		out := idx.ModuloPow2(tt.b)
		assert.Equal(t, tt.hi, out[0])
		assert.Equal(t, tt.mi, out[1])
		assert.Equal(t, tt.lo, out[2])
	}
}
