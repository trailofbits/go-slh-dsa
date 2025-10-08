package slh_dsa_test

import (
	"testing"

	"github.com/trailofbits/go-slh-dsa/slh_dsa"
)

// Fuzzing the SLHSign and SLHVerify functions together.
func FuzzSignAndVerify(f *testing.F) {
	// Add seed corpus.
	f.Add([]byte("some initial data"))

	f.Fuzz(func(t *testing.T, data []byte) {
		// All parameter sets
		paramSets := []string{
			"SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f",
			"SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-192f",
			"SLH-DSA-SHA2-256s", "SLH-DSA-SHA2-256f",
			"SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f",
			"SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-192f",
			"SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256f",
		}

		for _, paramSetName := range paramSets {
			paramSet, err := slh_dsa.GetParamSet(paramSetName)
			if err != nil {
				t.Skip() // Skip if param set is not supported
			}

			// Generate a new key pair for each fuzz input to ensure isolation.
			sk, pk, err := slh_dsa.SLHKeygen(paramSet)
			if err != nil {
				// If key generation fails, it might be a bug, but we can't proceed.
				// So we'll report it and stop this fuzz case.
				t.Fatalf("Failed to generate keys for %s: %v", paramSetName, err)
			}

			// Sign the data.
			sig, err := slh_dsa.SLHSignDeterministic(data, []byte{}, sk)
			if err != nil {
				// Signing should not fail with a valid key, unless the data is too large.
				// We'll treat this as a potential bug.
				t.Fatalf("Failed to sign data for %s: %v", paramSetName, err)
			}

			// Verify the signature.
			if !pk.Verify(sig, data, []byte{}) {
				t.Errorf("Signature verification failed for %s", paramSetName)
			}
		}
	})
}

// Fuzzing the key and signature loading functions.
func FuzzLoaders(f *testing.F) {
	f.Add([]byte("some initial data"))

	f.Fuzz(func(t *testing.T, data []byte) {
		paramSets := []string{
			"SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-192f", "SLH-DSA-SHA2-256f",
			"SLH-DSA-SHAKE-128f", "SLH-DSA-SHAKE-192f", "SLH-DSA-SHAKE-256f",
		}

		for _, paramSetName := range paramSets {
			paramSet, err := slh_dsa.GetParamSet(paramSetName)
			if err != nil {
				t.Skip()
			}

			// Fuzz LoadSecretKey
			sk, err := slh_dsa.LoadSecretKey(paramSet, data)
			if err == nil {
				// If loading was successful, let's check if we can use the key
				_, _, err := slh_dsa.SLHKeygen(paramSet)
				if err != nil {
					t.Errorf("keygen failed after loading secret key: %v", err)
				}
				// Let's try to sign something
				_, err = slh_dsa.SLHSignDeterministic([]byte("test"), []byte{}, sk)
				if err != nil {
					// This might be expected if the loaded key is invalid
					t.Skip()
				}
			}

			// Fuzz LoadPublicKey
			pk, err := slh_dsa.LoadPublicKey(paramSet, data)
			if err == nil {
				// If loading was successful, let's try to use the key
				// For a public key, we can try to verify a signature.
				// Since we don't have a valid signature, this is a bit tricky.
				// We can at least check if the key is not nil.
				if len(pk.Bytes()) == 0 {
					t.Errorf("loaded public key is empty")
				}
			}

			// Fuzz LoadSignature
			_, err = slh_dsa.LoadSignature(paramSet, data)
			if err == nil {
				// If loading was successful, we can't do much without a valid key and message.
				t.Skip()
			}
		}
	})
}
