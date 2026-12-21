package ssdeep

import (
	"hash"
	"io"
	"math/rand"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHashinterface(t *testing.T) {
	h := New()
	var _ hash.Hash = h
	t.Log(h.BlockSize())
	h.Reset()

	fh, err := os.Open("ssdeep_results.json")
	require.NoError(t, err)
	b, err := io.ReadAll(fh)
	require.NoError(t, err)

	n, err := h.Write(b)
	require.NoError(t, err)

	t.Log(n)
	t.Log(h.Size())

	hashResult := h.Sum(nil)

	expectedResult := "1536:74peLhFipssVfuInITTTZzMoW0379xy3u:VVFosEfudTj579k3u"
	require.Equal(t, expectedResult, string(hashResult))

	t.Log(hashResult)
	t.Logf("%x", hashResult[:])
}

func TestHashWrite(t *testing.T) {
	// hash using the hash.Hash interface methods
	fh, err := os.Open("ssdeep_results.json")
	require.NoError(t, err)
	b, err := io.ReadAll(fh)
	require.NoError(t, err)

	h1 := New()
	h1.Write([]byte("1234"))
	h1.Write(b)
	t.Logf("h1: %x", h1.Sum(nil))

	// hash from read
	h2, err := FuzzyBytes(append([]byte("1234"), b...))
	require.NoError(t, err)
	t.Logf("h2: %s", h2)

	// compare hashes
	require.Equal(t, h2, string(h1.Sum(nil)))
}

// TestSumKeepsState checks that Sum does not change the state, as hash.Hash
// requires: a second Sum gives the same hash, and more data can follow.
func TestSumKeepsState(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for _, size := range []int{5000, 20000, 100000, 1 << 20} {
		data := make([]byte, size)
		rng.Read(data)
		half := size / 2

		h := New()
		_, err := h.Write(data[:half])
		require.NoError(t, err)
		first := string(h.Sum(nil))
		require.Equal(t, first, string(h.Sum(nil)), "size %d: second Sum", half)

		_, err = h.Write(data[half:])
		require.NoError(t, err)
		want, err := FuzzyBytes(data)
		require.NoError(t, err)
		require.Equal(t, want, string(h.Sum(nil)), "size %d: Sum after more data", size)
	}
}
