package ssdeep

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

var (
	// ErrEmptyHash is returned when no hash string is provided for scoring.
	ErrEmptyHash = errors.New("empty string")

	// ErrInvalidFormat is returned when a hash string is malformed.
	ErrInvalidFormat = errors.New("invalid ssdeep format")
)

// Distance computes the match score between two fuzzy hash signatures.
// Returns a value from zero to 100 indicating the match score of the two signatures.
// A match score of zero indicates the signatures did not match.
// Returns an error when one of the inputs are not valid signatures.
func Distance(hash1, hash2 string) (int, error) {
	var score int
	hash1BlockSize, hash1String1, hash1String2, err := splitSsdeep(hash1)
	if err != nil {
		return score, err
	}
	hash2BlockSize, hash2String1, hash2String2, err := splitSsdeep(hash2)
	if err != nil {
		return score, err
	}

	hash1String1 = eliminateSequences(hash1String1)
	hash1String2 = eliminateSequences(hash1String2)
	hash2String1 = eliminateSequences(hash2String1)
	hash2String2 = eliminateSequences(hash2String2)

	if hash1BlockSize == hash2BlockSize && hash1String1 == hash2String1 && hash1String2 == hash2String2 {
		return 100, nil
	}

	// We can only compare equal or *2 block sizes
	if hash1BlockSize != hash2BlockSize && hash1BlockSize != hash2BlockSize*2 && hash2BlockSize != hash1BlockSize*2 {
		return score, err
	}

	if hash1BlockSize == hash2BlockSize {
		d1 := scoreDistance(hash1String1, hash2String1, hash1BlockSize)
		d2 := scoreDistance(hash1String2, hash2String2, hash1BlockSize*2)
		score = int(math.Max(float64(d1), float64(d2)))
	} else if hash1BlockSize == hash2BlockSize*2 {
		score = scoreDistance(hash1String1, hash2String2, hash1BlockSize)
	} else {
		score = scoreDistance(hash1String2, hash2String1, hash2BlockSize)
	}
	return score, nil
}

func splitSsdeep(hash string) (int, string, string, error) {
	if hash == "" {
		return 0, "", "", ErrEmptyHash
	}

	i := strings.IndexByte(hash, ':')
	if i < 0 {
		return 0, "", "", ErrInvalidFormat
	}
	j := strings.IndexByte(hash[i+1:], ':')
	if j < 0 || strings.IndexByte(hash[i+1+j+1:], ':') >= 0 {
		return 0, "", "", ErrInvalidFormat
	}
	j += i + 1

	blockSize, err := strconv.Atoi(hash[:i])
	if err != nil {
		return blockSize, "", "", fmt.Errorf("%s: %w", ErrInvalidFormat.Error(), err)
	}

	return blockSize, hash[i+1 : j], hash[j+1:], nil
}

// eliminateSequences keeps at most three consecutive copies of a character,
// as ssdeep does before it compares two hash parts.
func eliminateSequences(s string) string {
	// Fast path: most hashes have no run longer than three, so return s as is.
	run := false
	for i := 3; i < len(s); i++ {
		if s[i] == s[i-1] && s[i] == s[i-2] && s[i] == s[i-3] {
			run = true
			break
		}
	}
	if !run {
		return s
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if i < 3 || s[i] != s[i-1] || s[i] != s[i-2] || s[i] != s[i-3] {
			out = append(out, s[i])
		}
	}
	return string(out)
}

func scoreDistance(h1, h2 string, blockSize int) int {
	if !hasCommonSubstring(h1, h2) {
		return 0
	}
	d := distance(h1, h2)
	d = (d * spamSumLength) / (len(h1) + len(h2))
	d = (100 * d) / spamSumLength
	d = 100 - d

	// A short hash of a small block size matches too easily. Below a block
	// size of 45, the score cannot be higher than the block size in units of
	// blockMin, times the length of the shorter hash (as in ssdeep 2.14.1).
	// ssdeep reads the block size as an unsigned number, so a negative block
	// size gets no cap.
	if blockSize < 0 || blockSize >= (99+rollingWindow)/rollingWindow*blockMin {
		return d
	}
	shorter := len(h1)
	if len(h2) < shorter {
		shorter = len(h2)
	}
	if matchSize := blockSize / blockMin * shorter; d > matchSize {
		d = matchSize
	}
	return d
}

// filterWords is the size of the filter in hasCommonSubstring, in 64-bit words.
const filterWords = 64

func hasCommonSubstring(s1, s2 string) bool {
	i := 0
	j := 0
	s1Len := len(s1)
	s2Len := len(s2)
	if s1Len > spamSumLength || s2Len > spamSumLength {
		return false
	}
	if s1Len < rollingWindow || s2Len < rollingWindow {
		return false
	}
	var hashes [spamSumLength - (rollingWindow - 1)]uint32
	// filter is a set of the low 12 bits of every window hash of s1. A
	// window of s2 whose hash is not in the set cannot match, so the inner
	// loop is skipped for most windows. On the hashes in ssdeep_results.json,
	// 1 in 84 windows gets past 4096 bits; 512 bits let 1 in 16 through.
	var filter [filterWords]uint64
	// The rolling hash of each 7-byte window, computed as rollHash does but
	// with s[i-rollingWindow] as the byte that leaves the window.
	var r1, r2, r3 uint32
	for i = 0; i < s1Len; i++ {
		c := uint32(s1[i])
		var old uint32
		if i >= rollingWindow {
			old = uint32(s1[i-rollingWindow])
		}
		r2 += rollingWindow*c - r1
		r1 += c - old
		r3 = r3<<5 ^ c
		if i >= rollingWindow-1 {
			h := r1 + r2 + r3
			hashes[i-(rollingWindow-1)] = h
			filter[(h>>6)%filterWords] |= 1 << (h & 63)
		}
	}
	s1Len -= (rollingWindow - 1)
	r1, r2, r3 = 0, 0, 0
	for j = 0; j < s2Len; j++ {
		c := uint32(s2[j])
		var old uint32
		if j >= rollingWindow {
			old = uint32(s2[j-rollingWindow])
		}
		r2 += rollingWindow*c - r1
		r1 += c - old
		r3 = r3<<5 ^ c
		if j < rollingWindow-1 {
			continue
		}
		h := r1 + r2 + r3
		if filter[(h>>6)%filterWords]&(1<<(h&63)) == 0 {
			continue
		}
		start := j - (rollingWindow - 1)
		for i = 0; i < s1Len; i++ {
			if hashes[i] == h && s1[i:i+rollingWindow] == s2[start:start+rollingWindow] {
				return true
			}
		}
	}
	return false
}
