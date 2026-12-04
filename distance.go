package ssdeep

// Copyright (c) 2015, Arbo von Monkiewitsch All rights reserved.
// Copyright (c) 2017, Lukas Rist All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

import "math/bits"

// distance returns the ssdeep edit distance between s1 and s2: insert and
// delete cost 1, replace costs 2. With these costs the edit distance is
// len(s1)+len(s2)-2*LCS(s1, s2), and LCS uses the bit-parallel method of
// Hyyrö (2004). s1 must be at most 64 bytes long; scoreDistance makes sure
// of this through hasCommonSubstring.
func distance(s1, s2 string) int {
	var peq [256]uint64
	for i := 0; i < len(s1); i++ {
		peq[s1[i]] |= 1 << uint(i)
	}
	v := ^uint64(0)
	for j := 0; j < len(s2); j++ {
		u := v & peq[s2[j]]
		v = (v + u) | (v - u)
	}
	lcs := bits.OnesCount64(^v & (1<<uint(len(s1)) - 1))
	if len(s1) == 64 {
		lcs = bits.OnesCount64(^v)
	}
	return len(s1) + len(s2) - 2*lcs
}
