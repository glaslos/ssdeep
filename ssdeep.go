package ssdeep

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
)

var (
	ErrFileTooSmall      = errors.New("did not process files large enough to produce meaningful results")
	ErrBlockSizeTooSmall = errors.New("unable to establish a sufficient block size")
	ErrZeroBlockSize     = errors.New("reached zero block size, unable to compute hash")
	ErrFileTooBig        = errors.New("input file length exceeds max processable length")
)

type Hash interface {
	io.Writer
	Sum(b []byte) []byte
}

const (
	rollingWindow     = 7
	blockMin          = 3
	spamSumLength     = 64
	minFileSize       = 4096
	hashPrime         = 0x93
	hashInit          = 0x27
	b64String         = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	halfspamSumLength = spamSumLength / 2
	numBlockhashes    = 31
	maxTotalSize      = blockMin << (numBlockhashes - 1) * spamSumLength
)

var (
	b64 = []byte(b64String)
	// Force calculates the hash on invalid input
	Force = false
)

type rollingState struct {
	window [rollingWindow + 1]byte
	h1     uint32
	h2     uint32
	h3     uint32
	n      uint32
}

func (rs *rollingState) rollSum() uint32 {
	return rs.h1 + rs.h2 + rs.h3
}
func (rs *rollingState) rollReset() {
	rs.h1 = 0
	rs.h2 = 0
	rs.h3 = 0
	rs.n = 0
	for i := 0; i < len(rs.window); i++ {
		rs.window[i] = 0
	}
}

type ssdeepState struct {
	rollingState rollingState
	iStart, iEnd int
	totalSize    uint64
	bsizeMask    uint32
	blocks       [numBlockhashes]blockHashState
	// h1 and h2 hold the two running block hashes of every block, packed as
	// eight 6-bit values (one per byte lane) in each word. Block i is in lane
	// i&7 of word i>>3. Packing lets one sumHashLanes call update eight blocks.
	h1, h2 [(numBlockhashes + 7) / 8]uint64
}

const (
	laneLow6 = 0x3f3f3f3f3f3f3f3f
	laneOnes = 0x0101010101010101
)

// sumHashLanes applies sumHash to 8 packed hash values at once.
// (h*0x93)%64 == (h*19)%64 == (16h + 2h + h)%64; masking each term keeps
// every lane below 0x100 so no carry crosses into the next lane.
func sumHashLanes(w, cb uint64) uint64 {
	t := ((w << 4) & 0x3030303030303030) + ((w << 1) & 0x3e3e3e3e3e3e3e3e) + w
	return (t ^ cb) & laneLow6
}

func getLane(w *[(numBlockhashes + 7) / 8]uint64, i int) byte {
	return byte(w[i>>3] >> (uint(i&7) * 8))
}

func setLane(w *[(numBlockhashes + 7) / 8]uint64, i int, v byte) {
	sh := uint(i&7) * 8
	w[i>>3] = w[i>>3]&^(0xff<<sh) | uint64(v)<<sh
}

type blockHashState struct {
	hashString         []byte
	blockSize          uint32
	tail1, tail2       byte
	hasTail1, hasTail2 bool
}

func newSSDEEPState() ssdeepState {
	s := ssdeepState{
		iEnd: 1,
	}
	for i := range s.blocks {
		s.blocks[i].blockSize = blockMin << i
	}
	for i := range s.h1 {
		s.h1[i] = hashInit * laneOnes
		s.h2[i] = hashInit * laneOnes
	}
	return s
}

// sumHash based on FNV hash
func sumHash(c byte, h byte) byte {
	return ((h * hashPrime) ^ c) % 64
}

// rollHash based on Adler checksum
func (rs *rollingState) rollHash(c byte) {
	rs.h2 -= rs.h1
	rs.h2 += rollingWindow * uint32(c)
	rs.h1 += uint32(c)
	rs.h1 -= uint32(rs.window[rs.n])
	rs.window[rs.n] = c
	rs.n++
	if rs.n == rollingWindow {
		rs.n = 0
	}
	rs.h3 = rs.h3 << 5
	rs.h3 ^= uint32(c)
}

func (state *ssdeepState) processByte(b byte) {
	cb := uint64(b&0x3f) * laneOnes
	for w := state.iStart >> 3; w <= (state.iEnd-1)>>3; w++ {
		state.h1[w] = sumHashLanes(state.h1[w], cb)
		state.h2[w] = sumHashLanes(state.h2[w], cb)
	}

	state.rollingState.rollHash(b)
	rh := state.rollingState.rollSum()
	if rh == math.MaxUint32 {
		return
	}
	// rh % 2**N > 0 will match all rh % (3 * 2**N) > 0 but can use fast bitmask
	if ((rh+1)/blockMin)&state.bsizeMask > 0 {
		return
	}
	if (rh+1)%blockMin > 0 {
		return
	}
	state.trigger(rh)
}

// trigger handles a rolling-hash trigger point: rh is a candidate block boundary.
func (state *ssdeepState) trigger(rh uint32) {

	for i := state.iStart; i < state.iEnd; i++ {
		block := &state.blocks[i]
		if rh%block.blockSize == (block.blockSize - 1) {
			if len(block.hashString) == 0 {
				if state.iEnd <= numBlockhashes-1 {
					setLane(&state.h1, state.iEnd, getLane(&state.h1, state.iEnd-1))
					setLane(&state.h2, state.iEnd, getLane(&state.h2, state.iEnd-1))
					state.iEnd++
				}
			}
			block.tail1 = getLane(&state.h1, i)
			block.tail2 = getLane(&state.h2, i)
			if len(block.hashString) < spamSumLength-1 {
				block.hashString = append(block.hashString, block.tail1)
				block.tail1 = 0
				block.hasTail1 = false
				setLane(&state.h1, i, hashInit)
				if len(block.hashString) < halfspamSumLength {
					setLane(&state.h2, i, hashInit)
					block.tail2 = 0
					block.hasTail2 = false
				} else {
					block.hasTail2 = true
				}
			} else {
				block.hasTail1 = true
				block.hasTail2 = true
				if state.isStartBlockFull() {
					state.iStart++
					state.bsizeMask = (state.bsizeMask << 1) + 1
				}
			}
		}
	}
}

func (state *ssdeepState) isStartBlockFull() bool {
	return state.totalSize > uint64(state.blocks[state.iStart].blockSize)*spamSumLength &&
		len(state.blocks[state.iStart+1].hashString) >= halfspamSumLength
}

// Reader is the minimum interface that ssdeep needs in order to calculate the fuzzy hash.
// Reader groups io.Seeker and io.Reader.
type Reader interface {
	io.Seeker
	io.Reader
}

func (state *ssdeepState) Write(r []byte) (n int, err error) {
	state.totalSize += uint64(len(r))
	rs := state.rollingState
	lo, hi := state.iStart>>3, (state.iEnd-1)>>3
	mask := state.bsizeMask
	for _, b := range r {
		cb := uint64(b&0x3f) * laneOnes
		for w := lo; w <= hi; w++ {
			state.h1[w] = sumHashLanes(state.h1[w], cb)
			state.h2[w] = sumHashLanes(state.h2[w], cb)
		}
		rs.rollHash(b)
		rh := rs.rollSum()
		if rh == math.MaxUint32 || ((rh+1)/blockMin)&mask > 0 || (rh+1)%blockMin > 0 {
			continue
		}
		state.trigger(rh)
		lo, hi = state.iStart>>3, (state.iEnd-1)>>3
		mask = state.bsizeMask
	}
	state.rollingState = rs
	return len(r), nil
}

// FuzzyReader computes the fuzzy hash of a Reader interface with a given input size.
// It is the caller's responsibility to append the filename, if any, to result after computation.
// Returns an error when ssdeep could not be computed on the Reader.
func FuzzyReader(f io.Reader) (string, error) {
	state := newSSDEEPState()
	if _, err := io.Copy(&state, f); err != nil {
		return "", err
	}
	digest, err := state.digest()
	return digest, err
}

func (state *ssdeepState) digest() (string, error) {
	if !Force && state.totalSize <= minFileSize {
		return "", ErrFileTooSmall
	}
	if state.totalSize > maxTotalSize {
		return "", ErrFileTooBig
	}

	var i = state.iStart
	for ; uint64(uint32(blockMin)<<i)*spamSumLength < state.totalSize; i++ {
	}

	if i >= state.iEnd {
		i = state.iEnd - 1
	}
	for i > state.iStart && len(state.blocks[i].hashString) < halfspamSumLength {
		i--
	}
	var bl1 = state.blocks[i]
	var bl2 = state.blocks[i+1]
	var bl2Index = i + 1
	if i >= state.iEnd-1 {
		bl2 = state.blocks[i]
		bl2Index = i
		bl2.hashString = append([]byte{}, bl1.hashString...)
	}
	var rh = state.rollingState.rollSum()

	if len(bl2.hashString) > halfspamSumLength-1 {
		bl2.hashString = bl2.hashString[:halfspamSumLength-1]
	}

	if rh != 0 {
		bl1.hashString = append(bl1.hashString, getLane(&state.h1, i))
		bl2.hashString = append(bl2.hashString, getLane(&state.h2, bl2Index))
	} else {
		if bl1.hasTail1 {
			bl1.hashString = append(bl1.hashString, bl1.tail1)
		}
		if bl2.hasTail2 {
			bl2.hashString = append(bl2.hashString, bl2.tail2)
		}
	}
	for i := range bl1.hashString {
		bl1.hashString[i] = b64[bl1.hashString[i]]
	}
	for i := range bl2.hashString {
		bl2.hashString[i] = b64[bl2.hashString[i]]
	}

	return fmt.Sprintf("%d:%s:%s", bl1.blockSize, bl1.hashString, bl2.hashString), nil
}

// FuzzyFilename computes the fuzzy hash of a file.
// FuzzyFilename will opens, reads, and hashes the contents of the file 'filename'.
// It is the caller's responsibility to append the filename to the result after computation.
// Returns an error when the file doesn't exist or ssdeep could not be computed on the file.
func FuzzyFilename(filename string) (string, error) {
	f, err := os.Open(filename)
	if err != nil {
		return "", err
	}
	defer f.Close()

	return FuzzyFile(f)
}

// FuzzyFile computes the fuzzy hash of a file using os.File pointer.
// FuzzyFile will computes the fuzzy hash of the contents of the open file, starting at the beginning of the file.
// When finished, the file pointer is returned to its original position.
// If an error occurs, the file pointer's value is undefined.
// It is the callers's responsibility to append the filename to the result after computation.
// Returns an error when ssdeep could not be computed on the file.
func FuzzyFile(f *os.File) (string, error) {
	currentPosition, err := f.Seek(0, io.SeekCurrent)
	if err != nil {
		return "", err
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	out, err := FuzzyReader(f)
	if err != nil {
		return out, err
	}
	_, err = f.Seek(currentPosition, io.SeekStart)
	return out, err
}

// FuzzyBytes computes the fuzzy hash of a slice of byte.
// It is the caller's responsibility to append the filename, if any, to result after computation.
// Returns an error when ssdeep could not be computed on the buffer.
func FuzzyBytes(buffer []byte) (string, error) {
	br := bytes.NewReader(buffer)

	result, err := FuzzyReader(br)
	if err != nil {
		return "", err
	}

	return result, nil
}
