[![Go](https://github.com/glaslos/ssdeep/actions/workflows/go.yml/badge.svg?branch=main)](https://github.com/glaslos/ssdeep/actions/workflows/go.yml?query=branch%3Amain)
[![Go Reference](https://pkg.go.dev/badge/github.com/glaslos/ssdeep.svg)](https://pkg.go.dev/github.com/glaslos/ssdeep)

# ssdeep

A pure Go implementation of ssdeep. ssdeep computes context triggered
piecewise hashes (fuzzy hashes), which you can compare to find files that are
almost identical.

The implementation is based on the
[paper](https://doi.org/10.1016/j.diin.2006.06.015) "Identifying almost
identical files using context triggered piecewise hashing" and the
[reference implementation](https://sourceforge.net/p/ssdeep/code/HEAD/tree/trunk/fuzzy.c)
by Jesse Kornblum.

## Requirements

Go 1.26 or later.

## Library

Install the package:

```sh
go get github.com/glaslos/ssdeep
```

Hash two files and compare the hashes:

```go
package main

import (
	"fmt"
	"log"

	"github.com/glaslos/ssdeep"
)

func main() {
	h1, err := ssdeep.FuzzyFilename("file1")
	if err != nil {
		log.Fatal(err)
	}
	h2, err := ssdeep.FuzzyFilename("file2")
	if err != nil {
		log.Fatal(err)
	}

	score, err := ssdeep.Distance(h1, h2)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s\n%s\nscore: %d\n", h1, h2, score)
}
```

You can also hash data with `FuzzyBytes`, `FuzzyReader` and `FuzzyFile`.

`Distance` returns a score from 0 to 100. A score of 0 means that the hashes
do not match, and 100 means that the inputs are identical or nearly identical.

### Input size

The input must be larger than 4096 bytes. For smaller input, the hash
functions return `ssdeep.ErrFileTooSmall`. Set `ssdeep.Force = true` to
compute a hash anyway. A hash of very small input is less useful for
comparison.

## Command line tool

Build the tool into `dist/ssdeep`:

```sh
make build
```

Hash a file:

```sh
$ ./dist/ssdeep file1
ssdeep,v1.2.0--blocksize:hash:hash,filename
192:/2ipS0CB1zfhfogEAd05IuWM2H3xGTP2th/kWg5VroFL469Zk:9Snxogr05vWM2XiyhBIVroFLlC,"file1"
```

Compare two files:

```sh
$ ./dist/ssdeep file1 file2
file1 matches file2 (100)
```

Flags:

- `-force`: compute the hash also for input that is too small.
- `-version`: print the version and the build date.

`make build_release` builds the tool for Linux, macOS and Windows on amd64 and
arm64.

## Development

```sh
make test      # run the tests
make bench     # run the benchmarks
make profile   # write CPU and memory profiles to pprof/
make benchcmp  # compare benchmarks of the working tree with HEAD
```

`make profile` needs Graphviz (`apt install graphviz`). `make benchcmp` needs
`benchstat`:

```sh
go install golang.org/x/perf/cmd/benchstat@latest
```

[PERFORMANCE.md](PERFORMANCE.md) records optimizations that were measured and
dropped. Read it before you try a new optimization.

## License

MIT. See [LICENSE](LICENSE).
