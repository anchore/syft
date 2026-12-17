//go:build !race

package kernel

// raceDetector reports whether tests run under the race detector, which makes
// decoding several times slower; time limits are scaled for it.
const raceDetector = false
