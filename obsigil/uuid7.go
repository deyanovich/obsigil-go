package obsigil

// UUIDv7 (RFC 9562) for the mandate's required tid (the tid reserved field, spec §8.2): a 48-bit
// big-endian Unix-millisecond timestamp plus CSPRNG randomness. The
// timestamp field doubles as the mandate's issue time.

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var uuidV7Re = regexp.MustCompile(
	`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-7[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$`)

// GenerateUUIDv7 returns a new UUIDv7 stamped with the current time.
func GenerateUUIDv7() string {
	return uuidV7At(time.Now().UnixMilli())
}

func uuidV7At(ms int64) string {
	var b [16]byte
	b[0] = byte(ms >> 40)
	b[1] = byte(ms >> 32)
	b[2] = byte(ms >> 24)
	b[3] = byte(ms >> 16)
	b[4] = byte(ms >> 8)
	b[5] = byte(ms)
	_, _ = rand.Read(b[6:])
	b[6] = (b[6] & 0x0f) | 0x70 // version 7
	b[8] = (b[8] & 0x3f) | 0x80 // variant 0b10
	return uuidFromBytes(b[:])
}

// IsUUIDv7 reports whether s is a well-formed UUIDv7 string (the tid reserved field, spec §8.2).
func IsUUIDv7(s string) bool {
	return uuidV7Re.MatchString(s)
}

// UUIDv7Time returns the issue time (NumericDate seconds) embedded in a
// UUIDv7's 48-bit millisecond field, floored to whole seconds (the tid reserved field, spec §8.2).
func UUIDv7Time(tid string) int64 {
	ms, _ := strconv.ParseInt(strings.ReplaceAll(tid, "-", "")[:12], 16, 64)
	return ms / 1000
}

func uuidFromBytes(b []byte) string {
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func uuidToBytes(s string) ([]byte, bool) {
	b, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	if err != nil || len(b) != 16 {
		return nil, false
	}
	return b, true
}
