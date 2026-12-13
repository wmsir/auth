package crypto

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/bits"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

const (
	argonTime    uint32 = 2
	argonMemory  uint32 = 32 * 1024 // 32 MiB per hash, fits 128m container cleanly
	argonThreads uint8  = 2
	argonKeyLen  uint32 = 32
)

// Bound concurrent Argon2id derivations (2 * 32 MiB = 64 MiB peak) to prevent OOM in 128m containers.
var argonSem = make(chan struct{}, 2)

func acquireArgonSlot() {
	argonSem <- struct{}{}
}

func releaseArgonSlot() {
	<-argonSem
}

var sm3IV = [8]uint32{
	0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
	0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e,
}

func p0(x uint32) uint32 { return x ^ bits.RotateLeft32(x, 9) ^ bits.RotateLeft32(x, 17) }
func p1(x uint32) uint32 { return x ^ bits.RotateLeft32(x, 15) ^ bits.RotateLeft32(x, 23) }

// SM3Hex computes the GB/T 32905-2016 SM3 digest in lowercase hex for legacy OneID compatibility.
func SM3Hex(data []byte) string {
	bitLen := uint64(len(data)) * 8
	msg := make([]byte, len(data)+1)
	copy(msg, data)
	msg[len(data)] = 0x80
	for len(msg)%64 != 56 {
		msg = append(msg, 0x00)
	}
	var lenBuf [8]byte
	binary.BigEndian.PutUint64(lenBuf[:], bitLen)
	msg = append(msg, lenBuf[:]...)

	v := sm3IV
	var w [68]uint32
	var w1 [64]uint32

	for off := 0; off < len(msg); off += 64 {
		block := msg[off : off+64]
		for i := 0; i < 16; i++ {
			w[i] = binary.BigEndian.Uint32(block[i*4 : (i+1)*4])
		}
		for j := 16; j < 68; j++ {
			w[j] = p1(w[j-16]^w[j-9]^bits.RotateLeft32(w[j-3], 15)) ^ bits.RotateLeft32(w[j-13], 7) ^ w[j-6]
		}
		for j := 0; j < 64; j++ {
			w1[j] = w[j] ^ w[j+4]
		}

		a, b, c, d, e, f, g, h := v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]
		for j := 0; j < 64; j++ {
			var t, ff, gg uint32
			if j < 16 {
				t = 0x79cc4519
				ff = a ^ b ^ c
				gg = e ^ f ^ g
			} else {
				t = 0x7a879d8a
				ff = (a & b) | (a & c) | (b & c)
				gg = (e & f) | ((^e) & g)
			}
			aRot := bits.RotateLeft32(a, 12)
			ss1 := bits.RotateLeft32(aRot+e+bits.RotateLeft32(t, j%32), 7)
			ss2 := ss1 ^ aRot
			tt1 := ff + d + ss2 + w1[j]
			tt2 := gg + h + ss1 + w[j]
			d = c
			c = bits.RotateLeft32(b, 9)
			b = a
			a = tt1
			h = g
			g = bits.RotateLeft32(f, 19)
			f = e
			e = p0(tt2)
		}
		v[0] ^= a
		v[1] ^= b
		v[2] ^= c
		v[3] ^= d
		v[4] ^= e
		v[5] ^= f
		v[6] ^= g
		v[7] ^= h
	}

	var out [32]byte
	for i := 0; i < 8; i++ {
		binary.BigEndian.PutUint32(out[i*4:(i+1)*4], v[i])
	}
	return hex.EncodeToString(out[:])
}

// HashArgon2id hashes a raw password with Argon2id in PHC string format.
func HashArgon2id(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	acquireArgonSlot()
	sum := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	releaseArgonSlot()
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(sum)), nil
}

// HashBcrypt hashes a raw password with BCrypt (cost 10) for OneID 1.0 (huiqitong_erp.sys_user) compatibility.
func HashBcrypt(password string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(password), 10)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func verifyArgon2id(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var ver int
	var mem, t uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[2], "v=%d", &ver); err != nil || ver != argon2.Version {
		return false
	}
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &mem, &t, &threads); err != nil {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(expected) == 0 {
		return false
	}
	acquireArgonSlot()
	actual := argon2.IDKey([]byte(password), salt, t, mem, threads, uint32(len(expected)))
	releaseArgonSlot()
	return subtle.ConstantTimeCompare(actual, expected) == 1
}

// VerifyPassword verifies Argon2id, BCrypt, or legacy SM3 hashes and reports whether silent upgrade is needed.
func VerifyPassword(rawPassword, storedHash, legacyAlg string) (matched bool, needsUpgrade bool) {
	if rawPassword == "" || storedHash == "" {
		return false, false
	}
	h := strings.TrimSpace(storedHash)
	alg := strings.ToUpper(strings.TrimSpace(legacyAlg))

	if strings.HasPrefix(h, "$argon2id$") {
		return verifyArgon2id(rawPassword, h), false
	}
	if strings.HasPrefix(h, "$2a$") || strings.HasPrefix(h, "$2b$") || strings.HasPrefix(h, "$2y$") || alg == "BCRYPT" {
		return bcrypt.CompareHashAndPassword([]byte(h), []byte(rawPassword)) == nil, true
	}
	if alg == "SM3" || len(h) == 64 {
		digest := SM3Hex([]byte(rawPassword))
		ok := subtle.ConstantTimeCompare([]byte(strings.ToLower(digest)), []byte(strings.ToLower(h))) == 1
		return ok, ok
	}
	return false, false
}

// RandomHex generates n random bytes formatted as lowercase hex.
func RandomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// RandomURLSafe generates n random bytes formatted as base64url without padding.
func RandomURLSafe(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
