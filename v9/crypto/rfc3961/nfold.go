package rfc3961

// Implementation of the n-fold algorithm as defined in RFC 3961.

/* Credits
This golang implementation of nfold used the following project for help with implementation detail.
Although their source is in java it was helpful as a reference implementation of the RFC.
You can find the source code of their open source project along with license information below.
We acknowledge and are grateful to these developers for their contributions to open source

Project: Apache Directory (http://http://directory.apache.org/)
Source: https://svn.apache.org/repos/asf/directory/apacheds/tags/1.5.1/
File: kerberos-shared/src/main/java/org/apache/directory/server/kerberos/shared/crypto/encryption/NFold.java
License: http://www.apache.org/licenses/LICENSE-2.0
*/

const (
	bitsPerByte   = 8
	lowBitMask    = 1
	nfoldRotation = 13
)

// Nfold expands the key to ensure it is not smaller than one cipher block.
// Defined in RFC 3961.
//
// m input bytes that will be "stretched" to the least common multiple of n bits and the bit length of m.
// It returns nil if m is empty or n is not a positive, byte-aligned bit length.
func Nfold(m []byte, n int) []byte {
	if len(m) == 0 || n <= 0 || n%bitsPerByte != 0 {
		return nil
	}
	inBytes := len(m)
	outBytes := n / bitsPerByte
	inBits := inBytes * bitsPerByte
	lcmBytes := lcm(outBytes, inBytes)

	out := make([]byte, outBytes)
	blocks := lcmBytes / outBytes
	for blk := range blocks {
		base := blk * outBytes
		carry := 0
		for j := outBytes - 1; j >= 0; j-- {
			idx := base + j
			b := rotatedByte(m, inBytes, inBits, idx)
			sum := int(out[j]) + int(b) + carry
			out[j] = byte(sum & 0xff)
			carry = sum >> bitsPerByte
		}
		for carry != 0 {
			for j := outBytes - 1; j >= 0 && carry != 0; j-- {
				sum := int(out[j]) + carry
				out[j] = byte(sum & 0xff)
				carry = sum >> bitsPerByte
			}
		}
	}
	return out
}

func rotatedByte(m []byte, inBytes, inBits, idx int) byte {
	if len(m) == 0 {
		return 0
	}
	copyIdx := idx / inBytes
	byteInCopy := idx % inBytes
	rot := (nfoldRotation * copyIdx) % inBits
	srcBit := byteInCopy*bitsPerByte - rot
	if srcBit < 0 {
		srcBit += inBits
	}
	srcByte := srcBit / bitsPerByte
	bitOff := uint(srcBit % bitsPerByte)
	if bitOff == 0 {
		return m[srcByte]
	}
	nextByte := srcByte + 1
	if nextByte == inBytes {
		nextByte = 0
	}
	return (m[srcByte] << bitOff) | (m[nextByte] >> (bitsPerByte - bitOff))
}

func lcm(x, y int) int {
	return (x * y) / gcd(x, y)
}

func gcd(x, y int) int {
	for y != 0 {
		x, y = y, x%y
	}
	return x
}
