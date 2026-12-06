//go:build !linux || !embedded_bpf || mips || mips64 || ppc64 || s390x

package guard

var embeddedObject []byte
