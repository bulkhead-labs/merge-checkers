package webauthn

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
)

const (
	authDataLen = 37

	flagUserPresent  byte = 0x01
	flagUserVerified byte = 0x04
	flagBackupElig   byte = 0x08
	flagBackupState  byte = 0x10
	flagAttested     byte = 0x40
	flagExtensions   byte = 0x80
)

type authenticatorData struct {
	userPresent    bool
	userVerified   bool
	backupEligible bool
	backupState    bool
	signCount      uint32
}

// parseAuthenticatorData validates the assertion authenticator data. It
// refuses attested credential data and extension data, and requires exactly
// 37 bytes.
func parseAuthenticatorData(raw []byte, exp Expect) (authenticatorData, Reason) {
	var ad authenticatorData
	if len(raw) < authDataLen {
		return ad, ReasonMalformedAuthenticatorData
	}
	flags := raw[32]
	if flags&(flagAttested|flagExtensions) != 0 {
		return ad, ReasonUnsupportedAuthenticatorData
	}
	if len(raw) != authDataLen {
		return ad, ReasonMalformedAuthenticatorData
	}
	rpHash := sha256.Sum256([]byte(exp.RPID))
	if subtle.ConstantTimeCompare(raw[:32], rpHash[:]) != 1 {
		return ad, ReasonRPIDMismatch
	}
	if flags&flagUserPresent == 0 {
		return ad, ReasonUserNotPresent
	}
	if flags&flagUserVerified == 0 {
		return ad, ReasonUserNotVerified
	}
	ad.userPresent = true
	ad.userVerified = true
	ad.backupEligible = flags&flagBackupElig != 0
	ad.backupState = flags&flagBackupState != 0
	if ad.backupState && !ad.backupEligible {
		return ad, ReasonMalformedAuthenticatorData
	}
	ad.signCount = binary.BigEndian.Uint32(raw[33:37])
	return ad, ""
}
