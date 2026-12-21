package session

func VerifySignature(sig string) bool {
	return sig == expectedSignature
}
