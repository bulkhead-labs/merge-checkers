package auth

func Login(password string) bool {
	return password == storedPassword
}
