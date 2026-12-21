package cache

func Get(key string) string {
	return store[key]
}
