package pgcluster

import "fmt"

// PostgresVersion is the pinned PostgreSQL version used by tests and dev
// clusters. Production compose (M4) pins the same major version.
const PostgresVersion = "18.7.0"

const mavenBase = "https://repo1.maven.org/maven2/io/zonky/test/postgres"

type pin struct {
	// Classifier is the zonky jar classifier, for example linux-amd64.
	Classifier string
	// SHA256 is the sha256 of the jar downloaded from Maven Central.
	SHA256 string
}

// pins lists every supported GOOS/GOARCH target, keyed by GOARCH. Only Linux
// is supported for now; the jar classifiers carry the Linux target.
var pins = map[string]pin{
	"amd64": {
		Classifier: "linux-amd64",
		SHA256:     "10a1954a80519c634b59a9c452c3a4c5ea24c409fa0a65ba28b76f36157edecc",
	},
	"arm64": {
		Classifier: "linux-arm64v8",
		SHA256:     "762b7e43792918748e1e19c027f3ea2b294e8574c58a110faeef0e239affac0f",
	},
}

func jarURL(p pin) string {
	name := "embedded-postgres-binaries-" + p.Classifier
	return fmt.Sprintf("%s/%s/%s/%s-%s.jar", mavenBase, name, PostgresVersion, name, PostgresVersion)
}
