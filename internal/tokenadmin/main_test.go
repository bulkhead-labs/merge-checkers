package tokenadmin_test

import (
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store/storetest"
)

func TestMain(m *testing.M) { pgtest.Main(m, storetest.Options()) }
