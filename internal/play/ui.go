package play

import (
	"errors"
	"io/fs"
)

// CheckUI verifies that the embedded UI contains index.html. A clean checkout
// embeds only the placeholder, so mc play fails fast with the build hint.
func CheckUI(fsys fs.FS) error {
	if fsys == nil {
		return errors.New("UI is not built; run make play (or make build)")
	}
	f, err := fsys.Open("index.html")
	if err != nil {
		return errors.New("UI is not built; run make play (or make build)")
	}
	_ = f.Close()
	return nil
}
