package embed

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var rawFS embed.FS

func DistFS() (fs.FS, error) {
	return fs.Sub(rawFS, "dist")
}
