package ui

import (
	"embed"
	"html/template"
	"io"
	"io/fs"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static/*
var staticFS embed.FS

var Templates = template.Must(template.ParseFS(templateFS, "templates/*.html"))

func StaticFS() fs.FS {
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic(err)
	}
	return sub
}

func Render(w io.Writer, name string, data any) error {
	return Templates.ExecuteTemplate(w, name, data)
}
