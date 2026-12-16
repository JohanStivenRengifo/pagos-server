package ui

import (
	"embed"
	"html/template"
	"io"
	"io/fs"
	"time"

	"pagos/internal/domain"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

func FormatCOP(cents int64) string {
	return domain.FormatCOP(cents)
}

func FormatBogota(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	loc, err := time.LoadLocation("America/Bogota")
	if err != nil {
		loc = time.FixedZone("Bogota", -5*60*60)
	}
	return t.In(loc).Format("02/01/2006 15:04")
}

var Templates = template.Must(template.New("").Funcs(template.FuncMap{
	"formatCOP":    FormatCOP,
	"formatBogota": FormatBogota,
}).ParseFS(templateFS, "templates/*.html"))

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
