package ui

import (
	"embed"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"strconv"
	"strings"
	"time"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

func FormatCOP(cents int64) string {
	sign := ""
	if cents < 0 {
		sign = "-"
		cents = -cents
	}
	pesos := cents / 100
	rem := cents % 100
	pStr := strconv.FormatInt(pesos, 10)
	var parts []string
	for len(pStr) > 3 {
		parts = append([]string{pStr[len(pStr)-3:]}, parts...)
		pStr = pStr[:len(pStr)-3]
	}
	parts = append([]string{pStr}, parts...)
	formatted := sign + "$" + strings.Join(parts, ".")
	if rem != 0 {
		formatted += fmt.Sprintf(",%02d", rem)
	}
	return formatted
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
