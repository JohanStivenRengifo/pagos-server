package httpapi

import (
	"bytes"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"testing"
)

func TestSanitizeLogoReencodesToPNG(t *testing.T) {
	src := image.NewRGBA(image.Rect(0, 0, 8, 8))
	src.Set(1, 1, color.RGBA{R: 255, A: 255})
	var raw bytes.Buffer
	if err := jpeg.Encode(&raw, src, nil); err != nil {
		t.Fatal(err)
	}
	contentType, clean, err := sanitizeLogo(raw.Bytes())
	if err != nil {
		t.Fatalf("sanitizeLogo() error = %v", err)
	}
	if contentType != "image/png" {
		t.Fatalf("content type = %q, want image/png", contentType)
	}
	img, format, err := image.Decode(bytes.NewReader(clean))
	if err != nil || format != "png" {
		t.Fatalf("re-encoded logo decode = %q, %v; want png", format, err)
	}
	if img.Bounds().Dx() != 8 || img.Bounds().Dy() != 8 {
		t.Fatalf("re-encoded dimensions = %v", img.Bounds())
	}
}

func TestSanitizeLogoRejectsInvalidAndOversized(t *testing.T) {
	if _, _, err := sanitizeLogo([]byte("not an image")); err == nil {
		t.Fatal("sanitizeLogo accepted non-image bytes")
	}
	wide := image.NewRGBA(image.Rect(0, 0, 2049, 1))
	var oversized bytes.Buffer
	if err := png.Encode(&oversized, wide); err != nil {
		t.Fatal(err)
	}
	if _, _, err := sanitizeLogo(oversized.Bytes()); err == nil {
		t.Fatal("sanitizeLogo accepted an image wider than 2048")
	}
	valid := image.NewRGBA(image.Rect(0, 0, 4, 4))
	var truncated bytes.Buffer
	if err := png.Encode(&truncated, valid); err != nil {
		t.Fatal(err)
	}
	if _, _, err := sanitizeLogo(truncated.Bytes()[:12]); err == nil {
		t.Fatal("sanitizeLogo accepted a truncated image")
	}
}
