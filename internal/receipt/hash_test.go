package receipt

import (
	"bytes"
	"crypto/sha256"
	"image"
	"image/color"
	"image/png"
	"math"
	"testing"
)

func TestHashReceiptStoresExactSHA256AndKnownDHash(t *testing.T) {
	encoded := verificationPNG(t, false)
	got, err := HashReceipt(encoded)
	if err != nil {
		t.Fatalf("HashReceipt() error = %v", err)
	}
	wantSHA := sha256.Sum256(encoded)
	if got.SHA256 != wantSHA {
		t.Fatalf("SHA256 = %x, want %x", got.SHA256, wantSHA)
	}
	if got.DHash != 0 {
		t.Fatalf("DHash = %064b, want all zero bits", got.DHash)
	}

	encoded = verificationPNG(t, true)
	got, err = HashReceipt(encoded)
	if err != nil {
		t.Fatalf("HashReceipt() descending error = %v", err)
	}
	if got.DHash != math.MaxUint64 {
		t.Fatalf("DHash = %064b, want all one bits", got.DHash)
	}
}

func TestLuminanceUsesFullColorRangeWithoutOverflow(t *testing.T) {
	for _, tc := range []struct {
		name  string
		pixel color.Color
		want  uint16
	}{
		{"red", color.RGBA64{R: 0xffff, A: 0xffff}, 19594},
		{"green", color.RGBA64{G: 0xffff, A: 0xffff}, 38469},
		{"blue", color.RGBA64{B: 0xffff, A: 0xffff}, 7470},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := luminance(tc.pixel); got != tc.want {
				t.Fatalf("luminance() = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestDHammingDistanceCountsBits(t *testing.T) {
	if got := DHammingDistance(0, math.MaxUint64); got != 64 {
		t.Fatalf("DHammingDistance() = %d, want 64", got)
	}
	if got := DHammingDistance(0b10101, 0b11111); got != 2 {
		t.Fatalf("DHammingDistance() = %d, want 2", got)
	}
}

func TestHashReceiptRejectsInvalidAndOversizedImages(t *testing.T) {
	if _, err := HashReceipt([]byte("not an image")); err == nil {
		t.Fatal("HashReceipt() accepted invalid image bytes")
	}

	tooWide := image.NewGray(image.Rect(0, 0, maxReceiptDimension+1, 1))
	var encoded bytes.Buffer
	if err := png.Encode(&encoded, tooWide); err != nil {
		t.Fatal(err)
	}
	if _, err := HashReceipt(encoded.Bytes()); err == nil {
		t.Fatal("HashReceipt() accepted an image above the dimension limit")
	}
}

func verificationPNG(t *testing.T, descending bool) []byte {
	t.Helper()
	img := image.NewGray(image.Rect(0, 0, 9, 8))
	for y := 0; y < 8; y++ {
		for x := 0; x < 9; x++ {
			value := x * 32
			if descending {
				value = 256 - x*32
			}
			if value > 255 {
				value = 255
			}
			img.SetGray(x, y, color.Gray{Y: uint8(value)})
		}
	}
	var encoded bytes.Buffer
	if err := png.Encode(&encoded, img); err != nil {
		t.Fatal(err)
	}
	return encoded.Bytes()
}
