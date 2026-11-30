package receipt

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"image"
	"image/color"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"math/bits"

	"pagos/internal/domain"
)

const (
	maxReceiptDimension = 4096
	maxReceiptPixels    = 16 << 20
)

func HashReceipt(encoded []byte) (domain.ReceiptHashes, error) {
	if len(encoded) == 0 {
		return domain.ReceiptHashes{}, fmt.Errorf("receipt image is empty")
	}
	config, format, err := image.DecodeConfig(bytes.NewReader(encoded))
	if err != nil {
		return domain.ReceiptHashes{}, fmt.Errorf("decode receipt image: %w", err)
	}
	if format == "" || config.Width < 1 || config.Height < 1 || config.Width > maxReceiptDimension || config.Height > maxReceiptDimension ||
		int64(config.Width)*int64(config.Height) > maxReceiptPixels {
		return domain.ReceiptHashes{}, fmt.Errorf("receipt image dimensions are not supported")
	}
	img, _, err := image.Decode(bytes.NewReader(encoded))
	if err != nil {
		return domain.ReceiptHashes{}, fmt.Errorf("decode receipt image: %w", err)
	}
	bounds := img.Bounds()
	if bounds.Dx() != config.Width || bounds.Dy() != config.Height {
		return domain.ReceiptHashes{}, fmt.Errorf("receipt image bounds changed while decoding")
	}

	hashes := domain.ReceiptHashes{SHA256: sha256.Sum256(encoded)}
	for y := 0; y < 8; y++ {
		for x := 0; x < 8; x++ {
			left := luminance(img.At((x*bounds.Dx())/9, (y*bounds.Dy())/8))
			right := luminance(img.At(((x+1)*bounds.Dx())/9, (y*bounds.Dy())/8))
			if left > right {
				hashes.DHash |= 1 << uint(y*8+x)
			}
		}
	}
	return hashes, nil
}

func DHammingDistance(left, right uint64) int {
	return bits.OnesCount64(left ^ right)
}

func luminance(pixel color.Color) uint16 {
	red, green, blue, _ := pixel.RGBA()
	return uint16((299*red + 587*green + 114*blue) / 1000)
}
