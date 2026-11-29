package mail

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"strings"
)

const (
	maxOriginalBytes   = 1 << 20
	maxNestedOriginals = 3
	forwardedDelimiter = "---------- Forwarded message ---------"
)

var errOriginalTooLarge = errors.New("embedded original exceeds 1 MiB")

func ExtractOriginals(raw []byte) ([][]byte, error) {
	originals := [][]byte{raw}
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return originals, nil
	}
	collectOriginals(msg.Header, msg.Body, &originals)
	return originals, nil
}

func collectOriginals(header mail.Header, body io.Reader, originals *[][]byte) {
	if len(*originals) > maxNestedOriginals {
		return
	}
	contentType, params, err := mime.ParseMediaType(header.Get("Content-Type"))
	if err != nil {
		contentType = "text/plain"
	}
	switch {
	case contentType == "message/rfc822":
		raw, err := readOriginal(body, header.Get("Content-Transfer-Encoding"))
		if err == nil && len(*originals) <= maxNestedOriginals {
			*originals = append(*originals, raw)
		}
	case strings.HasPrefix(contentType, "multipart/"):
		boundary := params["boundary"]
		if boundary == "" {
			return
		}
		reader := multipart.NewReader(body, boundary)
		for {
			part, err := reader.NextPart()
			if errors.Is(err, io.EOF) {
				return
			}
			if err != nil {
				return
			}
			collectOriginals(mail.Header(part.Header), part, originals)
		}
	case contentType == "text/plain":
		text, err := readOriginal(body, header.Get("Content-Transfer-Encoding"))
		if err != nil {
			return
		}
		idx := bytes.Index(text, []byte(forwardedDelimiter))
		if idx < 0 {
			return
		}
		candidate := bytes.TrimLeft(text[idx+len(forwardedDelimiter):], "\r\n")
		if len(candidate) > 0 && len(candidate) <= maxOriginalBytes && len(*originals) <= maxNestedOriginals {
			*originals = append(*originals, candidate)
		}
	}
}

func readOriginal(r io.Reader, transferEncoding string) ([]byte, error) {
	var reader io.Reader = r
	switch strings.ToLower(strings.TrimSpace(transferEncoding)) {
	case "base64":
		reader = base64.NewDecoder(base64.StdEncoding, r)
	case "quoted-printable":
		reader = quotedprintable.NewReader(r)
	}
	raw, err := io.ReadAll(io.LimitReader(reader, maxOriginalBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxOriginalBytes {
		return nil, errOriginalTooLarge
	}
	return raw, nil
}
