package mail

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"strings"

	xhtml "golang.org/x/net/html"
	"golang.org/x/text/encoding/ianaindex"
	"golang.org/x/text/transform"
)

func NormalizeBody(msg *mail.Message) ([]byte, error) {
	text, err := extractBodyText(msg.Header, msg.Body)
	if err != nil {
		return nil, err
	}
	normalized := strings.Join(strings.Fields(text), " ")
	if normalized == "" {
		return nil, errors.New("message body is empty")
	}
	return []byte(normalized), nil
}

func extractBodyText(header mail.Header, body io.Reader) (string, error) {
	contentType, params, err := mime.ParseMediaType(header.Get("Content-Type"))
	if err != nil {
		contentType = "text/plain"
		params = nil
	}
	raw, err := readBodyBytes(body, header.Get("Content-Transfer-Encoding"))
	if err != nil {
		return "", err
	}

	switch {
	case strings.HasPrefix(contentType, "multipart/"):
		boundary := params["boundary"]
		if boundary == "" {
			return "", errors.New("multipart body has no boundary")
		}
		reader := multipart.NewReader(bytes.NewReader(raw), boundary)
		var plain, htmlText string
		for {
			part, err := reader.NextPart()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return "", fmt.Errorf("read multipart body: %w", err)
			}
			partType, _, _ := mime.ParseMediaType(part.Header.Get("Content-Type"))
			if partType != "text/plain" && partType != "text/html" {
				continue
			}
			text, err := extractBodyText(mail.Header(part.Header), part)
			if err != nil {
				continue
			}
			if partType == "text/plain" && plain == "" {
				plain = text
			}
			if partType == "text/html" && htmlText == "" {
				htmlText = text
			}
		}
		if plain != "" {
			return plain, nil
		}
		if htmlText != "" {
			return htmlText, nil
		}
		return "", errors.New("multipart body has no text part")
	case contentType == "text/plain":
		return decodeCharset(raw, params["charset"])
	case contentType == "text/html":
		decoded, err := decodeCharset(raw, params["charset"])
		if err != nil {
			return "", err
		}
		return htmlToText(decoded)
	default:
		return "", fmt.Errorf("unsupported content type %q", contentType)
	}
}

func readBodyBytes(r io.Reader, transferEncoding string) ([]byte, error) {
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

func decodeCharset(raw []byte, charset string) (string, error) {
	if charset == "" || strings.EqualFold(charset, "utf-8") || strings.EqualFold(charset, "us-ascii") {
		return string(raw), nil
	}
	encoding, err := ianaindex.MIME.Encoding(charset)
	if err != nil || encoding == nil {
		return "", fmt.Errorf("unsupported charset %q", charset)
	}
	decoded, err := io.ReadAll(io.LimitReader(transform.NewReader(bytes.NewReader(raw), encoding.NewDecoder()), maxOriginalBytes+1))
	if err != nil {
		return "", fmt.Errorf("decode charset %q: %w", charset, err)
	}
	if len(decoded) > maxOriginalBytes {
		return "", errOriginalTooLarge
	}
	return string(decoded), nil
}

func htmlToText(input string) (string, error) {
	doc, err := xhtml.Parse(strings.NewReader(input))
	if err != nil {
		return "", fmt.Errorf("parse HTML: %w", err)
	}
	var out strings.Builder
	var walk func(*xhtml.Node)
	walk = func(node *xhtml.Node) {
		if node.Type == xhtml.ElementNode {
			switch node.Data {
			case "script", "style", "head":
				return
			case "br":
				out.WriteByte(' ')
				return
			}
		}
		if node.Type == xhtml.TextNode {
			out.WriteString(node.Data)
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
		if node.Type == xhtml.ElementNode {
			switch node.Data {
			case "p", "div", "li", "tr", "td", "th":
				out.WriteByte(' ')
			}
		}
	}
	walk(doc)
	return out.String(), nil
}
