package store

import (
	"testing"

	"pagos/internal/domain"
)

func TestNormalizeBrebKeyByType(t *testing.T) {
	cases := []struct {
		name    string
		keyType domain.BrebKeyType
		input   string
		want    string
		wantErr bool
	}{
		{name: "celular valid", keyType: domain.BrebKeyTypeCelular, input: "3001234567", want: "3001234567"},
		{name: "celular wrong prefix", keyType: domain.BrebKeyTypeCelular, input: "2001234567", wantErr: true},
		{name: "celular short", keyType: domain.BrebKeyTypeCelular, input: "300123456", wantErr: true},
		{name: "cedula valid", keyType: domain.BrebKeyTypeCedula, input: "12345678", want: "12345678"},
		{name: "cedula letters", keyType: domain.BrebKeyTypeCedula, input: "1234abc", wantErr: true},
		{name: "correo canonicalized", keyType: domain.BrebKeyTypeCorreo, input: "User@Example.COM", want: "user@example.com"},
		{name: "correo invalid", keyType: domain.BrebKeyTypeCorreo, input: "sin-arroba", wantErr: true},
		{name: "alias gets at", keyType: domain.BrebKeyTypeAlias, input: "Mi_Alias", want: "@mi_alias"},
		{name: "alias keeps at", keyType: domain.BrebKeyTypeAlias, input: "@mi_alias", want: "@mi_alias"},
		{name: "alias invalid chars", keyType: domain.BrebKeyTypeAlias, input: "@mi-alias", wantErr: true},
		{name: "unknown type", keyType: domain.BrebKeyType("OTRO"), input: "3001234567", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := normalizeBrebKey(tc.keyType, tc.input)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("normalizeBrebKey(%s, %q) = %q, want error", tc.keyType, tc.input, got)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("normalizeBrebKey(%s, %q) = %q, %v; want %q", tc.keyType, tc.input, got, err, tc.want)
			}
		})
	}
}

func TestValidDocumentNumberByType(t *testing.T) {
	cases := []struct {
		name    string
		docType domain.DocumentType
		input   string
		want    bool
	}{
		{name: "nit plain", docType: domain.DocumentTypeNIT, input: "900123456", want: true},
		{name: "nit with check digit", docType: domain.DocumentTypeNIT, input: "900123456-1", want: true},
		{name: "nit too short", docType: domain.DocumentTypeNIT, input: "90012", want: false},
		{name: "nit letters", docType: domain.DocumentTypeNIT, input: "90012345A", want: false},
		{name: "cedula valid", docType: domain.DocumentTypeCedula, input: "12345678", want: true},
		{name: "cedula too short", docType: domain.DocumentTypeCedula, input: "1234", want: false},
		{name: "cedula letters", docType: domain.DocumentTypeCedula, input: "1234567A", want: false},
		{name: "none type", docType: domain.DocumentTypeNone, input: "12345678", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := validDocumentNumber(tc.docType, tc.input); got != tc.want {
				t.Fatalf("validDocumentNumber(%s, %q) = %v, want %v", tc.docType, tc.input, got, tc.want)
			}
		})
	}
}
