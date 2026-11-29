package domain

import "testing"

func TestNormalizeAccountKeyUsesSharedGrammar(t *testing.T) {
	for _, value := range []string{"3000000000", "@EJEMPLO754", "@juan_perez", "ABC_123"} {
		got, err := NormalizeAccountKey(value)
		if err != nil {
			t.Fatalf("NormalizeAccountKey(%q) error = %v", value, err)
		}
		if got == "" {
			t.Fatalf("NormalizeAccountKey(%q) returned empty", value)
		}
	}
	for _, value := range []string{"", "@juan-perez", "@juan.perez", "llave con espacios"} {
		if _, err := NormalizeAccountKey(value); err == nil {
			t.Fatalf("NormalizeAccountKey(%q) succeeded", value)
		}
	}
}
