package domain

import "time"

type DocumentType string

const (
	DocumentTypeNone   DocumentType = ""
	DocumentTypeNIT    DocumentType = "NIT"
	DocumentTypeCedula DocumentType = "CEDULA"
)

func (d DocumentType) Valid() bool {
	return d == DocumentTypeNone || d == DocumentTypeNIT || d == DocumentTypeCedula
}

type BrebKeyType string

const (
	BrebKeyTypeNone    BrebKeyType = ""
	BrebKeyTypeCelular BrebKeyType = "CELULAR"
	BrebKeyTypeCedula  BrebKeyType = "CEDULA"
	BrebKeyTypeCorreo  BrebKeyType = "CORREO"
	BrebKeyTypeAlias   BrebKeyType = "ALIAS"
)

func (k BrebKeyType) Valid() bool {
	switch k {
	case BrebKeyTypeNone, BrebKeyTypeCelular, BrebKeyTypeCedula, BrebKeyTypeCorreo, BrebKeyTypeAlias:
		return true
	default:
		return false
	}
}

type ProviderChoice string

const (
	ProviderChoiceNone    ProviderChoice = ""
	ProviderChoiceGmail   ProviderChoice = "GMAIL"
	ProviderChoiceOutlook ProviderChoice = "OUTLOOK"
	ProviderChoiceOther   ProviderChoice = "OTHER"
)

func (p ProviderChoice) Valid() bool {
	return p == ProviderChoiceNone || p == ProviderChoiceGmail || p == ProviderChoiceOutlook || p == ProviderChoiceOther
}

func (p ProviderChoice) Risky() bool {
	return p == ProviderChoiceOutlook || p == ProviderChoiceOther
}

const InboundRiskDKIMBodyModified = "DKIM_BODY_MODIFIED"

type OnboardingWizard struct {
	TenantID                  string
	CurrentStep               int
	ProviderChoice            ProviderChoice
	ProviderRiskAcknowledged  bool
	TestVerificationStartedAt *time.Time
	CompletedAt               *time.Time
	UpdatedAt                 time.Time
}

func (w OnboardingWizard) Completed() bool { return w.CompletedAt != nil }
