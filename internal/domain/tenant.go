package domain

import "time"

type MailSenderPolicy struct {
	FromDomain string `json:"from_domain"`
	DKIMDomain string `json:"dkim_domain"`
}

type TenantAccount struct {
	ID       string
	TenantID string
	Bank     string
	Last4    string
	Key      string
}

type Tenant struct {
	ID              string
	RegisteredEmail string
	AccountSuffix   string
	IntentTTL       time.Duration
	GraceWindow     time.Duration
	EmailProvider   string
	MailPolicies    []MailSenderPolicy
	Accounts        []TenantAccount
}

type NewTenant struct {
	RegisteredEmail    string
	AccountSuffix      string
	AccountKey         string
	InboundDomain      string
	IntentTTLSeconds   int64
	GraceWindowSeconds *int64
	EmailProvider      string
	MailPolicies       []MailSenderPolicy
}

type CreatedTenant struct {
	Tenant
	InboundAddress string
	APIKey         string
}
