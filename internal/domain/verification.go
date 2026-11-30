package domain

import (
	"context"
	"sort"
	"strings"
	"time"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

type VerificationStatus string

const (
	VerificationVerified    VerificationStatus = "VERIFIED"
	VerificationPending     VerificationStatus = "PENDING"
	VerificationNotFound    VerificationStatus = "NOT_FOUND"
	VerificationAlreadyUsed VerificationStatus = "ALREADY_USED"
	VerificationMismatch    VerificationStatus = "MISMATCH"
)

type VerificationMismatchField string

const (
	VerificationMismatchAmount       VerificationMismatchField = "amount_cents"
	VerificationMismatchTransferTime VerificationMismatchField = "transfer_at"
	VerificationMismatchPayerName    VerificationMismatchField = "payer_name"
)

const (
	VerificationReasonReceiptReused   = "RECEIPT_REUSED"
	VerificationReasonMultipleMatches = "MULTIPLE_MATCHES"
	VerificationReasonPartialPayment  = ReviewReasonPartialPayment
	VerificationReasonExcessPayment   = ReviewReasonExcessPayment
)

type ReceiptHashes struct {
	SHA256 [32]byte
	DHash  uint64
}

type VerificationRequest struct {
	PaymentIntentID string
	AmountCents     int64
	PayerName       string
	TransferAt      time.Time
	Receipt         *ReceiptHashes
}

type AuthenticTransfer struct {
	ID          string
	AmountCents int64
	PayerName   string
	OccurredAt  time.Time
	Used        bool
}

type VerificationPolicy struct {
	TransferWindow           time.Duration
	ReceiptDistanceThreshold int
}

type VerificationResult struct {
	ID                string
	PaymentIntentID   string
	Status            VerificationStatus
	MatchedTransferID string
	MismatchFields    []VerificationMismatchField
	ReviewRequired    bool
	Reason            string
	Risk              *RiskAssessment
	Suggestion        *ReconciliationSuggestion
	CreatedAt         time.Time
}

type VerificationRepository interface {
	CreateVerification(ctx context.Context, tenantID string, request VerificationRequest, policy VerificationPolicy) (VerificationResult, error)
}

func NormalizePayerName(value string) string {
	value = norm.NFKD.String(value)
	value = strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Mn, r) {
			return -1
		}
		return r
	}, value)
	words := strings.FieldsFunc(strings.ToUpper(value), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsNumber(r)
	})
	sort.Strings(words)
	return strings.Join(words, " ")
}

func PayerNamesCompatible(left, right string) bool {
	left = NormalizePayerName(left)
	right = NormalizePayerName(right)
	return left != "" && left == right
}

func EvaluateVerification(request VerificationRequest, intent PaymentIntent, transfers []AuthenticTransfer, policy VerificationPolicy, now time.Time) VerificationResult {
	result := VerificationResult{
		PaymentIntentID: request.PaymentIntentID,
		Status:          VerificationNotFound,
		MismatchFields:  []VerificationMismatchField{},
	}
	if request.AmountCents != intent.ExpectedAmountCents {
		result.Status = VerificationMismatch
		result.MismatchFields = append(result.MismatchFields, VerificationMismatchAmount)
		return result
	}
	if intent.Status == "PAID" || intent.Status == "LATE_MATCHED" {
		result.Status = VerificationAlreadyUsed
		return result
	}
	if intent.Status != "PENDING" {
		return result
	}

	var compatible []AuthenticTransfer
	exactAmount := 0
	bestFields := []VerificationMismatchField{VerificationMismatchAmount, VerificationMismatchTransferTime, VerificationMismatchPayerName}
	bestCount := len(bestFields) + 1
	for _, transfer := range transfers {
		if transfer.AmountCents != request.AmountCents {
			continue
		}
		exactAmount++
		fields := transferMismatchFields(request, transfer, intent, policy.TransferWindow)
		if len(fields) == 0 {
			compatible = append(compatible, transfer)
			continue
		}
		if len(fields) < bestCount {
			bestCount = len(fields)
			bestFields = fields
		}
	}

	if len(compatible) == 0 {
		if exactAmount == 0 {
			if !now.After(request.TransferAt.Add(policy.TransferWindow)) && !now.After(intent.GraceUntil) {
				result.Status = VerificationPending
			}
			return result
		}
		result.Status = VerificationMismatch
		result.MismatchFields = bestFields
		return result
	}

	unused := 0
	for _, transfer := range compatible {
		if !transfer.Used {
			unused++
		}
	}
	if unused == 0 {
		result.Status = VerificationAlreadyUsed
		result.MatchedTransferID = compatible[0].ID
		return result
	}
	if unused > 1 {
		result.Status = VerificationPending
		result.ReviewRequired = true
		result.Reason = VerificationReasonMultipleMatches
		return result
	}
	for _, transfer := range compatible {
		if !transfer.Used {
			result.Status = VerificationVerified
			result.MatchedTransferID = transfer.ID
			return result
		}
	}
	return result
}

func transferMismatchFields(request VerificationRequest, transfer AuthenticTransfer, intent PaymentIntent, window time.Duration) []VerificationMismatchField {
	fields := make([]VerificationMismatchField, 0, 2)
	delta := transfer.OccurredAt.Sub(request.TransferAt)
	if delta > window || delta < -window || transfer.OccurredAt.Before(intent.CreatedAt.Truncate(time.Second)) || transfer.OccurredAt.After(intent.GraceUntil) {
		fields = append(fields, VerificationMismatchTransferTime)
	}
	if !PayerNamesCompatible(request.PayerName, transfer.PayerName) {
		fields = append(fields, VerificationMismatchPayerName)
	}
	return fields
}
