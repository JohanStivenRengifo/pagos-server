package httpapi

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"html/template"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"pagos/internal/domain"
	"pagos/internal/ui"
)

type intentRowView struct {
	domain.PaymentIntent
	State           domain.IntentState
	StateLabel      string
	TransferAtLabel string
	ExpiresLabel    string
}

type intentFilterView struct {
	State  domain.IntentState
	Label  string
	URL    string
	Active bool
}

type reviewItemView struct {
	domain.InboundMessage
	AmountLabel       string
	DateLabel         string
	ReasonLabel       string
	StatusLabel       string
	SuggestedIntentID string
	SuggestionLabel   string
	Rules             []riskRuleView
}

type riskRuleView struct {
	RuleID      domain.RiskRuleID
	Weight      int
	Explanation string
}

type reviewIntentView struct {
	domain.PaymentIntent
	AmountLabel string
	ReasonLabel string
	Rules       []riskRuleView
}

type verificationView struct {
	Label          string
	Recommendation string
	Detail         string
	Tone           string
}

func buildIntentRows(intents []domain.PaymentIntent, now time.Time) []intentRowView {
	rows := make([]intentRowView, 0, len(intents))
	for _, intent := range intents {
		state := domain.PaymentIntentState(intent, now)
		row := intentRowView{
			PaymentIntent: intent,
			State:         state,
			StateLabel:    state.Label(),
			ExpiresLabel:  ui.FormatBogota(intent.ExpiresAt),
		}
		if intent.TransferAt != nil {
			row.TransferAtLabel = ui.FormatBogota(*intent.TransferAt)
		}
		rows = append(rows, row)
	}
	return rows
}

func buildIntentFilters(active domain.IntentState) []intentFilterView {
	filters := []intentFilterView{{Label: "Todos", URL: "/intents", Active: active == ""}}
	for _, state := range domain.IntentStates {
		filters = append(filters, intentFilterView{
			State: state, Label: state.Label(),
			URL:    "/intents?estado=" + string(state),
			Active: state == active,
		})
	}
	return filters
}

func parseIntentState(raw string) domain.IntentState {
	state := domain.IntentState(strings.TrimSpace(raw))
	if !state.Valid() {
		return ""
	}
	return state
}

// newIntentIdempotencyKey is rendered into the form so a double submit or a
// page refresh replays the same cobro instead of creating a second one.
func newIntentIdempotencyKey() string {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return fmt.Sprintf("ui-%d", time.Now().UnixNano())
	}
	return "ui-" + hex.EncodeToString(random[:])
}

// absoluteURL builds the shareable link from the current request.
func absoluteURL(r *http.Request, path string) string {
	scheme := "https"
	host := r.Host
	if host == "" {
		host = r.URL.Host
	}
	if strings.HasPrefix(host, "localhost") || strings.HasPrefix(host, "127.0.0.1") || strings.HasPrefix(host, "[::1]") {
		scheme = "http"
	}
	return scheme + "://" + host + path
}

func buildShareText(intent domain.PaymentIntent, bankKey, publicURL string) string {
	subject := "este cobro"
	if concept := strings.TrimSpace(intent.Concept); concept != "" {
		subject = "el cobro de " + concept
	}
	greeting := "Hola"
	if name := strings.TrimSpace(intent.CustomerName); name != "" {
		greeting += " " + name
	}
	keyPart := ""
	if bankKey != "" {
		keyPart = " a la llave Bre-B " + bankKey
	}
	return fmt.Sprintf("%s, te paso %s por %s. Transfiere exactamente ese monto%s. Puedes verlo aquí: %s. No envíes pantallazo, el pago se confirma solo.",
		greeting, subject, ui.FormatCOP(intent.ExpectedAmountCents), keyPart, publicURL)
}

func publicStatusLabel(status string) string {
	switch status {
	case "paid":
		return "¡Pago confirmado!"
	case "expired":
		return "Este cobro venció; pide uno nuevo al negocio"
	case "verifying":
		return "Si ya transferiste, estamos verificando; no vuelvas a pagar"
	default:
		return "Esperando tu pago"
	}
}

func verificationViewFor(result domain.VerificationResult) verificationView {
	view := verificationView{Tone: "warn"}
	switch result.Status {
	case domain.VerificationVerified:
		view.Label = "VERIFICADO"
		view.Recommendation = "Entrega el producto."
		view.Tone = "ok"
	case domain.VerificationPending:
		view.Label = "AÚN NO LLEGA"
		view.Recommendation = "Pide al cliente esperar unos minutos y revisa de nuevo. No entregues todavía."
	case domain.VerificationNotFound:
		view.Label = "NO EXISTE"
		view.Recommendation = "No entregues el producto. No hay una transferencia auténtica por ese monto."
		view.Tone = "danger"
	case domain.VerificationAlreadyUsed:
		view.Label = "YA USADO"
		view.Recommendation = "No entregues el producto. Ese pago ya se usó en otro cobro."
		view.Tone = "danger"
	case domain.VerificationMismatch:
		fields := make([]string, 0, len(result.MismatchFields))
		for _, field := range result.MismatchFields {
			fields = append(fields, mismatchFieldLabel(field))
		}
		if len(fields) == 0 {
			fields = []string{"datos"}
		}
		view.Label = "NO COINCIDE: " + strings.Join(fields, ", ")
		view.Recommendation = "Pide al cliente revisar ese dato. No entregues el producto."
		view.Tone = "danger"
	default:
		view.Label = "SIN RESULTADO"
		view.Recommendation = "No entregues el producto hasta confirmar el pago."
		view.Tone = "danger"
	}
	if result.ReviewRequired || (result.Risk != nil && result.Risk.ReviewRequired) {
		// A VERIFIED match with a pending review is not permission to deliver:
		// never leave a green "Entrega el producto" next to a review warning.
		if view.Tone != "danger" {
			view.Tone = "warn"
		}
		view.Recommendation = "No entregues el producto hasta que un administrador revise."
		view.Detail = "Requiere revisión de un administrador antes de entregar."
		return view
	}
	if result.Reason != "" {
		view.Detail = reviewReasonLabel(result.Reason)
	}
	return view
}

func mismatchFieldLabel(field domain.VerificationMismatchField) string {
	switch field {
	case domain.VerificationMismatchAmount:
		return "monto"
	case domain.VerificationMismatchTransferTime:
		return "hora"
	case domain.VerificationMismatchPayerName:
		return "nombre"
	default:
		return string(field)
	}
}

func reviewReasonLabel(reason string) string {
	switch reason {
	case domain.ReviewReasonPartialPayment:
		return "El monto recibido es menor al del cobro."
	case domain.ReviewReasonExcessPayment:
		return "El monto recibido es mayor al del cobro."
	case "RISK_THRESHOLD":
		return "Las reglas de riesgo piden revisión."
	case "RECEIPT_REUSED":
		return "El comprobante ya se usó en otro cobro."
	case "MULTIPLE_MATCHES":
		return "Hay varias transferencias que podrían ser el pago."
	case "manually reconciled":
		return "Conciliado manualmente."
	default:
		return reason
	}
}

// uuidInText finds an intent id embedded in store-generated suggestion text.
var uuidInText = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}`)

// suggestedIntentID extracts the intent id the store embedded in the review
// suggestion text, so the form can prefill it.
func suggestedIntentID(suggestion string) string {
	return uuidInText.FindString(suggestion)
}

// parseTransferAt accepts an RFC3339 timestamp or the browser's
// datetime-local value, interpreted in America/Bogota.
func parseTransferAt(raw string) time.Time {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}
	}
	if parsed, err := time.Parse(time.RFC3339, raw); err == nil {
		return parsed
	}
	loc, err := time.LoadLocation("America/Bogota")
	if err != nil {
		loc = time.FixedZone("Bogota", -5*60*60)
	}
	for _, layout := range []string{"2006-01-02T15:04", "2006-01-02T15:04:05", "2006-01-02 15:04"} {
		if parsed, err := time.ParseInLocation(layout, raw, loc); err == nil {
			return parsed
		}
	}
	return time.Time{}
}

// logoDataURI inlines the stored, already re-encoded logo. The tenant's logo
// is served by the app itself, never from a third party.
func logoDataURI(branding domain.TenantBranding) template.URL {
	if len(branding.LogoData) == 0 || branding.LogoContentType == "" {
		return ""
	}
	return template.URL("data:" + branding.LogoContentType + ";base64," + base64.StdEncoding.EncodeToString(branding.LogoData))
}

func inboundStatusLabel(status string) string {
	switch status {
	case "REVIEW":
		return "En revisión"
	case "UNMATCHED":
		return "Sin conciliar"
	default:
		return status
	}
}

func riskRuleViewFor(rule domain.TriggeredRiskRule) riskRuleView {
	return riskRuleView{RuleID: rule.RuleID, Weight: rule.Weight, Explanation: riskRuleExplanationES(rule.RuleID)}
}

func riskRuleExplanationES(ruleID domain.RiskRuleID) string {
	switch ruleID {
	case domain.RiskRuleAmountMismatch:
		return "El monto de la transferencia no coincide con el del cobro."
	case domain.RiskRulePayerMismatch:
		return "Quien pagó no coincide con el nombre declarado."
	case domain.RiskRuleRepeatedNotFound:
		return "Se repitieron intentos sin encontrar el pago."
	case domain.RiskRuleAnomalousVelocity:
		return "Demasiadas verificaciones en poco tiempo."
	case domain.RiskRuleSelfTransfer:
		return "La transferencia parece venir del mismo negocio o de alguien del equipo."
	case domain.RiskRuleReceiptReused:
		return "El comprobante ya se usó en otro cobro."
	default:
		return "Regla de riesgo activada."
	}
}

// parseMoneyToCents accepts what a person reads on a receipt: "$50.037",
// "500,37" or "500.37". Colombian notation uses dots for thousands and comma
// for cents; a single dot with two decimals is also treated as cents.
func parseMoneyToCents(raw string) (int64, bool) {
	raw = strings.TrimSpace(raw)
	raw = strings.NewReplacer("$", "", " ", "", "\u00a0", "", "\u202f", "").Replace(raw)
	if raw == "" {
		return 0, false
	}
	for _, r := range raw {
		if (r < '0' || r > '9') && r != '.' && r != ',' {
			return 0, false
		}
	}
	normalized := raw
	if strings.Contains(raw, ",") {
		normalized = strings.ReplaceAll(raw, ".", "")
		normalized = strings.Replace(normalized, ",", ".", 1)
	} else if dot := strings.LastIndex(raw, "."); dot >= 0 {
		if len(raw)-dot-1 == 2 {
			// one decimal dot, e.g. 500.37
		} else {
			normalized = strings.ReplaceAll(raw, ".", "")
		}
	}
	value, err := strconv.ParseFloat(normalized, 64)
	if err != nil || value < 0 {
		return 0, false
	}
	return int64(value*100 + 0.5), true
}
