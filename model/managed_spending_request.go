package model

import (
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/common"
	"gorm.io/gorm"
)

const (
	ManagedSpendingPending     = "pending"
	ManagedSpendingSettled     = "settled"
	ManagedSpendingRefunded    = "refunded"
	managedWalletReceiptWindow = 7 * 24 * time.Hour
)

var ErrManagedWalletQuota = errors.New("insufficient managed wallet quota")
var ErrManagedTokenQuota = errors.New("insufficient managed token quota")

// A wallet request can reserve an executable quote even when the ordinary
// wallet's trust policy requires no advance payment.
type ManagedSpendingAdmission struct {
	ManagedSpendingTarget
	RequestID          string
	QuoteQuota         int
	PreConsumedQuota   int
	RequestStartedAtUs int64
	PolicyEpoch        string
	ModelName          string
	BillingProduct     string
}

// The immutable billing context and native request ID identify one invocation
// through retries, process restarts and publication to a separate log database.
type ManagedSpendingRequest struct {
	BillingContextRef  string `json:"billing_context_ref" gorm:"type:varchar(36);primaryKey"`
	RequestID          string `json:"request_id" gorm:"type:varchar(64);primaryKey"`
	UserID             int    `json:"user_id" gorm:"not null"`
	TokenID            int    `json:"token_id" gorm:"not null"`
	RequestStartedAtUs int64  `json:"request_started_at_us" gorm:"not null"`
	PolicyEpoch        string `json:"policy_epoch" gorm:"type:varchar(64);not null"`
	ModelName          string `json:"model_name" gorm:"type:varchar(256);not null"`
	BillingProduct     string `json:"billing_product" gorm:"type:varchar(256);not null"`
	Status             string `json:"status" gorm:"type:varchar(16);not null"`
	QuoteQuota         int    `json:"quote_quota" gorm:"type:bigint;not null"`
	PreConsumedQuota   int    `json:"pre_consumed_quota" gorm:"type:bigint;not null"`
	ChargedQuota       int    `json:"charged_quota" gorm:"type:bigint;not null"`
	MeteringRevision   int64  `json:"metering_revision" gorm:"not null"`
	LogPayload         string `json:"-"`
	LogConfirmed       bool   `json:"log_confirmed" gorm:"not null"`
	UpdatedAt          int64  `json:"-" gorm:"not null;index"`
}

func validManagedRequestID(requestID string) bool {
	return requestID != "" && len(requestID) <= 64 && requestID == strings.TrimSpace(requestID) && !strings.ContainsRune(requestID, 0)
}

// Native request IDs start with their UTC issue time and nine nanosecond
// digits. A collected terminal receipt cannot be recreated with a new start
// time supplied by a caller.
func freshManagedRequestID(id string, now time.Time) bool {
	if len(id) < 24 {
		return false
	}
	t, err := time.Parse("20060102150405", id[:14])
	nanos, subErr := strconv.ParseUint(id[14:23], 10, 32)
	if err != nil || subErr != nil {
		return false
	}
	issuedAt := t.Add(time.Duration(nanos))
	return !issuedAt.Before(now.Add(-managedWalletReceiptWindow)) && !issuedAt.After(now)
}

func readManagedWalletRequest(tx *gorm.DB, target ManagedSpendingTarget, id string) (*ManagedSpendingRequest, error) {
	if !target.valid() || !validManagedRequestID(id) {
		return nil, ErrModelExecutionInvalid
	}
	var r ManagedSpendingRequest
	if err := tx.Where("billing_context_ref = ? AND request_id = ? AND user_id = ? AND token_id = ?",
		target.BillingContextRef, id, target.UserID, target.TokenID).Take(&r).Error; err != nil {
		return nil, err
	}
	// Request IDs are opaque and case-sensitive, including on MySQL installations
	// whose default string collation is case-insensitive.
	if r.RequestID != id || r.BillingContextRef != target.BillingContextRef {
		return nil, ErrModelExecutionConflict
	}
	return &r, nil
}

func ReadManagedWalletRequest(target ManagedSpendingTarget, requestID string) (*ManagedSpendingRequest, error) {
	return readManagedWalletRequest(DB, target, requestID)
}

// The existing binding reconciler can retry delayed log delivery on its next
// read. Pending requests require an actual supplier outcome and are left alone.
func (target ManagedSpendingTarget) RecoverSettledLogs() error {
	if !target.valid() {
		return ErrModelExecutionInvalid
	}
	var ids []string
	err := DB.Model(&ManagedSpendingRequest{}).
		Where("billing_context_ref = ? AND user_id = ? AND token_id = ? AND status = ? AND log_confirmed = ?",
			target.BillingContextRef, target.UserID, target.TokenID, ManagedSpendingSettled, false).
		Order("request_id").Limit(32).Pluck("request_id", &ids).Error
	if err != nil {
		return err
	}
	var failure error
	for _, id := range ids {
		failure = errors.Join(failure, RecoverManagedWalletLog(target, id))
	}
	return failure
}

func ListManagedWalletRequests(target ManagedSpendingTarget, afterRequestID string, limit int) ([]ManagedSpendingRequest, error) {
	if !target.valid() || limit < 1 || limit > 100 || afterRequestID != "" && !validManagedRequestID(afterRequestID) {
		return nil, ErrModelExecutionInvalid
	}
	requests := make([]ManagedSpendingRequest, 0)
	query := DB.Omit("log_payload").Where("user_id = ? AND token_id = ? AND billing_context_ref = ?",
		target.UserID, target.TokenID, target.BillingContextRef).
		Where("(status = ? OR (status = ? AND log_confirmed = ?))", ManagedSpendingPending, ManagedSpendingSettled, false)
	if afterRequestID != "" {
		query = query.Where("request_id > ?", afterRequestID)
	}
	err := query.Order("request_id").Limit(limit).Find(&requests).Error
	return requests, err
}

func (a ManagedSpendingAdmission) sameRequest(r *ManagedSpendingRequest) bool {
	return r != nil && r.RequestStartedAtUs == a.RequestStartedAtUs && r.PolicyEpoch == a.PolicyEpoch &&
		r.ModelName == a.ModelName && r.BillingProduct == a.BillingProduct
}

func ReserveManagedWalletRequest(a ManagedSpendingAdmission) (*ManagedSpendingRequest, error) {
	if !a.ManagedSpendingTarget.valid() || !validManagedRequestID(a.RequestID) ||
		a.PreConsumedQuota < 0 || a.QuoteQuota < a.PreConsumedQuota || a.QuoteQuota > common.MaxWalletQuota ||
		a.RequestStartedAtUs <= 0 || a.ModelName == "" || len(a.ModelName) > 256 || len(a.BillingProduct) > 256 || len(a.PolicyEpoch) > 64 {
		return nil, ErrModelExecutionInvalid
	}
	if a.BillingProduct == "" {
		a.BillingProduct = a.ModelName
	}
	return mutateManagedWallet(a.ManagedSpendingTarget, a.RequestID, func(tx *gorm.DB, user *User, token *Token, r *ManagedSpendingRequest) (*ManagedSpendingRequest, error) {
		if r == nil {
			if !freshManagedRequestID(a.RequestID, time.Now()) {
				return nil, ErrModelExecutionInvalid
			}
			r = &ManagedSpendingRequest{BillingContextRef: a.BillingContextRef, RequestID: a.RequestID, UserID: a.UserID, TokenID: a.TokenID,
				Status: ManagedSpendingPending, RequestStartedAtUs: a.RequestStartedAtUs, PolicyEpoch: a.PolicyEpoch, ModelName: a.ModelName, BillingProduct: a.BillingProduct}
		} else {
			if !a.sameRequest(r) {
				return nil, ErrModelExecutionConflict
			}
			if r.Status != ManagedSpendingPending || a.QuoteQuota <= r.QuoteQuota && a.PreConsumedQuota <= r.PreConsumedQuota {
				return r, nil
			}
		}
		if token.DeletedAt.Valid || token.Status != common.TokenStatusEnabled || !token.BillingContextConfirmed ||
			token.ExpiredTime != -1 && token.ExpiredTime < common.GetTimestamp() || user.Status != common.UserStatusEnabled || user.DeletedAt.Valid {
			return nil, ErrModelExecutionConflict
		}
		if err := checkManagedWalletReclaim(a.UserID, user.QuotaReclaimedTotal); err != nil {
			return nil, err
		}
		hold := max(a.QuoteQuota-r.QuoteQuota, 0)
		pay := max(a.PreConsumedQuota-r.PreConsumedQuota, 0)
		if token.SpendingCeiling != nil && (a.QuoteQuota == 0 || hold > 0 && int64(hold) > *token.SpendingCeiling-token.SpendingUsed-token.SpendingInFlight) {
			return nil, ErrManagedSpendingLimit
		}
		if user.Quota < pay || r.MeteringRevision == 0 && user.Quota < a.QuoteQuota {
			return nil, ErrManagedWalletQuota
		}
		if !token.UnlimitedQuota && token.RemainQuota < pay {
			return nil, ErrManagedTokenQuota
		}
		if err := applyManagedWalletCharge(tx, user, token, pay, hold, 0); err != nil {
			return nil, err
		}
		r.QuoteQuota += hold
		r.PreConsumedQuota += pay
		r.MeteringRevision = token.SpendingMeteringRevision + 1
		return r, tx.Save(r).Error
	})
}

func SettleManagedWalletRequest(target ManagedSpendingTarget, requestID string, actualQuota int, finalLog *Log) (*ManagedSpendingRequest, error) {
	if actualQuota < 0 || actualQuota > common.MaxWalletQuota {
		return nil, ErrModelExecutionInvalid
	}
	return finishManagedWallet(target, requestID, ManagedSpendingSettled, actualQuota, finalLog)
}

func RefundManagedWalletRequest(target ManagedSpendingTarget, requestID string) (*ManagedSpendingRequest, error) {
	return finishManagedWallet(target, requestID, ManagedSpendingRefunded, 0, nil)
}

func finishManagedWallet(target ManagedSpendingTarget, id, status string, charged int, finalLog *Log) (*ManagedSpendingRequest, error) {
	return mutateManagedWallet(target, id, func(tx *gorm.DB, user *User, token *Token, r *ManagedSpendingRequest) (*ManagedSpendingRequest, error) {
		if r == nil {
			return nil, gorm.ErrRecordNotFound
		}
		if r.Status != ManagedSpendingPending {
			if r.Status != status || r.ChargedQuota != charged {
				return nil, ErrModelExecutionConflict
			}
			return r, nil
		}
		if status == ManagedSpendingSettled {
			log := Log{}
			if finalLog != nil {
				log = *finalLog
				if log.UserId != 0 && log.UserId != target.UserID || log.TokenId != 0 && log.TokenId != target.TokenID ||
					log.RequestId != "" && log.RequestId != id || log.BillingContextRef != "" && log.BillingContextRef != target.BillingContextRef ||
					log.RequestStartedAtUs != 0 && log.RequestStartedAtUs != r.RequestStartedAtUs || log.Quota != charged {
					return nil, ErrModelExecutionConflict
				}
			}
			log.Id, log.UserId, log.TokenId, log.Quota = 0, r.UserID, r.TokenID, charged
			log.BillingContextRef, log.RequestId, log.Type = r.BillingContextRef, r.RequestID, LogTypeConsume
			log.RequestStartedAtUs, log.RequestStartedAt = r.RequestStartedAtUs, r.RequestStartedAtUs/1_000_000
			log.BillingPolicyEpoch, log.BillingProduct, log.ManagedSpendingMetered = r.PolicyEpoch, r.BillingProduct, true
			if log.CreatedAt == 0 {
				log.CreatedAt = common.GetTimestamp()
			}
			if log.ModelName == "" {
				log.ModelName = r.ModelName
			}
			if log.TokenName == "" {
				log.TokenName = token.Name
			}
			if log.Username == "" {
				log.Username = user.Username
			}
			log.ManagedSubjectRef = token.ManagedSubjectRef
			payload, err := common.Marshal(&log)
			if err != nil {
				return nil, err
			}
			r.LogPayload = string(payload)
		}
		if err := applyManagedWalletCharge(tx, user, token, charged-r.PreConsumedQuota, -r.QuoteQuota, charged); err != nil {
			return nil, err
		}
		r.Status, r.ChargedQuota, r.MeteringRevision = status, charged, token.SpendingMeteringRevision+1
		return r, tx.Save(r).Error
	})
}

// All managed debits, refunds, and projection changes observe the same lock
// order. The request is the commit receipt for both the money and the hold.
func mutateManagedWallet(target ManagedSpendingTarget, id string,
	mutate func(*gorm.DB, *User, *Token, *ManagedSpendingRequest) (*ManagedSpendingRequest, error)) (*ManagedSpendingRequest, error) {
	if !target.valid() || !validManagedRequestID(id) {
		return nil, ErrModelExecutionInvalid
	}
	var result *ManagedSpendingRequest
	var token Token
	err := DB.Transaction(func(tx *gorm.DB) error {
		var user User
		if err := lockForUpdate(tx).Unscoped().Select("id", "username", "status", "deleted_at", "quota", "quota_reclaimed_total").First(&user, target.UserID).Error; err != nil {
			return err
		}
		if err := lockForUpdate(tx).Unscoped().Select("id", "billing_context_ref", "billing_context_confirmed", "key", "name", "status", "deleted_at", "expired_time",
			"managed_subject_ref", "remain_quota", "unlimited_quota", "spending_ceiling", "spending_used", "spending_in_flight", "spending_metering_revision").
			Where("id = ? AND user_id = ? AND billing_context_ref = ?", target.TokenID, target.UserID, target.BillingContextRef).Take(&token).Error; err != nil {
			return err
		}
		if token.BillingContextRef == nil || *token.BillingContextRef != target.BillingContextRef {
			return ErrModelExecutionConflict
		}
		current, err := readManagedWalletRequest(lockForUpdate(tx), target, id)
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		result, err = mutate(tx, &user, &token, current)
		return err
	})
	if err != nil {
		if result == nil {
			return nil, err
		}
		// A driver can lose a successful COMMIT's reply. Only this exact
		// request's persisted decision authorizes treating it as a success.
		observed, readErr := ReadManagedWalletRequest(target, id)
		if readErr != nil || observed.Status != result.Status || observed.MeteringRevision != result.MeteringRevision ||
			observed.QuoteQuota != result.QuoteQuota || observed.PreConsumedQuota != result.PreConsumedQuota || observed.ChargedQuota != result.ChargedQuota {
			return nil, errors.Join(err, readErr)
		}
		result = observed
	}
	invalidateManagedWalletQuotaCache(target.UserID, token.Key)
	return result, nil
}

func applyManagedWalletCharge(tx *gorm.DB, user *User, token *Token, debit, hold, charge int) error {
	if int64(hold) < -token.SpendingInFlight || int64(hold) > common.MaxWalletQuota-token.SpendingInFlight ||
		int64(charge) > common.MaxWalletQuota-token.SpendingUsed || token.SpendingMeteringRevision >= common.MaxWalletQuota ||
		debit < 0 && (user.Quota > common.MaxWalletQuota+debit || token.RemainQuota > common.MaxWalletQuota+debit) ||
		debit > 0 && (user.Quota < -common.MaxWalletQuota+debit || token.RemainQuota < -common.MaxWalletQuota+debit) {
		return ErrWalletQuotaLimitExceeded
	}
	if debit != 0 {
		if err := tx.Unscoped().Model(&User{}).Where("id = ?", user.Id).UpdateColumn("quota", gorm.Expr("quota - ?", debit)).Error; err != nil {
			return err
		}
	}
	return tx.Unscoped().Model(&Token{}).Where("id = ?", token.Id).Updates(map[string]any{
		"remain_quota":               gorm.Expr("remain_quota - ?", debit),
		"used_quota":                 gorm.Expr("used_quota + ?", debit),
		"accessed_time":              common.GetTimestamp(),
		"spending_in_flight":         gorm.Expr("spending_in_flight + ?", hold),
		"spending_used":              gorm.Expr("spending_used + ?", charge),
		"spending_metering_revision": gorm.Expr("spending_metering_revision + 1"),
	}).Error
}
