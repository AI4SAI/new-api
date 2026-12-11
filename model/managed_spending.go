package model

import (
	"errors"

	"github.com/QuantumNous/new-api/common"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

var ErrManagedSpendingLimit = errors.New("managed token spending limit reached")

// The billing context is the immutable incarnation of the token. A managed
// token remains addressable while registration is pending or after retirement.
type ManagedSpendingTarget struct {
	UserID            int    `json:"user_id"`
	TokenID           int    `json:"token_id"`
	BillingContextRef string `json:"billing_context_ref"`
}

type ManagedSpendingProjection struct {
	ManagedSpendingTarget
	Revision      int64  `json:"revision"`
	CeilingQuota  *int64 `json:"ceiling_quota"`
	UsedQuota     int64  `json:"used_quota"`
	InFlightQuota int64  `json:"in_flight_quota"`
	TokenStatus   int    `json:"token_status"`
	retired       bool
}

func (target ManagedSpendingTarget) read(tx *gorm.DB) (*ManagedSpendingProjection, error) {
	ref, err := uuid.Parse(target.BillingContextRef)
	if err != nil || ref.String() != target.BillingContextRef || target.UserID <= 0 || target.TokenID <= 0 {
		return nil, ErrModelExecutionInvalid
	}
	var token Token
	if err := tx.Unscoped().Select("billing_context_ref", "status", "deleted_at", "spending_revision", "spending_ceiling", "spending_used", "spending_in_flight").
		Where("id = ? AND user_id = ? AND billing_context_ref = ?", target.TokenID, target.UserID, target.BillingContextRef).
		Take(&token).Error; err != nil {
		return nil, err
	}
	if token.BillingContextRef == nil || *token.BillingContextRef != target.BillingContextRef {
		return nil, ErrModelExecutionConflict
	}
	// Legacy soft-deleted credentials cannot execute. Keep their immutable
	// projection available to account for requests accepted before deletion.
	if token.DeletedAt.Valid {
		token.Status = common.TokenStatusDisabled
	}
	return &ManagedSpendingProjection{ManagedSpendingTarget: target, Revision: token.SpendingRevision, CeilingQuota: token.SpendingCeiling,
		UsedQuota: token.SpendingUsed, InFlightQuota: token.SpendingInFlight, TokenStatus: token.Status, retired: token.DeletedAt.Valid}, nil
}

func (target ManagedSpendingTarget) Read() (*ManagedSpendingProjection, error) {
	return target.read(DB)
}

// Applying a newer ceiling changes neither explicit token status nor incurred
// charges and holds. Same-revision retries only read the current receipt.
func (target ManagedSpendingTarget) Apply(expected, revision int64, ceiling *int64) (*ManagedSpendingProjection, error) {
	if expected < 0 || revision <= 0 || revision > common.MaxWalletQuota || revision != expected+1 ||
		ceiling != nil && (*ceiling < 0 || *ceiling > common.MaxWalletQuota) {
		return nil, ErrModelExecutionInvalid
	}
	var projection *ManagedSpendingProjection
	err := DB.Transaction(func(tx *gorm.DB) error {
		current, err := target.read(lockForUpdate(tx))
		if err != nil {
			return err
		}
		projection = current
		if current.Revision == revision {
			if (ceiling == nil) != (current.CeilingQuota == nil) || ceiling != nil && *ceiling != *current.CeilingQuota {
				return ErrModelExecutionConflict
			}
			return nil
		}
		if current.Revision != expected {
			return ErrModelExecutionConflict
		}
		if current.retired && ceiling != nil && *ceiling > 0 {
			return ErrModelExecutionConflict
		}
		result := tx.Unscoped().Model(&Token{}).Where("id = ? AND spending_revision = ?", target.TokenID, expected).
			Updates(map[string]any{"spending_revision": revision, "spending_ceiling": ceiling})
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return ErrModelExecutionConflict
		}
		projection.Revision, projection.CeilingQuota = revision, ceiling
		return nil
	})
	return projection, err
}

// ReserveManagedSpending is used only on managed wallet requests. Checking even
// revision zero under the token lock orders admission against first activation.
func ReserveManagedSpending(tokenID, amount int) (tracked bool, err error) {
	if tokenID <= 0 || amount < 0 || amount > common.MaxWalletQuota {
		return false, ErrModelExecutionInvalid
	}
	err = DB.Transaction(func(tx *gorm.DB) error {
		var token Token
		if err := lockForUpdate(tx).Select("spending_revision", "spending_ceiling", "spending_used", "spending_in_flight").
			Where("id = ? AND billing_context_ref IS NOT NULL", tokenID).Take(&token).Error; err != nil {
			return err
		}
		if token.SpendingRevision == 0 {
			return nil
		}
		tracked = true
		if token.SpendingCeiling != nil && (amount == 0 || int64(amount) > *token.SpendingCeiling-token.SpendingUsed-token.SpendingInFlight) {
			return ErrManagedSpendingLimit
		}
		if amount == 0 {
			return nil
		}
		return tx.Model(&Token{}).Where("id = ?", tokenID).
			UpdateColumn("spending_in_flight", gorm.Expr("spending_in_flight + ?", amount)).Error
	})
	return tracked && err == nil, err
}

// Settlement records the actual charge, including a request whose final cost
// exceeds its quote, and releases its reservation in the same statement.
func SettleManagedSpending(tokenID, reserved, charged int) error {
	if tokenID <= 0 || reserved < 0 || charged < 0 {
		return ErrModelExecutionInvalid
	}
	if reserved == 0 && charged == 0 {
		return nil
	}
	result := DB.Unscoped().Model(&Token{}).Where("id = ? AND spending_revision > 0 AND spending_in_flight >= ?", tokenID, reserved).
		Updates(map[string]any{"spending_in_flight": gorm.Expr("spending_in_flight - ?", reserved),
			"spending_used": gorm.Expr("spending_used + ?", charged)})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return ErrModelExecutionConflict
	}
	return nil
}
