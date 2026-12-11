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
	Revision         int64  `json:"revision"`
	CeilingQuota     *int64 `json:"ceiling_quota"`
	UsedQuota        int64  `json:"used_quota"`
	InFlightQuota    int64  `json:"in_flight_quota"`
	MeteringRevision int64  `json:"metering_revision"`
	TokenStatus      int    `json:"token_status"`
	retired          bool
}

func (target ManagedSpendingTarget) valid() bool {
	ref, err := uuid.Parse(target.BillingContextRef)
	return err == nil && ref.String() == target.BillingContextRef && target.UserID > 0 && target.TokenID > 0
}

func (target ManagedSpendingTarget) read(tx *gorm.DB) (*ManagedSpendingProjection, error) {
	if !target.valid() {
		return nil, ErrModelExecutionInvalid
	}
	var token Token
	if err := tx.Unscoped().Select("billing_context_ref", "status", "deleted_at", "spending_revision", "spending_ceiling", "spending_used", "spending_in_flight", "spending_metering_revision").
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
		UsedQuota: token.SpendingUsed, InFlightQuota: token.SpendingInFlight, MeteringRevision: token.SpendingMeteringRevision, TokenStatus: token.Status, retired: token.DeletedAt.Valid}, nil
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
