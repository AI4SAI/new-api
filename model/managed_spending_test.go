package model

import (
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestManagedTokenSpendingReservations(t *testing.T) {
	for _, dialect := range []string{"sqlite", "mysql", "postgres"} {
		t.Run(dialect, func(t *testing.T) {
			db, kind := managedScopeTestDatabase(t, dialect, "")
			previous, previousKind := DB, common.MainDatabaseType()
			DB = db
			common.SetMainDatabaseType(kind)
			t.Cleanup(func() { DB = previous; common.SetMainDatabaseType(previousKind) })
			require.NoError(t, db.AutoMigrate(&Token{}, &User{}, &ManagedSpendingRequest{}, &SubscriptionPreConsumeRecord{}))
			if dialect == "sqlite" {
				pool, err := db.DB()
				require.NoError(t, err)
				pool.SetMaxOpenConns(1)
			}
			ref := uuid.NewString()
			user := User{Username: "spend" + uuid.NewString()[:8], Quota: 4000, Status: common.UserStatusEnabled}
			require.NoError(t, db.Create(&user).Error)
			token := Token{UserId: user.Id, Name: "test", Key: uuid.NewString(), BillingContextRef: &ref, BillingContextConfirmed: true, RemainQuota: 4000}
			require.NoError(t, db.Create(&token).Error)
			t.Cleanup(func() {
				require.NoError(t, db.Where("billing_context_ref = ?", ref).Delete(&ManagedSpendingRequest{}).Error)
				require.NoError(t, db.Unscoped().Delete(&token).Error)
				require.NoError(t, db.Unscoped().Delete(&user).Error)
			})
			target := ManagedSpendingTarget{UserID: token.UserId, TokenID: token.Id, BillingContextRef: ref}
			admission := func(amount int) ManagedSpendingAdmission {
				return ManagedSpendingAdmission{ManagedSpendingTarget: target, RequestID: common.NewRequestId(), QuoteQuota: amount,
					PreConsumedQuota: amount, RequestStartedAtUs: time.Now().UnixMicro(), ModelName: "metered-model", PolicyEpoch: "1"}
			}
			before := admission(20)
			_, err := ReserveManagedWalletRequest(before)
			require.NoError(t, err)
			_, err = SettleManagedWalletRequest(target, before.RequestID, 10, nil)
			require.NoError(t, err)
			crossing := admission(50)
			_, err = ReserveManagedWalletRequest(crossing)
			require.NoError(t, err)
			wrongTarget := target
			wrongTarget.BillingContextRef = uuid.NewString()
			_, err = ReadManagedWalletRequest(wrongTarget, crossing.RequestID)
			require.ErrorIs(t, err, gorm.ErrRecordNotFound)
			_, err = SettleManagedWalletRequest(wrongTarget, crossing.RequestID, 50, nil)
			require.ErrorIs(t, err, gorm.ErrRecordNotFound)
			wrongPayer := target
			wrongPayer.UserID++
			requests, err := ListManagedWalletRequests(wrongPayer, "", 10)
			require.NoError(t, err)
			require.Empty(t, requests)
			ceiling := int64(1000)
			receipt, err := target.Apply(0, 1, &ceiling)
			require.NoError(t, err)
			require.EqualValues(t, 50, receipt.InFlightQuota)
			require.EqualValues(t, 10, receipt.UsedQuota)
			_, err = RefundManagedWalletRequest(target, crossing.RequestID)
			require.NoError(t, err)

			type outcome struct {
				id  string
				err error
			}
			start, results := make(chan struct{}), make(chan outcome, 2)
			for range 2 {
				go func() {
					<-start
					req := admission(900)
					_, err := ReserveManagedWalletRequest(req)
					results <- outcome{req.RequestID, err}
				}()
			}
			close(start)
			first, second := <-results, <-results
			if first.err != nil {
				first, second = second, first
			}
			require.NoError(t, first.err)
			require.ErrorIs(t, second.err, ErrManagedSpendingLimit)
			receipt, err = target.Apply(0, 1, &ceiling)
			require.NoError(t, err)
			require.EqualValues(t, 900, receipt.InFlightQuota)

			blocked := int64(0)
			_, err = target.Apply(1, 2, &blocked)
			require.NoError(t, err)
			_, err = target.Apply(0, 1, &ceiling)
			require.ErrorIs(t, err, ErrModelExecutionConflict)
			_, err = ReserveManagedWalletRequest(admission(0))
			require.ErrorIs(t, err, ErrManagedSpendingLimit)
			require.ErrorIs(t, token.Update(TokenQuotaAdjustment{Delta: 1}), ErrManagedSpendingLimit)
			token.UnlimitedQuota = true
			require.ErrorIs(t, token.Update(), ErrManagedSpendingLimit)
			replay, err := SettleManagedWalletRequest(target, first.id, 920, nil)
			require.NoError(t, err)
			require.NotEmpty(t, replay.LogPayload)
			repeat, err := SettleManagedWalletRequest(target, first.id, 920, nil)
			require.NoError(t, err)
			require.Equal(t, replay.MeteringRevision, repeat.MeteringRevision)
			_, err = SettleManagedWalletRequest(target, first.id, 930, nil)
			require.ErrorIs(t, err, ErrModelExecutionConflict)
			receipt, err = target.Read()
			require.NoError(t, err)
			require.EqualValues(t, 0, receipt.InFlightQuota)
			require.EqualValues(t, 930, receipt.UsedQuota)
			_, err = target.Apply(2, 3, &ceiling)
			require.NoError(t, err)
			last := admission(70)
			_, err = ReserveManagedWalletRequest(last)
			require.NoError(t, err)
			_, err = ReserveManagedWalletRequest(admission(1))
			require.ErrorIs(t, err, ErrManagedSpendingLimit)
			_, err = RefundManagedWalletRequest(target, last.RequestID)
			require.NoError(t, err)
			_, err = RefundManagedWalletRequest(target, last.RequestID)
			require.NoError(t, err)
			_, err = SettleManagedWalletRequest(target, last.RequestID, 1, nil)
			require.ErrorIs(t, err, ErrModelExecutionConflict)
			receipt, err = target.Apply(3, 4, nil)
			require.NoError(t, err)
			require.Nil(t, receipt.CeilingQuota)
			require.Zero(t, receipt.InFlightQuota)
			require.EqualValues(t, 930, receipt.UsedQuota)
			unresolved, err := ListManagedWalletRequests(target, "", 10)
			require.NoError(t, err)
			require.Len(t, unresolved, 2)
			t.Run("recover pending and retire confirmed receipts", func(t *testing.T) {
				old := time.Now().UTC().Add(-2 * managedWalletReceiptWindow)
				oldID := old.Format("20060102150405") + "000000000testnativeidentifier"
				expired := admission(0)
				expired.RequestID = oldID
				row := &ManagedSpendingRequest{BillingContextRef: ref, RequestID: oldID, UserID: user.Id, TokenID: token.Id,
					ModelName: expired.ModelName, BillingProduct: expired.ModelName, RequestStartedAtUs: old.UnixMicro(), PolicyEpoch: "1",
					Status: ManagedSpendingPending, UpdatedAt: old.Unix(), MeteringRevision: 1}
				require.NoError(t, db.Create(row).Error)
				_, err := CleanupSubscriptionPreConsumeRecords(1)
				require.NoError(t, err)
				_, err = ReadManagedWalletRequest(target, oldID)
				require.NoError(t, err)
				_, err = SettleManagedWalletRequest(target, oldID, 0, nil)
				require.NoError(t, err)
				require.NoError(t, db.Model(row).UpdateColumn("updated_at", old.Unix()).Error)
				_, err = CleanupSubscriptionPreConsumeRecords(1)
				require.NoError(t, err)
				_, err = ReadManagedWalletRequest(target, oldID)
				require.NoError(t, err)
				require.NoError(t, db.Model(row).UpdateColumn("log_confirmed", true).Error)
				_, err = CleanupSubscriptionPreConsumeRecords(1)
				require.NoError(t, err)
				_, err = ReadManagedWalletRequest(target, oldID)
				require.ErrorIs(t, err, gorm.ErrRecordNotFound)
				_, err = ReserveManagedWalletRequest(expired)
				require.ErrorIs(t, err, ErrModelExecutionInvalid)
			})
			require.NoError(t, db.Delete(&token).Error)
			receipt, err = target.Apply(4, 5, &blocked)
			require.NoError(t, err)
			require.Equal(t, common.TokenStatusDisabled, receipt.TokenStatus)
			require.EqualValues(t, 930, receipt.UsedQuota)
			_, err = target.Apply(5, 6, &ceiling)
			require.ErrorIs(t, err, ErrModelExecutionConflict)
			remaining, err := GetUserQuota(user.Id, true)
			require.NoError(t, err)
			require.EqualValues(t, 3070, remaining)
		})
	}
}
