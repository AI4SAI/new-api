package model

import (
	"errors"
	"testing"

	"github.com/QuantumNous/new-api/common"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestManagedTokenSpendingReservations(t *testing.T) {
	for _, dialect := range []string{"sqlite", "mysql", "postgres"} {
		t.Run(dialect, func(t *testing.T) {
			db, kind := managedScopeTestDatabase(t, dialect, "")
			previous, previousKind := DB, common.MainDatabaseType()
			DB = db
			common.SetMainDatabaseType(kind)
			t.Cleanup(func() { DB = previous; common.SetMainDatabaseType(previousKind) })
			require.NoError(t, db.AutoMigrate(&Token{}))
			if dialect == "sqlite" {
				pool, err := db.DB()
				require.NoError(t, err)
				pool.SetMaxOpenConns(1)
			}
			ref := uuid.NewString()
			token := Token{UserId: 11, Name: "test", Key: uuid.NewString(), BillingContextRef: &ref, BillingContextConfirmed: true, RemainQuota: 500}
			require.NoError(t, db.Create(&token).Error)
			t.Cleanup(func() { require.NoError(t, db.Unscoped().Delete(&token).Error) })
			target := ManagedSpendingTarget{UserID: token.UserId, TokenID: token.Id, BillingContextRef: ref}
			tracked, err := ReserveManagedSpending(token.Id, 900)
			require.NoError(t, err)
			require.False(t, tracked)
			ceiling := int64(1000)
			_, err = target.Apply(0, 1, &ceiling)
			require.NoError(t, err)

			start, results := make(chan struct{}), make(chan error, 2)
			for range 2 {
				go func() {
					<-start
					_, err := ReserveManagedSpending(token.Id, 900)
					results <- err
				}()
			}
			close(start)
			first, second := <-results, <-results
			require.True(t, first == nil && errors.Is(second, ErrManagedSpendingLimit) ||
				second == nil && errors.Is(first, ErrManagedSpendingLimit), "%v, %v", first, second)
			receipt, err := target.Apply(0, 1, &ceiling)
			require.NoError(t, err)
			require.EqualValues(t, 900, receipt.InFlightQuota)

			blocked := int64(0)
			_, err = target.Apply(1, 2, &blocked)
			require.NoError(t, err)
			_, err = target.Apply(0, 1, &ceiling)
			require.ErrorIs(t, err, ErrModelExecutionConflict)
			_, err = ReserveManagedSpending(token.Id, 0)
			require.ErrorIs(t, err, ErrManagedSpendingLimit)
			require.ErrorIs(t, token.Update(TokenQuotaAdjustment{Delta: 1}), ErrManagedSpendingLimit)
			token.UnlimitedQuota = true
			require.ErrorIs(t, token.Update(), ErrManagedSpendingLimit)
			require.NoError(t, SettleManagedSpending(token.Id, 900, 930))
			receipt, err = target.Read()
			require.NoError(t, err)
			require.EqualValues(t, 0, receipt.InFlightQuota)
			require.EqualValues(t, 930, receipt.UsedQuota)
			_, err = target.Apply(2, 3, &ceiling)
			require.NoError(t, err)
			tracked, err = ReserveManagedSpending(token.Id, 70)
			require.True(t, tracked)
			require.NoError(t, err)
			_, err = ReserveManagedSpending(token.Id, 1)
			require.ErrorIs(t, err, ErrManagedSpendingLimit)
			require.NoError(t, SettleManagedSpending(token.Id, 70, 0))
			receipt, err = target.Apply(3, 4, nil)
			require.NoError(t, err)
			require.Nil(t, receipt.CeilingQuota)
			require.Zero(t, receipt.InFlightQuota)
			require.EqualValues(t, 930, receipt.UsedQuota)
			require.NoError(t, db.Delete(&token).Error)
			receipt, err = target.Apply(4, 5, &blocked)
			require.NoError(t, err)
			require.Equal(t, common.TokenStatusDisabled, receipt.TokenStatus)
			require.EqualValues(t, 930, receipt.UsedQuota)
			_, err = target.Apply(5, 6, &ceiling)
			require.ErrorIs(t, err, ErrModelExecutionConflict)
		})
	}
}
