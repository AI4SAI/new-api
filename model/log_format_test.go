package model

import (
	"net/http/httptest"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestManagedReceiptAccountingAcrossDays(t *testing.T) {
	for _, dialect := range []string{"sqlite", "mysql", "postgres"} {
		t.Run(dialect, func(t *testing.T) {
			mainDB, kind := managedScopeTestDatabase(t, dialect, "")
			logDB, _ := managedScopeTestDatabase(t, dialect, "CROSSDAY_LOG")
			oldDB, oldLog, oldMainKind, oldLogKind := DB, LOG_DB, common.MainDatabaseType(), common.LogDatabaseType()
			DB, LOG_DB = mainDB, logDB
			common.SetDatabaseTypes(kind, kind)
			t.Cleanup(func() { DB, LOG_DB = oldDB, oldLog; common.SetDatabaseTypes(oldMainKind, oldLogKind) })
			require.NoError(t, mainDB.AutoMigrate(&ManagedSpendingRequest{}))
			require.False(t, logDB.Migrator().HasTable(&Log{}), "the schema upgrade fixture requires an empty log database")
			require.NoError(t, logDB.AutoMigrate(&Log{}))
			t.Cleanup(func() { assert.NoError(t, logDB.Migrator().DropTable(&Log{})) })
			require.True(t, logDB.Migrator().HasIndex(&Log{}, "idx_model_receipt_updated"))
			require.NoError(t, logDB.Migrator().DropIndex(&Log{}, "idx_model_receipt_updated"))
			require.NoError(t, logDB.Migrator().DropColumn(&Log{}, "ReceiptUpdatedAt"))
			if dialect == "sqlite" {
				pool, err := logDB.DB()
				require.NoError(t, err)
				pool.SetMaxOpenConns(1)
			}
			today := time.Now().UTC().Truncate(24 * time.Hour).Unix()
			ref := uuid.NewString()
			target := ManagedSpendingTarget{UserID: 19, TokenID: 37, BillingContextRef: ref}
			t.Cleanup(func() {
				assert.NoError(t, mainDB.Where("billing_context_ref = ?", ref).Delete(&ManagedSpendingRequest{}).Error)
			})
			original := Log{UserId: target.UserID, TokenId: target.TokenID, BillingContextRef: ref,
				RequestId: common.NewRequestId(), Type: LogTypeConsume, Quota: 10, ModelName: "original",
				BillingPolicyEpoch: "1", RequestStartedAt: today - 86460, CreatedAt: today - 120}
			require.NoError(t, logDB.Omit("ReceiptUpdatedAt").Create(&original).Error)
			for range 2 {
				require.NoError(t, logDB.AutoMigrate(&Log{}))
				require.True(t, logDB.Migrator().HasIndex(&Log{}, "idx_model_receipt_updated"))
				var prior Log
				require.NoError(t, logDB.First(&prior, original.Id).Error)
				require.Equal(t, original, prior)
				require.Nil(t, prior.ReceiptUpdatedAt)
			}
			rich := original
			rich.ManagedSpendingMetered, rich.UpstreamRequestId, rich.PromptTokens = true, "original-provider-id", 5
			created, err := PersistConsumeLogReceipt(&rich)
			require.NoError(t, err)
			require.False(t, created)
			var row Log
			require.NoError(t, logDB.First(&row, original.Id).Error)
			require.Equal(t, original.CreatedAt, row.CreatedAt)
			require.NotNil(t, row.ReceiptUpdatedAt)
			require.GreaterOrEqual(t, *row.ReceiptUpdatedAt, today)
			require.Equal(t, rich.UpstreamRequestId, row.UpstreamRequestId)
			require.Equal(t, rich.PromptTokens, row.PromptTokens)
			scope := LogFilter{UserID: &target.UserID, TokenID: &target.TokenID, BillingContextRef: &ref}
			for _, period := range []struct {
				start int64
				want  int
			}{{today - 86400, 10}, {today, 0}} {
				end := period.start + 86400 - 1
				stat, err := SumUsedQuota(LogTypeConsume, period.start, end, "", "", "", 0, "", scope)
				require.NoError(t, err)
				require.Equal(t, period.want, stat.Quota)
				require.NotNil(t, stat.ManagedSpendingQuota)
				require.EqualValues(t, period.want, *stat.ManagedSpendingQuota)
				filter := scope
				filter.StartTimestamp, filter.EndTimestamp = period.start, end
				var exported []int
				require.NoError(t, StreamAllLogs(t.Context(), filter, common.RoleRootUser, func(item *Log) error {
					exported = append(exported, item.Id)
					return nil
				}))
				var want []int
				if period.want > 0 {
					want = []int{original.Id}
				}
				require.Equal(t, want, exported)
			}

			// The collector has already consumed yesterday's IDs. The first log
			// for this settled request can still appear today after a log outage.
			late := Log{UserId: target.UserID, TokenId: target.TokenID, BillingContextRef: ref,
				RequestId: common.NewRequestId(), Type: LogTypeConsume, Quota: 7, ModelName: "late",
				CreatedAt: today - 60, ManagedSpendingMetered: true}
			payload, err := common.Marshal(late)
			require.NoError(t, err)
			request := ManagedSpendingRequest{UserID: target.UserID, TokenID: target.TokenID, BillingContextRef: ref,
				RequestID: late.RequestId, ModelName: late.ModelName, BillingProduct: late.ModelName,
				ChargedQuota: late.Quota, Status: ManagedSpendingSettled, LogPayload: string(payload)}
			require.NoError(t, mainDB.Create(&request).Error)
			require.NoError(t, RecoverManagedWalletLog(target, late.RequestId))
			var published Log
			require.NoError(t, logDB.Where("request_id = ?", late.RequestId).Take(&published).Error)
			require.Equal(t, late.CreatedAt, published.CreatedAt)
			require.NotNil(t, published.ReceiptUpdatedAt)
			require.GreaterOrEqual(t, *published.ReceiptUpdatedAt, today)

			// A positive epoch reports request time, while an unversioned row
			// can only identify its original completion window.
			high := int64(published.Id)
			wantFirst := ModelUsageActivity{PolicyEpoch: "1", Model: original.ModelName, FromTimestamp: original.RequestStartedAt, ToTimestamp: original.RequestStartedAt}
			legacy, _, more, err := CompletedModelUsage(t.Context(), target.UserID, target.TokenID, ref, high, 0, today, 1)
			require.NoError(t, err)
			require.Equal(t, []ModelUsageActivity{wantFirst}, legacy)
			require.False(t, more)
			page, cursor, more, err := CompletedModelUsage(t.Context(), target.UserID, target.TokenID, ref, high, 0, today, 1, true)
			require.NoError(t, err)
			require.Equal(t, legacy, page)
			require.True(t, more)
			require.EqualValues(t, original.Id, cursor)

			// A gateway publishes another settled receipt while the collector
			// is between pages and an earlier receipt is replayed.
			concurrent := late
			concurrent.RequestId, concurrent.ModelName, concurrent.CreatedAt = common.NewRequestId(), "concurrent", today-30
			written := make(chan error, 1)
			go func() { _, writeErr := PersistConsumeLogReceipt(&concurrent); written <- writeErr }()
			require.NoError(t, RecoverManagedWalletLog(target, late.RequestId))
			require.NoError(t, <-written)
			for _, item := range []Log{published, concurrent} {
				page, cursor, more, err = CompletedModelUsage(t.Context(), target.UserID, target.TokenID, ref, high, cursor, today, 1, true)
				require.NoError(t, err)
				require.Equal(t, []ModelUsageActivity{{Model: item.ModelName, FromTimestamp: item.CreatedAt, ToTimestamp: item.CreatedAt}}, page)
				require.EqualValues(t, item.Id, cursor)
				require.Equal(t, item.Id != concurrent.Id, more)
			}
			stat, err := SumUsedQuota(LogTypeConsume, today-86400, today-1, "", "", "", 0, "", scope)
			require.NoError(t, err)
			require.Equal(t, original.Quota+late.Quota+concurrent.Quota, stat.Quota)
			stat, err = SumUsedQuota(LogTypeConsume, today, today+86400-1, "", "", "", 0, "", scope)
			require.NoError(t, err)
			require.Zero(t, stat.Quota)

			// Set a distinct observed second so a same-input replay cannot pass
			// merely because both test calls happened in the same second.
			observed := today - 1
			require.NoError(t, logDB.Model(&row).UpdateColumn("receipt_updated_at", observed).Error)
			created, err = PersistConsumeLogReceipt(&rich)
			require.NoError(t, err)
			require.False(t, created)
			require.Equal(t, original.Id, rich.Id)
			require.NoError(t, logDB.First(&row, original.Id).Error)
			require.Equal(t, observed, *row.ReceiptUpdatedAt)
		})
	}
}

func TestManagedWalletLogRecovery(t *testing.T) {
	for _, dialect := range []string{"sqlite", "mysql", "postgres"} {
		t.Run(dialect, func(t *testing.T) {
			mainDB, kind := managedScopeTestDatabase(t, dialect, "")
			logDB, _ := managedScopeTestDatabase(t, dialect, "LOG")
			oldDB, oldLogDB := DB, LOG_DB
			oldMain, oldLog := common.MainDatabaseType(), common.LogDatabaseType()
			oldExport := common.DataExportEnabled
			DB, LOG_DB, common.DataExportEnabled = mainDB, logDB, false
			common.SetDatabaseTypes(kind, kind)
			t.Cleanup(func() {
				DB, LOG_DB, common.DataExportEnabled = oldDB, oldLogDB, oldExport
				common.SetDatabaseTypes(oldMain, oldLog)
			})
			require.NoError(t, mainDB.AutoMigrate(&ManagedSpendingRequest{}, &User{}))
			require.NoError(t, logDB.AutoMigrate(&Log{}))
			ref, id := uuid.NewString(), common.NewRequestId()
			target := ManagedSpendingTarget{UserID: 19, TokenID: 37, BillingContextRef: ref}
			source := Log{UserId: 19, TokenId: 37, BillingContextRef: ref, RequestId: id, Type: LogTypeConsume,
				ModelName: "model", BillingPolicyEpoch: "1", RequestStartedAt: 100, RequestStartedAtUs: 100000001,
				CreatedAt: common.GetTimestamp(), Quota: 10, ManagedSpendingMetered: true}
			payload, err := common.Marshal(source)
			require.NoError(t, err)
			request := ManagedSpendingRequest{UserID: 19, TokenID: 37, BillingContextRef: ref, RequestID: id,
				Status: ManagedSpendingPending, PolicyEpoch: "1", ModelName: "model", BillingProduct: "model",
				RequestStartedAtUs: source.RequestStartedAtUs}
			require.NoError(t, mainDB.Create(&request).Error)
			t.Cleanup(func() {
				assert.NoError(t, mainDB.Delete(&request).Error)
				assert.NoError(t, logDB.Where("billing_context_ref = ?", ref).Delete(&Log{}).Error)
			})
			ctx, _ := gin.CreateTestContext(httptest.NewRecorder())
			ctx.Set("managed_spending_request_id", id)
			ctx.Set("model_billing_context_ref", ref)
			ctx.Set(common.UpstreamRequestIdKey, "provider-request")
			other := NewLogOther()
			other.SetPublic("input_tokens_total", 5)
			params := RecordConsumeLogParams{TokenId: 37, ModelName: "model", Quota: 10, PromptTokens: 5, Other: other}
			_, err = RecordConsumeLog(ctx, 19, params)
			require.ErrorIs(t, err, ErrModelExecutionConflict)
			require.NoError(t, mainDB.Model(&request).Updates(map[string]any{"status": ManagedSpendingSettled,
				"charged_quota": 10, "log_payload": string(payload)}).Error)
			logDown := "test:log-db-offline"
			require.NoError(t, logDB.Callback().Create().Before("gorm:create").Register(logDown, func(tx *gorm.DB) {
				tx.AddError(assert.AnError)
			}))
			_, err = RecordConsumeLog(ctx, 19, params)
			require.ErrorIs(t, err, assert.AnError)
			require.NoError(t, logDB.Callback().Create().Remove(logDown))

			// A routine binding read can deliver the receipt after a log outage.
			require.NoError(t, target.RecoverSettledLogs())
			require.NoError(t, RecoverManagedWalletLog(target, id))
			stored, err := ReadManagedWalletRequest(target, id)
			require.NoError(t, err)
			require.True(t, stored.LogConfirmed)
			var row Log
			require.NoError(t, logDB.Where("billing_context_ref = ? AND request_id = ?", ref, id).Take(&row).Error)
			require.NotNil(t, row.ManagedRequestRef)
			assert.Equal(t, "provider-request", row.UpstreamRequestId)
			assert.Equal(t, 5, row.PromptTokens)
			for range 2 {
				rich, err := RecordConsumeLog(ctx, 19, params)
				require.NoError(t, err)
				assert.Equal(t, row.Id, rich.Id)
			}
			require.NoError(t, logDB.First(&row, row.Id).Error)
			assert.Equal(t, "provider-request", row.UpstreamRequestId)
			assert.Equal(t, 5, row.PromptTokens)
			assert.True(t, row.ManagedSpendingMetered)
			params.Quota = 20
			_, err = RecordConsumeLog(ctx, 19, params)
			assert.ErrorIs(t, err, ErrModelExecutionConflict)
			params.Quota = 10
			ctx.Set(common.UpstreamRequestIdKey, "another-provider-request")
			_, err = RecordConsumeLog(ctx, 19, params)
			assert.ErrorIs(t, err, ErrModelExecutionConflict)
			var count int64
			require.NoError(t, logDB.Model(&Log{}).Where("billing_context_ref = ?", ref).Count(&count).Error)
			assert.EqualValues(t, 1, count)
		})
	}
}

// TestFormatUserLogsStripsQuotaSaturation verifies the admin-only quota
// saturation marker (nested under other.admin_info) is removed for non-admin
// log views, since formatUserLogs strips the whole admin_info object.
func TestFormatUserLogsStripsQuotaSaturation(t *testing.T) {
	other := common.MapToJsonStr(map[string]any{
		"model_price": 0.004,
		"admin_info": map[string]any{
			"quota_saturation": map[string]any{
				"op":      "QuotaFromDecimal",
				"kind":    "overflow",
				"clamped": common.MaxQuota,
			},
		},
	})
	logs := []*Log{{Other: other}}

	formatUserLogs(logs, 0)

	parsed, err := common.StrToMap(logs[0].Other)
	require.NoError(t, err)
	_, hasAdminInfo := parsed["admin_info"]
	require.False(t, hasAdminInfo, "admin_info (and nested quota_saturation) must be stripped for non-admin views")
	// Non-admin billing fields remain visible.
	require.Contains(t, parsed, "model_price")
}

func TestTaskPluginLogVisibilityIsRoleSeparated(t *testing.T) {
	other := common.MapToJsonStr(map[string]any{
		"model_price": 1.25,
		"admin_info": map[string]any{
			"task_plugin": map[string]any{
				"key":     "document-parser",
				"name":    "Document Parser",
				"version": "1.2.3",
			},
		},
		"root_info": map[string]any{
			"upstream_task_id": "upstream-private",
			"task_plugin": map[string]any{
				"generation": 42,
			},
		},
	})

	t.Run("user", func(t *testing.T) {
		logs := []*Log{{Other: other}}
		formatUserLogs(logs, 0)

		parsed, err := common.StrToMap(logs[0].Other)
		require.NoError(t, err)
		assert.NotContains(t, parsed, "admin_info")
		assert.NotContains(t, parsed, "root_info")
		assert.Equal(t, 1.25, parsed["model_price"])
	})

	t.Run("admin", func(t *testing.T) {
		logs := []*Log{{Other: other}}
		FormatAdminLogs(logs)

		parsed, err := common.StrToMap(logs[0].Other)
		require.NoError(t, err)
		assert.Contains(t, parsed, "admin_info")
		assert.NotContains(t, parsed, "root_info")
	})

	t.Run("root", func(t *testing.T) {
		logs := []*Log{{Other: other}}
		FormatRootLogs(logs)

		parsed, err := common.StrToMap(logs[0].Other)
		require.NoError(t, err)
		assert.Contains(t, parsed, "admin_info")
		assert.Contains(t, parsed, "root_info")
	})
}

func TestLegacyLogOtherVisibilityIsRoleSeparated(t *testing.T) {
	other := common.MapToJsonStr(map[string]any{
		"request_path":  "/v1/chat/completions",
		"channel_id":    202,
		"channel_name":  "legacy-secret-channel",
		"channel_type":  1,
		"reject_reason": "legacy-policy-rejection",
		"admin_info": map[string]any{
			"existing_admin_field": "preserved",
		},
		"root_info": map[string]any{
			"upstream_request_id": "upstream-private",
		},
		"audit_info": map[string]any{
			"method": "POST",
		},
	})

	t.Run("user", func(t *testing.T) {
		logs := []*Log{{
			Id:          99,
			ChannelId:   77,
			ChannelName: "resolved-secret-channel",
			Other:       other,
		}}

		formatUserLogs(logs, 10)

		assert.Equal(t, 11, logs[0].Id)
		assert.Equal(t, 77, logs[0].ChannelId)
		assert.Empty(t, logs[0].ChannelName)
		parsed, err := common.StrToMap(logs[0].Other)
		require.NoError(t, err)
		assert.Equal(t, "/v1/chat/completions", parsed["request_path"])
		for _, key := range []string{
			"channel_id",
			"channel_name",
			"channel_type",
			"reject_reason",
			"admin_info",
			"root_info",
			"audit_info",
		} {
			assert.NotContains(t, parsed, key)
		}
	})

	t.Run("admin", func(t *testing.T) {
		logs := []*Log{{Other: other}}

		FormatAdminLogs(logs)

		parsed, err := common.StrToMap(logs[0].Other)
		require.NoError(t, err)
		assert.Equal(t, "legacy-secret-channel", parsed["channel_name"])
		assert.NotContains(t, parsed, "reject_reason")
		assert.NotContains(t, parsed, "root_info")
		assert.Contains(t, parsed, "audit_info")
		adminInfo, ok := parsed["admin_info"].(map[string]any)
		require.True(t, ok)
		assert.Equal(t, "preserved", adminInfo["existing_admin_field"])
		assert.Equal(t, "legacy-policy-rejection", adminInfo["reject_reason"])
	})

	t.Run("root", func(t *testing.T) {
		logs := []*Log{{Other: other}}

		FormatRootLogs(logs)

		parsed, err := common.StrToMap(logs[0].Other)
		require.NoError(t, err)
		assert.Equal(t, "legacy-secret-channel", parsed["channel_name"])
		assert.NotContains(t, parsed, "reject_reason")
		assert.Contains(t, parsed, "root_info")
		assert.Contains(t, parsed, "audit_info")
		adminInfo, ok := parsed["admin_info"].(map[string]any)
		require.True(t, ok)
		assert.Equal(t, "preserved", adminInfo["existing_admin_field"])
		assert.Equal(t, "legacy-policy-rejection", adminInfo["reject_reason"])
	})
}

func TestLegacyRejectReasonDoesNotOverrideScopedValue(t *testing.T) {
	other := common.MapToJsonStr(map[string]any{
		"reject_reason": "legacy-value",
		"admin_info": map[string]any{
			"reject_reason": "scoped-value",
		},
	})
	logs := []*Log{{Other: other}}

	FormatRootLogs(logs)

	parsed, err := common.StrToMap(logs[0].Other)
	require.NoError(t, err)
	assert.NotContains(t, parsed, "reject_reason")
	adminInfo, ok := parsed["admin_info"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "scoped-value", adminInfo["reject_reason"])
}

func TestLegacyRejectReasonHandlesNullAdminInfo(t *testing.T) {
	logs := []*Log{{Other: `{"reject_reason":"legacy-value","admin_info":null}`}}

	FormatAdminLogs(logs)

	parsed, err := common.StrToMap(logs[0].Other)
	require.NoError(t, err)
	assert.NotContains(t, parsed, "reject_reason")
	adminInfo, ok := parsed["admin_info"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "legacy-value", adminInfo["reject_reason"])
}

func TestLogFormattingPreservesLargeIntegerLexemes(t *testing.T) {
	const other = `{"public_id":9007199254740993,"admin_info":{"admin_id":9007199254740995},"root_info":{"generation":18446744073709551615}}`

	t.Run("user", func(t *testing.T) {
		logs := []*Log{{Other: other}}

		formatUserLogs(logs, 0)

		assert.Contains(t, logs[0].Other, `"public_id":9007199254740993`)
		assert.NotContains(t, logs[0].Other, "admin_id")
		assert.NotContains(t, logs[0].Other, "generation")
	})

	t.Run("admin", func(t *testing.T) {
		logs := []*Log{{Other: other}}

		FormatAdminLogs(logs)

		assert.Contains(t, logs[0].Other, `"public_id":9007199254740993`)
		assert.Contains(t, logs[0].Other, `"admin_id":9007199254740995`)
		assert.NotContains(t, logs[0].Other, "generation")
	})

	t.Run("root", func(t *testing.T) {
		logs := []*Log{{Other: other}}

		FormatRootLogs(logs)

		assert.Equal(t, other, logs[0].Other)
	})

	t.Run("unprivileged", func(t *testing.T) {
		const unprivileged = `{"public_id":9007199254740993,"model_price":0.004}`

		userLogs := []*Log{{Other: unprivileged}}
		formatUserLogs(userLogs, 0)
		assert.Equal(t, unprivileged, userLogs[0].Other)

		adminLogs := []*Log{{Other: unprivileged}}
		FormatAdminLogs(adminLogs)
		assert.Equal(t, unprivileged, adminLogs[0].Other)
	})
}
