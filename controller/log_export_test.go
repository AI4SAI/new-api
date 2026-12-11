package controller

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/service"
	"github.com/QuantumNous/new-api/setting/operation_setting"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// callLogHandler runs a log handler as the given user and returns the JSON
// lines of the response.
func callLogHandler(t *testing.T, handler gin.HandlerFunc, userId int, role int, query string, managedOwner ...int) []map[string]any {
	t.Helper()
	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest(http.MethodGet, "/api/log?"+query, nil)
	ctx.Set("id", userId)
	ctx.Set("role", role)
	if len(managedOwner) == 1 {
		ctx.Set("session_id", "fixture-session")
		ctx.Request.Header.Set(service.ManagedWorkspaceHeader, "org:fixture")
		require.NoError(t, service.AuthorizeManagedAccount(ctx, "model.usage.read"))
		scope := service.ManagementResourceScope(ctx)
		require.Equal(t, managedOwner[0], scope.OwnerID)
		visibility, err := scope.UserTokenLogVisibility()
		require.NoError(t, err)
		ctx.Set("management_token_visibility", visibility)
	}
	handler(ctx)
	var lines []map[string]any
	for line := range strings.SplitSeq(strings.TrimSpace(recorder.Body.String()), "\n") {
		var value map[string]any
		require.NoError(t, common.UnmarshalJsonStr(line, &value))
		lines = append(lines, value)
	}
	return lines
}

func TestManagedLogsKeepUsageHistoryWithoutPrivateDetails(t *testing.T) {
	for _, database := range []struct {
		name, env string
		kind      common.DatabaseType
	}{
		{"sqlite", "", common.DatabaseTypeSQLite}, {"mysql", "AUDIT_MYSQL_DSN", common.DatabaseTypeMySQL}, {"postgres", "AUDIT_POSTGRES_DSN", common.DatabaseTypePostgreSQL},
	} {
		t.Run(database.name, func(t *testing.T) {
			dsn := os.Getenv(database.env)
			if database.env != "" && dsn == "" {
				t.Skip(database.env + " is not configured")
			}
			mainDB, _ := newAuditTestDatabase(t, database.name, dsn)
			logDB, _ := newAuditTestDatabase(t, database.name, dsn)
			useLogExportDatabases(t, mainDB, logDB, database.kind, database.kind)
			require.NoError(t, mainDB.AutoMigrate(&model.Token{}, &model.User{}, &model.Channel{}))
			require.NoError(t, logDB.AutoMigrate(&model.Log{}))
			require.NoError(t, mainDB.Create(&model.User{Id: 41, Username: "org-owner", Group: "default", AffCode: "logs-owner"}).Error)
			external := seedToken(t, mainDB, 41, "device", "external-log-key")
			internal := seedToken(t, mainDB, 41, "pilot-private-name", "internal-log-key")
			legacy := seedToken(t, mainDB, 41, "unknown-old-source", "legacy-log-key")
			require.NoError(t, mainDB.Model(external).Update("management_creator_id", 7).Error)
			require.NoError(t, mainDB.Model(internal).Update("managed_binding_ref", "11111111-1111-4111-8111-111111111111").Error)
			externalRef, internalRef := "10000000-0000-4000-8000-000000000001", "10000000-0000-4000-8000-000000000002"
			playgroundA, playgroundB := "10000000-0000-4000-8000-000000000003", "10000000-0000-4000-8000-000000000004"
			require.NoError(t, mainDB.Model(external).Updates(map[string]any{"billing_context_ref": externalRef, "billing_context_confirmed": true, "managed_subject_ref": managedMemberA}).Error)
			require.NoError(t, mainDB.Model(internal).Updates(map[string]any{"billing_context_ref": internalRef, "billing_context_confirmed": true, "managed_subject_ref": managedMemberB}).Error)
			contexts := map[string]struct {
				tokenID int
				subject string
				name    string
			}{externalRef: {external.Id, managedMemberA, "Member A"}, internalRef: {internal.Id, managedMemberB, "Current member"},
				playgroundA: {0, managedMemberA, "Member A"}, playgroundB: {0, managedMemberB, "Current member"}}
			calls, attributionStatus := 0, http.StatusOK
			account := managedControllerAccount("")
			startManagedControllerAuthority(t, account, func(w http.ResponseWriter, r *http.Request) {
				calls++
				require.Equal(t, "/v1/internal/models/key-attributions", r.URL.Path)
				var body struct {
					SchemaVersion int                               `json:"schema_version"`
					OwnerID       int                               `json:"native_owner_id"`
					Tokens        []service.ManagedContextReference `json:"tokens"`
				}
				require.NoError(t, common.DecodeJson(r.Body, &body))
				require.Equal(t, 2, body.SchemaVersion)
				require.Equal(t, 41, body.OwnerID)
				if attributionStatus != http.StatusOK {
					w.WriteHeader(attributionStatus)
					return
				}
				items := make([]map[string]any, 0, len(body.Tokens))
				seen := map[string]bool{}
				for _, ref := range body.Tokens {
					binding, exists := contexts[ref.ContextRef]
					require.True(t, exists)
					require.False(t, seen[ref.ContextRef], "repeated log rows resolve once per context")
					seen[ref.ContextRef] = true
					require.Equal(t, binding.tokenID, ref.TokenID)
					if account.ResourceScope.Kind == "subject" {
						require.Equal(t, account.ResourceScope.SubjectRef, binding.subject, "SQL must filter before the attribution callback")
					}
					items = append(items, map[string]any{"native_token_id": ref.TokenID, "billing_context_ref": ref.ContextRef, "managed_subject_ref": binding.subject,
						"attribution": service.ManagedKeyAttribution{State: "ready", Actor: &service.ManagedKeyActor{DisplayName: binding.name, Username: "member"},
							Workspace: &service.ManagedKeyWorkspace{Kind: "org", Code: "org-lab", Label: "Research lab"}}})
				}
				data, err := common.Marshal(map[string]any{"schema_version": 2, "gateway_instance_ref": "fixture-gateway", "native_owner_id": 41, "items": items})
				require.NoError(t, err)
				_, _ = w.Write(data)
			})
			for _, search := range []struct {
				name  string
				human bool
				count int
			}{{"Pilot", true, 0}, {internal.Name, true, 1}, {internal.Name, false, 1}, {"Pilot", false, 0}} {
				rows, total, err := model.SearchUserTokens(41, search.name, "", 0, 10, search.human)
				require.NoError(t, err)
				require.EqualValues(t, search.count, total)
				require.Len(t, rows, search.count)
			}
			now := time.Now().Unix()
			expression := base64.StdEncoding.EncodeToString([]byte(`tier("request", fixed(0.00075))`))
			for _, entry := range []model.Log{
				{UserId: 41, TokenId: external.Id, RequestId: "external-history", Quota: 5, TokenName: "device", BillingContextRef: externalRef},
				{UserId: 41, TokenId: internal.Id, RequestId: "pilot-private", Quota: 100, TokenName: internal.Name, BillingContextRef: internalRef},
				{UserId: 41, TokenId: internal.Id, RequestId: "pilot-private-repeat", Quota: 5, TokenName: internal.Name, BillingContextRef: internalRef},
				{UserId: 41, TokenId: legacy.Id, RequestId: "legacy-private", Quota: 20, TokenName: legacy.Name},
				{UserId: 41, TokenId: 9999, RequestId: "missing-key-private", Quota: 10},
				{UserId: 41, TokenId: 0, RequestId: "playground-private", Quota: 7, BillingContextRef: playgroundA},
				{UserId: 41, TokenId: 0, RequestId: "other-playground-private", Quota: 11, BillingContextRef: playgroundB},
				{UserId: 41, TokenId: external.Id, TokenName: "Pilot", RequestId: "external-same-display", Quota: 3, BillingContextRef: externalRef},
				{UserId: 42, TokenId: external.Id, RequestId: "another-owner", Quota: 1000},
			} {
				entry.Type = model.LogTypeConsume
				entry.CreatedAt = now
				entry.Username = "former-org-name"
				entry.ModelName = "fixture-model"
				entry.BillingProduct = "charged-model"
				entry.Group = "charged-group"
				entry.PromptTokens = 120
				entry.CompletionTokens = 30
				entry.Content = "private research prompt"
				entry.Ip = "192.0.2.3"
				entry.ChannelId = 17
				entry.UpstreamRequestId = "upstream-private"
				entry.ManagedSubjectRef = contexts[entry.BillingContextRef].subject
				entry.Other = common.MapToJsonStr(map[string]any{
					"frt": 1250, "input_tokens_total": 120, "cache_tokens": 40,
					"model_price": 0.002, "billing_unit": "request", "billing_mode": "tiered_expr",
					"fixed_price": 0.00075, "expr_b64": expression, "matched_tier": "request",
					"usage_facts": map[string]any{"image_count": 2}, "is_task": true,
					"request_rules":   []map[string]any{{"cond": `param("quality") == "hd"`, "multiplier": 2, "matched": true}},
					"tool_surcharges": []map[string]any{{"name": "web_search", "count": 1, "price": 0.01}},
					"search_request":  map[string]any{"query": "private search query"},
					"fetch_request":   map[string]any{"url": "https://private.example/report"},
					"content_parts":   []map[string]any{{"message": "private details"}},
					"po":              []string{"private prompt override"}, "task_id": "private-task", "reason": "private reason",
					"stream_status": map[string]any{"status": "error", "end_error": "private provider error"},
					"admin_info":    map[string]any{"credential": "private"},
				})
				require.NoError(t, logDB.Create(&entry).Error)
			}
			require.NoError(t, logDB.Create(&model.Log{UserId: 41, TokenId: 0, Type: model.LogTypeTopup, Quota: 10000, CreatedAt: now, Content: "unrelated owner payment"}).Error)
			require.NoError(t, mainDB.Delete(external).Error) // pre-policy historical fixture
			require.NoError(t, mainDB.Delete(legacy).Error)   // pre-policy historical fixture
			listed := callLogHandler(t, GetUserLogs, 7, common.RoleCommonUser, "", 41)[0]
			require.Equal(t, 1, calls, "one page resolves repeated tokens in one batch")
			require.EqualValues(t, 8, listed["data"].(map[string]any)["total"])
			rows := listed["data"].(map[string]any)["items"].([]any)
			for _, item := range rows {
				row := item.(map[string]any)
				for _, field := range []string{"content", "ip", "username"} {
					require.Empty(t, row[field])
				}
				require.EqualValues(t, 0, row["channel"])
				for _, field := range []string{"request_id", "upstream_request_id", "billing_context_ref", "managed_subject_ref", "ManagementBillingContextRef", "ManagementSubjectRef"} {
					require.NotContains(t, row, field)
				}
				require.Equal(t, "fixture-model", row["model_name"])
				require.Equal(t, "charged-model", row["billing_product"])
				require.Equal(t, "charged-group", row["group"])
				require.NotContains(t, row["other"], "private")
				require.NotContains(t, row["other"], "search_request")
				var billing map[string]any
				require.NoError(t, common.UnmarshalJsonStr(row["other"].(string), &billing))
				require.Equal(t, "request", billing["billing_unit"])
				require.Equal(t, "tiered_expr", billing["billing_mode"])
				require.Equal(t, 0.00075, billing["fixed_price"])
				require.Equal(t, expression, billing["expr_b64"])
				require.Equal(t, "request", billing["matched_tier"])
				require.Equal(t, true, billing["is_task"])
				require.EqualValues(t, 2, billing["usage_facts"].(map[string]any)["image_count"])
				require.Len(t, billing["request_rules"], 1)
				require.Len(t, billing["tool_surcharges"], 1)
				require.EqualValues(t, 1250, billing["frt"])
				require.EqualValues(t, 40, row["metering"].(map[string]any)["cache_read_tokens"])
				if int(row["token_id"].(float64)) == internal.Id {
					require.Equal(t, internal.Name, row["token_name"])
					require.Equal(t, "Current member", row["attribution"].(map[string]any)["actor"].(map[string]any)["display_name"])
				} else {
					if int(row["token_id"].(float64)) == legacy.Id {
						require.Equal(t, legacy.Name, row["token_name"])
					} else if int(row["token_id"].(float64)) != external.Id {
						require.Empty(t, row["token_name"])
					}
				}
			}
			stat := callLogHandler(t, GetLogsSelfStat, 7, common.RoleCommonUser, "", 41)[0]
			require.EqualValues(t, 161, stat["data"].(map[string]any)["quota"])
			exported := callLogHandler(t, ExportUserLogs, 7, common.RoleAdminUser, "", 41)
			require.Len(t, exported, 9)
			require.Equal(t, 2, calls)
			for _, row := range exported[:8] {
				require.Empty(t, row["content"])
				require.NotContains(t, row["other"], "private")
				require.Contains(t, row["other"], `"frt":1250`)
				require.Contains(t, row["other"], expression)
				if int(row["token_id"].(float64)) == internal.Id {
					require.Equal(t, "Current member", row["attribution"].(map[string]any)["actor"].(map[string]any)["display_name"])
				}
			}
			playgroundNames := map[string]bool{}
			for _, row := range exported[:8] {
				if row["token_id"] == float64(0) {
					playgroundNames[row["attribution"].(map[string]any)["actor"].(map[string]any)["display_name"].(string)] = true
				}
			}
			require.Equal(t, map[string]bool{"Member A": true, "Current member": true}, playgroundNames)
			*account = *managedControllerAccount(managedMemberA)
			member := callLogHandler(t, GetUserLogs, 7, common.RoleCommonUser, "", 41)[0]
			require.EqualValues(t, 3, member["data"].(map[string]any)["total"])
			require.NotContains(t, fmt.Sprint(member), "Current member")
			memberStat := callLogHandler(t, GetLogsSelfStat, 7, common.RoleCommonUser, "", 41)[0]
			require.EqualValues(t, 15, memberStat["data"].(map[string]any)["quota"])
			memberExport := callLogHandler(t, ExportUserLogs, 7, common.RoleAdminUser, "", 41)
			require.Len(t, memberExport, 4)
			require.EqualValues(t, 3, memberExport[3]["data"].(map[string]any)["count"])
			for _, row := range memberExport[:3] {
				require.Equal(t, "Member A", row["attribution"].(map[string]any)["actor"].(map[string]any)["display_name"])
				require.NotContains(t, row, "billing_context_ref")
				require.NotContains(t, row, "managed_subject_ref")
			}
			*account = *managedControllerAccount("")
			selected := callLogHandler(t, GetUserLogs, 7, common.RoleCommonUser, "subject_ref="+managedMemberA, 41)[0]
			require.EqualValues(t, 3, selected["data"].(map[string]any)["total"])
			byAlias := callLogHandler(t, GetUserLogs, 7, common.RoleCommonUser, "token_name=Pilot", 41)[0]
			require.EqualValues(t, 1, byAlias["data"].(map[string]any)["total"])
			aliasStat := callLogHandler(t, GetLogsSelfStat, 7, common.RoleCommonUser, "token_name=Pilot", 41)[0]
			require.EqualValues(t, 3, aliasStat["data"].(map[string]any)["quota"])
			byName := callLogHandler(t, GetUserLogs, 7, common.RoleCommonUser, "token_name="+internal.Name, 41)[0]
			require.EqualValues(t, 2, byName["data"].(map[string]any)["total"])
			admin := callLogHandler(t, GetAllLogs, 7, common.RoleAdminUser, "token_name="+internal.Name)[0]
			require.Equal(t, admin["data"].(map[string]any)["items"].([]any)[0].(map[string]any)["token_name"],
				byName["data"].(map[string]any)["items"].([]any)[0].(map[string]any)["token_name"])
			query := fmt.Sprintf("token_id=%d", internal.Id)
			own := callLogHandler(t, GetUserLogs, 41, common.RoleCommonUser, query)[0]
			require.Contains(t, fmt.Sprint(own), "private research prompt")
			personal := callLogHandler(t, GetUserLogs, 7, common.RoleCommonUser, query+"&user_id=41")[0]
			require.EqualValues(t, 0, personal["data"].(map[string]any)["total"])
			require.NoError(t, mainDB.Delete(internal).Error) // pre-policy historical fixture
			historical := callLogHandler(t, GetUserLogs, 7, common.RoleCommonUser, query, 41)[0]
			require.EqualValues(t, 2, historical["data"].(map[string]any)["total"])
			require.NotContains(t, fmt.Sprint(historical), "private research prompt")
			require.Contains(t, fmt.Sprint(historical), "Current member")
			attributionStatus = http.StatusServiceUnavailable
			unavailable := callLogHandler(t, GetUserLogs, 7, common.RoleCommonUser, query, 41)[0]
			require.Equal(t, true, unavailable["success"])
			require.Contains(t, fmt.Sprint(unavailable), "unavailable")
			require.NotContains(t, fmt.Sprint(unavailable), "Current member")
			attributionStatus = http.StatusForbidden
			denied := callLogHandler(t, GetUserLogs, 7, common.RoleCommonUser, query, 41)[0]
			require.Equal(t, false, denied["success"])
			require.NotContains(t, denied, "data")

		})
	}
}

func exportedRequestIds(lines []map[string]any) []any {
	ids := make([]any, 0, len(lines))
	for _, line := range lines[:len(lines)-1] {
		ids = append(ids, line["request_id"])
	}
	return ids
}

// seedExportLogs stores logs of two users: three in the last hour and one
// from 400 days ago.
func seedExportLogs(t *testing.T, mainDB *gorm.DB, logDB *gorm.DB, now int64) {
	t.Helper()
	require.NoError(t, mainDB.Create(&model.Channel{Id: 9, Name: "primary"}).Error)
	logs := []model.Log{
		{UserId: 1, Username: "alice", CreatedAt: now - 3600, Type: model.LogTypeConsume, ModelName: "gpt-a", ChannelId: 9, Quota: 10, RequestId: "a-1", Other: `{"admin_info":{"use_channel":["9"]}}`},
		{UserId: 2, Username: "bob", CreatedAt: now - 1800, Type: model.LogTypeConsume, ModelName: "gpt-b", ChannelId: 9, Quota: 20, RequestId: "b-1"},
		{UserId: 1, Username: "alice", CreatedAt: now - 60, Type: model.LogTypeError, ModelName: "gpt-a", RequestId: "a-2"},
		{UserId: 1, Username: "alice", CreatedAt: now - 400*24*3600, Type: model.LogTypeConsume, ModelName: "gpt-a", RequestId: "a-old"},
	}
	for i := range logs {
		require.NoError(t, logDB.Create(&logs[i]).Error)
	}
}

func useLogExportDatabases(t *testing.T, mainDB *gorm.DB, logDB *gorm.DB, mainType common.DatabaseType, logType common.DatabaseType) {
	t.Helper()
	previousDB, previousLogDB := model.DB, model.LOG_DB
	previousMain, previousLog := common.MainDatabaseType(), common.LogDatabaseType()
	previousRedis, previousMemory := common.RedisEnabled, common.MemoryCacheEnabled
	model.DB, model.LOG_DB = mainDB, logDB
	common.SetDatabaseTypes(mainType, logType)
	common.RedisEnabled, common.MemoryCacheEnabled = false, false
	t.Setenv("LOG_SQL_DSN", "")
	master := common.IsMasterNode
	common.IsMasterNode = false
	err := model.InitLogDB()
	common.IsMasterNode = master
	require.NoError(t, err, "initialize dialect column quoting without migrating the fixture")
	model.LOG_DB = logDB
	common.SetLogDatabaseType(logType)
	t.Cleanup(func() {
		model.DB, model.LOG_DB = previousDB, previousLogDB
		common.SetDatabaseTypes(previousMain, previousLog)
		common.RedisEnabled, common.MemoryCacheEnabled = previousRedis, previousMemory
	})
}

func TestLogExportDatabaseMatrix(t *testing.T) {
	gin.SetMode(gin.TestMode)
	previousMaster := common.IsMasterNode
	common.IsMasterNode = true
	t.Cleanup(func() { common.IsMasterNode = previousMaster })
	for _, tc := range []struct {
		kind, env string
		typ       common.DatabaseType
	}{
		{"sqlite", "", common.DatabaseTypeSQLite},
		{"mysql", "AUDIT_MYSQL_DSN", common.DatabaseTypeMySQL},
		{"postgres", "AUDIT_POSTGRES_DSN", common.DatabaseTypePostgreSQL},
		{"clickhouse", "AUDIT_CLICKHOUSE_DSN", common.DatabaseTypeClickHouse},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			dsn := os.Getenv(tc.env)
			if tc.env != "" && dsn == "" {
				t.Skip(tc.env + " is not configured")
			}
			db, isolatedDSN := newAuditTestDatabase(t, tc.kind, dsn)
			mainDB, mainType := db, tc.typ
			if tc.kind == "clickhouse" {
				mainDB, _ = newAuditTestDatabase(t, "sqlite", "")
				mainType = common.DatabaseTypeSQLite
			}
			useLogExportDatabases(t, mainDB, db, mainType, tc.typ)
			require.NoError(t, mainDB.AutoMigrate(&model.Channel{}))
			if tc.kind == "clickhouse" {
				t.Setenv("LOG_SQL_DSN", isolatedDSN)
				require.NoError(t, model.InitLogDB())
			} else {
				require.NoError(t, db.AutoMigrate(&model.Log{}))
			}
			versionSQL := "SELECT version()"
			if tc.kind == "sqlite" {
				versionSQL = "SELECT sqlite_version()"
			}
			var version string
			require.NoError(t, model.LOG_DB.Raw(versionSQL).Scan(&version).Error)
			t.Logf("log database: %s %s", tc.kind, version)
			now := time.Now().Unix()
			seedExportLogs(t, mainDB, model.LOG_DB, now)
			query := fmt.Sprintf("start_timestamp=%d&end_timestamp=%d", now-2*24*3600, now+3600)

			listed := callLogHandler(t, GetUserLogs, 1, common.RoleCommonUser, query)[0]
			require.Equal(t, true, listed["success"])
			assert.EqualValues(t, 2, listed["data"].(map[string]any)["total"])
			listed = callLogHandler(t, GetAllLogs, 3, common.RoleAdminUser, query+"&username=alice")[0]
			require.Equal(t, true, listed["success"])
			assert.EqualValues(t, 2, listed["data"].(map[string]any)["total"])

			own := callLogHandler(t, ExportUserLogs, 1, common.RoleCommonUser, query)
			require.Len(t, own, 3)
			assert.Equal(t, []any{"a-2", "a-1"}, exportedRequestIds(own))
			assert.Equal(t, map[string]any{"success": true, "message": "", "data": map[string]any{"count": float64(2)}}, own[2])
			assert.Equal(t, float64(1), own[0]["id"], "user exports carry list positions, not row ids")
			assert.Empty(t, own[1]["channel_name"])
			assert.NotContains(t, own[1]["other"], "admin_info")

			all := callLogHandler(t, ExportAllLogs, 3, common.RoleAdminUser, query+"&model_name=gpt-%25")
			require.Len(t, all, 4)
			assert.Equal(t, []any{"a-2", "b-1", "a-1"}, exportedRequestIds(all))
			assert.Equal(t, "primary", all[2]["channel_name"])
			assert.Contains(t, all[2]["other"], "admin_info")
			assert.Equal(t, true, all[3]["success"])
		})
	}
}

func TestManagedReceiptKeepsPublishedDailyExport(t *testing.T) {
	owner, token := setupResponsesWSRequestTest(t)
	require.NoError(t, model.LOG_DB.AutoMigrate(&model.Log{}))
	today := time.Now().UTC().Truncate(24 * time.Hour).Unix()
	original := model.Log{UserId: owner.Id, TokenId: token.Id, BillingContextRef: "11111111-1111-4111-8111-111111111111",
		RequestId: common.NewRequestId(), ModelName: "export-model", Type: model.LogTypeConsume, CreatedAt: today - 2, Quota: 10}
	require.NoError(t, model.LOG_DB.Create(&original).Error)
	t.Cleanup(func() { require.NoError(t, model.LOG_DB.Delete(&original).Error) })
	scope := fmt.Sprintf("type=2&user_id=%d&token_id=%d&billing_context_ref=%s", owner.Id, token.Id, original.BillingContextRef)
	checkDays := func(phase string) {
		t.Helper()
		for _, day := range []struct {
			start int64
			count int
		}{{today - 86400, 1}, {today, 0}} {
			query := fmt.Sprintf("%s&start_timestamp=%d&end_timestamp=%d", scope, day.start, day.start+86399)
			report := callLogHandler(t, GetLogsStat, owner.Id, common.RoleAdminUser, query)[0]
			require.Equal(t, true, report["success"])
			assert.EqualValues(t, day.count*original.Quota, report["data"].(map[string]any)["quota"])
			rows := callLogHandler(t, ExportAllLogs, owner.Id, common.RoleAdminUser, query)
			require.Len(t, rows, day.count+1)
			assert.Equal(t, true, rows[day.count]["success"])
			assert.EqualValues(t, day.count, rows[day.count]["data"].(map[string]any)["count"])
			if day.count != 0 {
				assert.EqualValues(t, original.Id, rows[0]["id"])
				assert.EqualValues(t, original.Quota, rows[0]["quota"])
				assert.EqualValues(t, original.CreatedAt, rows[0]["created_at"])
			}
			t.Logf("%s UTC %s: report %v, exported %d rows, request IDs %v", phase,
				time.Unix(day.start, 0).UTC().Format(time.DateOnly), report["data"].(map[string]any)["quota"], len(rows)-1, exportedRequestIds(rows))
		}
	}
	checkDays("before")
	receipt := original
	receipt.ManagedSpendingMetered, receipt.UpstreamRequestId = true, "export-provider"
	receipt.RequestStartedAtUs = (today-120)*1_000_000 + 345
	created, err := model.PersistConsumeLogReceipt(&receipt)
	require.NoError(t, err)
	require.False(t, created)
	require.Equal(t, today-120, receipt.RequestStartedAt)
	checkDays("after")
	conflict := receipt
	conflict.RequestStartedAtUs++
	_, err = model.PersistConsumeLogReceipt(&conflict)
	require.ErrorIs(t, err, model.ErrModelExecutionConflict)
	detail := callLogHandler(t, GetAllLogs, owner.Id, common.RoleAdminUser, scope+"&policy_epoch=")[0]["data"].(map[string]any)
	require.EqualValues(t, 1, detail["total"])
	verified := detail["items"].([]any)[0].(map[string]any)
	assert.EqualValues(t, receipt.RequestStartedAtUs, verified["request_started_at_us"])
	assert.EqualValues(t, original.CreatedAt, verified["created_at"])
	require.NotNil(t, receipt.ReceiptUpdatedAt)
	assert.EqualValues(t, *receipt.ReceiptUpdatedAt, verified["receipt_updated_at"])
	activity := fmt.Sprintf("%s&activity=true&after_log_id=%d&page_after_log_id=0&completed_since_timestamp=%d",
		scope, original.Id, today)
	old := callLogHandler(t, GetLogsStat, owner.Id, common.RoleAdminUser, activity)[0]["data"].(map[string]any)
	assert.NotContains(t, old, "include_completion_periods")
	assert.Empty(t, old["groups"])
	updated := callLogHandler(t, GetLogsStat, owner.Id, common.RoleAdminUser, activity+"&include_completion_periods=true")[0]["data"].(map[string]any)
	assert.Equal(t, true, updated["include_completion_periods"])
	assert.EqualValues(t, original.Id, updated["next_log_id"])
	assert.Equal(t, []any{map[string]any{"policy_epoch": "", "model": original.ModelName,
		"from_timestamp": float64(original.CreatedAt), "to_timestamp": float64(original.CreatedAt)}}, updated["groups"])
	t.Logf("receipt activity: %s", common.GetJsonString(updated))
}

func TestLogExportRules(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, _ := newAuditTestDatabase(t, "sqlite", "")
	useLogExportDatabases(t, db, db, common.DatabaseTypeSQLite, common.DatabaseTypeSQLite)
	require.NoError(t, db.AutoMigrate(&model.Channel{}, &model.Log{}, &model.QuotaData{}))
	now := time.Now().Unix()
	seedExportLogs(t, db, db, now)
	logSetting := operation_setting.GetLogSetting()
	previousSetting := *logSetting
	t.Cleanup(func() { *logSetting = previousSetting })
	recent := fmt.Sprintf("start_timestamp=%d&end_timestamp=%d", now-2*24*3600, now)
	tooLong := fmt.Sprintf("start_timestamp=%d&end_timestamp=%d", now-366*24*3600, now)

	t.Run("time range", func(t *testing.T) {
		rejected := callLogHandler(t, ExportAllLogs, 3, common.RoleAdminUser, tooLong)
		require.Len(t, rejected, 1)
		assert.Equal(t, false, rejected[0]["success"])
		assert.Equal(t, "The time range cannot exceed {{days}} days", rejected[0]["message_key"])
		assert.Equal(t, map[string]any{"days": float64(365)}, rejected[0]["message_params"])

		assert.Equal(t, false, callLogHandler(t, GetUserLogs, 1, common.RoleCommonUser, tooLong)[0]["success"])
		assert.Equal(t, false, callLogHandler(t, GetLogsSelfStat, 1, common.RoleCommonUser, tooLong)[0]["success"])
		assert.Equal(t, true, callLogHandler(t, GetUserLogs, 3, common.RoleAdminUser, tooLong)[0]["success"], "administrators search their own logs without a limit")

		// The dashboard follows the same range instead of its old one-month limit.
		fortyDays := fmt.Sprintf("start_timestamp=%d&end_timestamp=%d", now-40*24*3600, now)
		for _, handler := range []gin.HandlerFunc{GetUserQuotaDates, GetUserFlowQuotaDates} {
			assert.Equal(t, "The time range cannot exceed {{days}} days", callLogHandler(t, handler, 1, common.RoleCommonUser, tooLong)[0]["message_key"])
			assert.Equal(t, true, callLogHandler(t, handler, 1, common.RoleCommonUser, fortyDays)[0]["success"])
		}

		// Without a start, a user's search reaches back the whole range.
		listed := callLogHandler(t, GetUserLogs, 1, common.RoleCommonUser, "")[0]
		assert.Equal(t, true, listed["success"])
		assert.EqualValues(t, 2, listed["data"].(map[string]any)["total"])

		logSetting.MaxRangeDays = 400
		assert.Equal(t, true, callLogHandler(t, GetUserLogs, 1, common.RoleCommonUser, tooLong)[0]["success"])
		logSetting.MaxRangeDays = previousSetting.MaxRangeDays
	})

	t.Run("user export switch", func(t *testing.T) {
		logSetting.UserExportEnabled = false
		t.Cleanup(func() { logSetting.UserExportEnabled = previousSetting.UserExportEnabled })
		disabled := callLogHandler(t, ExportUserLogs, 1, common.RoleCommonUser, recent)
		require.Len(t, disabled, 1)
		assert.Equal(t, "Log export is disabled", disabled[0]["message_key"])
		assert.Equal(t, true, callLogHandler(t, ExportUserLogs, 3, common.RoleAdminUser, recent)[0]["success"], "administrators export their own logs even when users cannot")
	})

	t.Run("one export per user", func(t *testing.T) {
		release, ok, err := service.AcquireLogExportLock(1)
		require.NoError(t, err)
		require.True(t, ok)
		busy := callLogHandler(t, ExportUserLogs, 1, common.RoleCommonUser, recent)
		require.Len(t, busy, 1)
		assert.Equal(t, "Another log export is running. Try again after it finishes.", busy[0]["message_key"])
		other := callLogHandler(t, ExportUserLogs, 2, common.RoleCommonUser, recent)
		assert.Equal(t, true, other[len(other)-1]["success"], "other users are not blocked")
		release()
		assert.Len(t, callLogHandler(t, ExportUserLogs, 1, common.RoleCommonUser, recent), 3)
	})
}

func TestAcquireLogExportLock(t *testing.T) {
	for _, useRedis := range []bool{false, true} {
		t.Run(fmt.Sprintf("redis=%v", useRedis), func(t *testing.T) {
			previousRedis, previousClient := common.RedisEnabled, common.RDB
			common.RedisEnabled = useRedis
			if useRedis {
				server := miniredis.RunT(t)
				common.RDB = redis.NewClient(&redis.Options{Addr: server.Addr()})
				require.NoError(t, common.RDB.Ping(context.Background()).Err())
			}
			t.Cleanup(func() { common.RedisEnabled, common.RDB = previousRedis, previousClient })

			release, ok, err := service.AcquireLogExportLock(1)
			require.NoError(t, err)
			require.True(t, ok)
			_, ok, err = service.AcquireLogExportLock(1)
			require.NoError(t, err)
			assert.False(t, ok, "a second export of the same user must wait")
			releaseOther, ok, err := service.AcquireLogExportLock(2)
			require.NoError(t, err)
			assert.True(t, ok)
			releaseOther()
			release()
			releaseAgain, ok, err := service.AcquireLogExportLock(1)
			require.NoError(t, err)
			assert.True(t, ok, "a finished export frees the user")
			releaseAgain()
		})
	}
}
