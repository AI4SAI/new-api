package controller

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/i18n"
	"github.com/QuantumNous/new-api/middleware"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/relaykit/types"
	"github.com/QuantumNous/new-api/setting/config"
	"github.com/QuantumNous/new-api/setting/operation_setting"
	"github.com/QuantumNous/new-api/setting/ratio_setting"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestManagedSpendingControlsExistingAndReplacementKeysAtRelay(t *testing.T) {
	require.NoError(t, i18n.Init())
	fixture := newResponsesWSBillingTest(t, `tier("request", fixed(0.002))`, nil)
	var calls atomic.Int32
	fixture.httpUpstream = func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"completion","object":"chat.completion","model":"gpt-4o","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":4,"completion_tokens":1,"total_tokens":5}}`)
	}
	require.NoError(t, model.DB.AutoMigrate(&model.ExternalIdentityClaim{}, &model.UserAccessToken{}, &model.ManagedSpendingRequest{}))
	require.NoError(t, model.LOG_DB.AutoMigrate(&model.AuditLog{}))
	suffix := common.GetUUID()[:16]
	payer := model.User{Username: "spending-owner-" + suffix, AffCode: "o-" + suffix, Role: common.RoleCommonUser,
		Status: common.UserStatusEnabled, Group: "default", Quota: 100000, AuthVersion: 1, Setting: `{"billing_preference":"wallet_only"}`}
	require.NoError(t, model.DB.Create(&payer).Error)
	t.Cleanup(func() { require.NoError(t, model.DB.Unscoped().Delete(&payer).Error) })
	ownerID := payer.Id
	account := "org:" + uuid.NewString()
	require.NoError(t, model.ClaimExternalIdentityWithTx(model.DB, "managed-account", account, ownerID))
	t.Cleanup(func() {
		require.NoError(t, model.DB.Where("provider = ? AND subject = ? AND user_id = ?", "managed-account", account, ownerID).Delete(&model.ExternalIdentityClaim{}).Error)
	})
	_, err := model.UpdateManagedExecution(model.ManagedExecutionUpdate{UserID: ownerID, AccountRef: account,
		Revision: 1, ValidUntil: time.Now().Add(time.Hour).Unix(), PolicyEpoch: "1"})
	require.NoError(t, err)
	firstSubject, secondSubject := uuid.NewString(), uuid.NewString()
	t.Setenv("MODEL_BILLING_INSTANCE_REF", "spending-test")
	provisionKey := strings.Repeat("t", 48)
	keyFile := filepath.Join(t.TempDir(), "provision")
	require.NoError(t, os.WriteFile(keyFile, []byte(provisionKey), 0600))
	t.Setenv("MANAGED_ACCOUNT_PROVISION_KEY_FILE", keyFile)
	operator := model.User{Username: "spending-root-" + suffix, AffCode: "r-" + suffix, Role: common.RoleRootUser, Status: common.UserStatusEnabled, AuthVersion: 1}
	require.NoError(t, model.DB.Create(&operator).Error)
	t.Cleanup(func() { require.NoError(t, model.DB.Unscoped().Delete(&operator).Error) })
	credential, pat := createScopedAccessToken(t, operator.Id, 0, "user:write")
	t.Cleanup(func() { require.NoError(t, model.DB.Unscoped().Delete(pat).Error) })

	const endpoint = "/api/token/managed-spending"
	api := gin.New()
	api.Use(middleware.RequestId())
	admin := api.Group(endpoint, middleware.AdminAuth(), middleware.DisableCache())
	admin.GET("", GetManagedSpending)
	admin.PUT("", PutManagedSpending)
	api.POST("/v1/chat/completions", middleware.TokenAuth(), middleware.ModelRequestRateLimit(), middleware.Distribute(), func(c *gin.Context) {
		Relay(c, types.RelayFormatOpenAI)
	})
	call := func(method, path, body, bearer, proof string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer "+bearer)
		request.Header.Set("X-Managed-Provisioning-Key", proof)
		response := httptest.NewRecorder()
		api.ServeHTTP(response, request)
		return response
	}
	apply := func(token *model.Token, expected, revision int, ceiling any, proof string, status int) {
		t.Helper()
		body, err := common.Marshal(map[string]any{"user_id": ownerID, "token_id": token.Id, "billing_context_ref": *token.BillingContextRef,
			"expected_revision": expected, "revision": revision, "ceiling_quota": ceiling})
		require.NoError(t, err)
		response := call(http.MethodPut, endpoint, string(body), credential, proof)
		require.Equal(t, status, response.Code, response.Body.String())
	}
	read := func(token *model.Token) model.ManagedSpendingProjection {
		t.Helper()
		path := fmt.Sprintf("%s?user_id=%d&token_id=%d&billing_context_ref=%s", endpoint, ownerID, token.Id, *token.BillingContextRef)
		response := call(http.MethodGet, path, "", credential, provisionKey)
		require.Equal(t, http.StatusOK, response.Code, response.Body.String())
		var receipt struct {
			Success bool                            `json:"success"`
			Data    model.ManagedSpendingProjection `json:"data"`
		}
		require.NoError(t, common.Unmarshal(response.Body.Bytes(), &receipt))
		require.True(t, receipt.Success)
		assert.Equal(t, ownerID, receipt.Data.UserID)
		assert.Equal(t, token.Id, receipt.Data.TokenID)
		assert.Equal(t, *token.BillingContextRef, receipt.Data.BillingContextRef)
		return receipt.Data
	}
	relay := func(token *model.Token, status int, received int32) {
		t.Helper()
		response := call(http.MethodPost, "/v1/chat/completions", `{"model":"ws-billing","messages":[{"role":"user","content":"hello"}]}`, "sk-"+token.Key, "")
		require.Equal(t, status, response.Code, response.Body.String())
		assert.Equal(t, received, calls.Load(), "only accepted requests may reach the supplier")
	}
	newKey := func(name string) *model.Token {
		t.Helper()
		ref := uuid.NewString()
		token := &model.Token{UserId: ownerID, Name: name, Key: common.GetUUID(),
			BillingContextRef: &ref, CreationRequestSHA: strings.Repeat("a", 64), ExpiredTime: -1, RemainQuota: 10000}
		require.NoError(t, token.InsertPendingBillingToken())
		t.Cleanup(func() {
			require.NoError(t, model.LOG_DB.Where("token_id = ?", token.Id).Delete(&model.Log{}).Error)
			require.NoError(t, model.DB.Unscoped().Delete(token).Error)
		})
		return token
	}

	original := newKey("original")
	require.NoError(t, original.ConfirmBillingContext(firstSubject))
	anonymous := call(http.MethodGet, fmt.Sprintf("%s?user_id=%d&token_id=%d&billing_context_ref=%s", endpoint,
		ownerID, original.Id, *original.BillingContextRef), "", "", "")
	require.Equal(t, http.StatusUnauthorized, anonymous.Code)
	apply(original, 0, 1, 1000, "", http.StatusForbidden)
	assert.Zero(t, read(original).Revision)
	apply(original, 0, 1, 1000, provisionKey, http.StatusOK)
	relay(original, http.StatusOK, 1)
	spent := read(original)
	require.NotNil(t, spent.CeilingQuota)
	assert.EqualValues(t, 1000, *spent.CeilingQuota)
	assert.EqualValues(t, 1000, spent.UsedQuota)
	assert.Zero(t, spent.InFlightQuota)
	apply(original, 0, 1, 1000, provisionKey, http.StatusOK)
	apply(original, 0, 1, 2000, provisionKey, http.StatusConflict)
	relay(original, http.StatusForbidden, 1)

	replacement := newKey("replacement")
	apply(replacement, 0, 1, 0, provisionKey, http.StatusOK)
	require.NoError(t, replacement.ConfirmBillingContext(firstSubject))
	relay(replacement, http.StatusForbidden, 1)
	unrelated := newKey("other-assignee")
	require.NoError(t, unrelated.ConfirmBillingContext(secondSubject))
	relay(unrelated, http.StatusOK, 2)

	apply(original, 1, 2, 2000, provisionKey, http.StatusOK)
	relay(original, http.StatusOK, 3)
	relay(original, http.StatusForbidden, 3)
	scope := model.ManagedResourceScope{OwnerID: ownerID, ActorID: 7, SubjectRef: firstSubject, Restricted: true}
	userKey, err := scope.GetToken(original.Id)
	require.NoError(t, err)
	userKey.Status = common.TokenStatusDisabled
	require.NoError(t, userKey.SelectUpdate())
	apply(original, 2, 3, nil, provisionKey, http.StatusOK)
	preserved := read(original)
	assert.Nil(t, preserved.CeilingQuota)
	assert.Equal(t, common.TokenStatusDisabled, preserved.TokenStatus)
	assert.EqualValues(t, 2000, preserved.UsedQuota)
	relay(original, http.StatusUnauthorized, 3)
	apply(replacement, 1, 2, 1000, provisionKey, http.StatusOK)
	relay(replacement, http.StatusOK, 4)
	relay(unrelated, http.StatusOK, 5)

	t.Run("free model and priced tool", func(t *testing.T) {
		previousPrices := ratio_setting.ModelPrice2JSONString()
		t.Cleanup(func() { require.NoError(t, ratio_setting.UpdateModelPriceByJSONString(previousPrices)) })
		require.NoError(t, config.GlobalConfig.LoadFromDB(map[string]string{"billing_setting.billing_mode": `{"ws-billing":"ratio"}`}))
		require.NoError(t, ratio_setting.UpdateModelPriceByJSONString(`{"ws-billing":0}`))
		operation_setting.SetToolPriceForTest("lookup_reference", 2) // 1,000 quota units per call
		t.Cleanup(func() { operation_setting.DeleteToolPriceForTest("lookup_reference") })
		token := newKey("tool-reader")
		require.NoError(t, token.ConfirmBillingContext(firstSubject))
		apply(token, 0, 1, 0, provisionKey, http.StatusOK)
		var toolCalls atomic.Int32
		previousUpstream := fixture.httpUpstream
		t.Cleanup(func() { fixture.httpUpstream = previousUpstream })
		fixture.httpUpstream = func(w http.ResponseWriter, r *http.Request) {
			var body struct{ Tools []struct{ Type string } }
			if err := common.DecodeJson(r.Body, &body); err != nil {
				http.Error(w, "invalid upstream request", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			toolCalls.Add(1)
			if len(body.Tools) == 0 {
				_, _ = io.WriteString(w, `{"id":"completion","object":"chat.completion","choices":[{"message":{"role":"assistant","content":"ready"},"finish_reason":"stop"}],"usage":{"prompt_tokens":4,"completion_tokens":1,"total_tokens":5}}`)
				return
			}
			_, _ = io.WriteString(w, `{"id":"completion","object":"chat.completion","choices":[{"message":{"role":"assistant","tool_calls":[{"id":"t1","type":"function","function":{"name":"lookup_reference","arguments":"{}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":4,"completion_tokens":1,"total_tokens":5}}`)
		}
		const withTool = `{"model":"ws-billing","messages":[{"role":"user","content":"Find a reference"}],"tools":[{"type":"function","function":{"name":"lookup_reference","parameters":{"type":"object"}}}]}`
		infer := func(body string, status int, reached int32) {
			t.Helper()
			resp := call(http.MethodPost, "/v1/chat/completions", body, "sk-"+token.Key, "")
			require.Equal(t, status, resp.Code, resp.Body.String())
			require.Equal(t, reached, toolCalls.Load())
		}
		infer(`{"model":"ws-billing","messages":[{"role":"user","content":"hello"}]}`, http.StatusOK, 1)
		infer(withTool, http.StatusForbidden, 1)
		apply(token, 1, 2, 999, provisionKey, http.StatusOK)
		infer(withTool, http.StatusForbidden, 1)
		apply(token, 2, 3, 1000, provisionKey, http.StatusOK)
		infer(withTool, http.StatusOK, 2)
		assert.EqualValues(t, 1000, read(token).UsedQuota)
		infer(withTool, http.StatusForbidden, 2)

		require.NoError(t, model.DB.AutoMigrate(&model.SubscriptionPlan{}, &model.UserSubscription{}, &model.SubscriptionPreConsumeRecord{}))
		plan := model.SubscriptionPlan{Title: "tool allowance", TotalAmount: 2000, QuotaResetPeriod: model.SubscriptionResetNever}
		require.NoError(t, model.DB.Create(&plan).Error)
		sub := model.UserSubscription{UserId: ownerID, PlanId: plan.Id, Status: "active", AmountTotal: 2000,
			StartTime: time.Now().Unix(), EndTime: time.Now().Add(time.Hour).Unix()}
		require.NoError(t, model.DB.Create(&sub).Error)
		t.Cleanup(func() {
			require.NoError(t, model.DB.Where("user_id = ?", ownerID).Delete(&model.SubscriptionPreConsumeRecord{}).Error)
			require.NoError(t, model.DB.Delete(&sub).Error)
			require.NoError(t, model.DB.Delete(&plan).Error)
			model.InvalidateSubscriptionPlanCache(plan.Id)
		})
		preference := payer.GetSetting()
		preference.BillingPreference = "subscription_only"
		require.NoError(t, model.UpdateUserSetting(ownerID, preference))
		balance, err := model.GetUserQuota(ownerID, true)
		require.NoError(t, err)
		infer(withTool, http.StatusOK, 3)
		after, err := model.GetUserQuota(ownerID, true)
		require.NoError(t, err)
		assert.Equal(t, balance, after)
		require.NoError(t, model.DB.First(&sub, sub.Id).Error)
		assert.EqualValues(t, 1000, sub.AmountUsed)
		assert.EqualValues(t, 1000, read(token).UsedQuota)
	})
}
