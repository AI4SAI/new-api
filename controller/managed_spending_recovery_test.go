package controller

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/i18n"
	"github.com/QuantumNous/new-api/middleware"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/relaykit/types"
	"github.com/QuantumNous/new-api/setting/config"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// The relay process has no state in common with the recovery handler except
// its databases. Its supplier keeps two accepted requests open until it exits.
func TestManagedSpendingRequestsSurviveGatewayExit(t *testing.T) {
	if readyFile := os.Getenv("TEST_MANAGED_RELAY_READY_FILE"); readyFile != "" {
		common.IsMasterNode, common.MemoryCacheEnabled, common.RedisEnabled, common.BatchUpdateEnabled = false, false, false, false
		constant.CountToken, common.QuotaPerUnit = false, 500000
		common.SQLitePath = os.Getenv("TEST_MANAGED_RELAY_SQLITE_PATH")
		require.NoError(t, i18n.Init())
		require.NoError(t, model.InitDB())
		require.NoError(t, model.InitLogDB())
		require.NoError(t, config.GlobalConfig.LoadFromDB(map[string]string{
			"billing_setting.billing_mode":    `{"ws-billing":"tiered_expr"}`,
			"billing_setting.billing_expr":    `{"ws-billing":"tier(\"request\", fixed(0.002))"}`,
			"group_ratio_setting.group_ratio": `{"default":1}`,
		}))
		api := gin.New()
		api.Use(middleware.RequestId())
		api.POST("/v1/chat/completions", middleware.TokenAuth(), middleware.Distribute(), func(c *gin.Context) {
			Relay(c, types.RelayFormatOpenAI)
		})
		server := httptest.NewServer(api)
		defer server.Close()
		require.NoError(t, os.WriteFile(readyFile, []byte(server.URL), 0600))
		select {}
	}

	fixture := newResponsesWSBillingTest(t, `tier("request", fixed(0.002))`, nil)
	type supplierReceipt struct {
		reference string
		completed bool
		quota     int
	}
	entered, receipts := make(chan string, 2), make(chan supplierReceipt, 2)
	release := make(chan struct{})
	defer close(release)
	fixture.httpUpstream = func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Messages []struct{ Content string }
		}
		if err := common.DecodeJson(r.Body, &req); err != nil || len(req.Messages) == 0 {
			http.Error(w, "invalid test request", http.StatusBadRequest)
			return
		}
		reference := uuid.NewString()
		entered <- reference
		select {
		case <-r.Context().Done():
		case <-release:
			return
		}
		if req.Messages[0].Content == "complete" {
			_, _ = io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"done"}}],"usage":{"prompt_tokens":4,"completion_tokens":1,"total_tokens":5}}`)
			receipts <- supplierReceipt{reference: reference, completed: true, quota: 1000}
		} else {
			http.Error(w, "request cancelled", http.StatusServiceUnavailable)
			receipts <- supplierReceipt{reference: reference}
		}
	}
	require.NoError(t, model.DB.AutoMigrate(&model.ExternalIdentityClaim{}, &model.UserAccessToken{}, &model.ManagedSpendingRequest{}))
	require.NoError(t, model.LOG_DB.AutoMigrate(&model.AuditLog{}))
	suffix := common.GetUUID()[:12]
	payer := &model.User{Username: "recovery-" + suffix, AffCode: "p-" + suffix, Status: common.UserStatusEnabled,
		Role: common.RoleCommonUser, Group: "default", Quota: 100000, Setting: `{"billing_preference":"wallet_only"}`}
	require.NoError(t, model.DB.Create(payer).Error)
	t.Cleanup(func() { require.NoError(t, model.DB.Unscoped().Delete(payer).Error) })
	account := "org:" + uuid.NewString()
	require.NoError(t, model.ClaimExternalIdentityWithTx(model.DB, "managed-account", account, payer.Id))
	t.Cleanup(func() {
		require.NoError(t, model.DB.Where("user_id = ? AND subject = ?", payer.Id, account).Delete(&model.ExternalIdentityClaim{}).Error)
	})
	_, err := model.UpdateManagedExecution(model.ManagedExecutionUpdate{UserID: payer.Id, AccountRef: account, Revision: 1,
		ValidUntil: time.Now().Add(time.Hour).Unix(), PolicyEpoch: "1"})
	require.NoError(t, err)
	ref := uuid.NewString()
	token := &model.Token{UserId: payer.Id, Key: common.GetUUID(), Name: "recovery", RemainQuota: 10000, ExpiredTime: -1,
		Status: common.TokenStatusEnabled, BillingContextRef: &ref, BillingContextConfirmed: true, ManagedSubjectRef: uuid.NewString()}
	require.NoError(t, model.DB.Create(token).Error)
	t.Cleanup(func() {
		require.NoError(t, model.LOG_DB.Where("billing_context_ref = ?", ref).Delete(&model.Log{}).Error)
		require.NoError(t, model.DB.Where("billing_context_ref = ?", ref).Delete(&model.ManagedSpendingRequest{}).Error)
		require.NoError(t, model.DB.Unscoped().Delete(token).Error)
	})
	operator := &model.User{Username: "recovery-admin-" + suffix, AffCode: "a-" + suffix, Role: common.RoleRootUser,
		Status: common.UserStatusEnabled, AuthVersion: 1}
	require.NoError(t, model.DB.Create(operator).Error)
	t.Cleanup(func() { require.NoError(t, model.DB.Unscoped().Delete(operator).Error) })
	bearer, credential := createScopedAccessToken(t, operator.Id, 0, "user:write")
	t.Cleanup(func() { require.NoError(t, model.DB.Unscoped().Delete(credential).Error) })
	proof, proofFile := strings.Repeat("g", 48), filepath.Join(t.TempDir(), "provision")
	require.NoError(t, os.WriteFile(proofFile, []byte(proof), 0600))
	t.Setenv("MANAGED_ACCOUNT_PROVISION_KEY_FILE", proofFile)
	t.Setenv("MODEL_BILLING_INSTANCE_REF", "recovery-test")

	const endpoint = "/api/token/managed-spending"
	newAdmin := func() *gin.Engine {
		api := gin.New()
		api.Use(middleware.RequestId())
		routes := api.Group(endpoint, middleware.AdminAuth(), middleware.DisableCache())
		routes.GET("", GetManagedSpending)
		routes.PUT("", PutManagedSpending)
		routes.GET("/requests", GetManagedSpendingRequests)
		routes.PUT("/requests", ReconcileManagedSpendingRequest)
		return api
	}
	admin := newAdmin()
	identity := url.Values{"user_id": {strconv.Itoa(payer.Id)}, "token_id": {strconv.Itoa(token.Id)}, "billing_context_ref": {ref}}
	call := func(path string, body map[string]any, data any) {
		t.Helper()
		method := http.MethodGet
		var encoded []byte
		if body != nil {
			method = http.MethodPut
			body["user_id"], body["token_id"], body["billing_context_ref"] = payer.Id, token.Id, ref
			var err error
			encoded, err = common.Marshal(body)
			require.NoError(t, err)
		}
		request := httptest.NewRequest(method, endpoint+path, bytes.NewReader(encoded))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer "+bearer)
		request.Header.Set("X-Managed-Provisioning-Key", proof)
		w := httptest.NewRecorder()
		admin.ServeHTTP(w, request)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var envelope struct {
			Success bool              `json:"success"`
			Data    common.RawMessage `json:"data"`
		}
		require.NoError(t, common.Unmarshal(w.Body.Bytes(), &envelope))
		require.True(t, envelope.Success, w.Body.String())
		require.NoError(t, common.Unmarshal(envelope.Data, data))
	}
	open := func() []model.ManagedSpendingRequest {
		t.Helper()
		var response struct {
			Rows []model.ManagedSpendingRequest
		}
		call("/requests?"+identity.Encode(), nil, &response)
		return response.Rows
	}
	var events []map[string]any
	check := func(phase string, revision, used, pending int64) {
		t.Helper()
		var projection model.ManagedSpendingProjection
		call("?"+identity.Encode(), nil, &projection)
		require.Equal(t, revision, projection.Revision)
		require.Equal(t, used, projection.UsedQuota)
		require.Equal(t, pending, projection.InFlightQuota)
		events = append(events, map[string]any{"phase": phase, "receipt": projection})
	}

	exe, err := os.Executable()
	require.NoError(t, err)
	ready := filepath.Join(t.TempDir(), "relay-url")
	child := exec.Command(exe, "-test.run=^TestManagedSpendingRequestsSurviveGatewayExit$", "-test.timeout=90s")
	child.Env = append(os.Environ(), "TEST_MANAGED_RELAY_READY_FILE="+ready, "TEST_MANAGED_RELAY_SQLITE_PATH="+common.SQLitePath)
	var diagnostics bytes.Buffer
	child.Stdout, child.Stderr = &diagnostics, &diagnostics
	require.NoError(t, child.Start())
	t.Cleanup(func() {
		if child.ProcessState == nil {
			_ = child.Process.Kill()
			_ = child.Wait()
		}
		if t.Failed() {
			t.Log(diagnostics.String())
		}
	})
	var relayURL string
	require.Eventually(t, func() bool {
		data, err := os.ReadFile(ready)
		relayURL = string(data)
		return err == nil && strings.HasPrefix(relayURL, "http://")
	}, 15*time.Second, 10*time.Millisecond)
	exited := make(chan error, 2)
	dispatch := func(content string) string {
		t.Helper()
		request, err := http.NewRequest(http.MethodPost, relayURL+"/v1/chat/completions",
			strings.NewReader(fmt.Sprintf(`{"model":"ws-billing","messages":[{"role":"user","content":%q}]}`, content)))
		require.NoError(t, err)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer sk-"+token.Key)
		go func() {
			resp, err := http.DefaultClient.Do(request)
			if err == nil {
				resp.Body.Close()
				err = fmt.Errorf("relay already returned HTTP %d", resp.StatusCode)
			}
			exited <- err
		}()
		select {
		case reference := <-entered:
			return reference
		case err := <-exited:
			t.Fatal(err)
		case <-time.After(10 * time.Second):
			t.Fatal("supplier did not receive the quoted request")
		}
		return ""
	}
	firstEvidence := dispatch("complete")
	pending := open()
	require.Len(t, pending, 1)
	first := pending[0].RequestID
	secondEvidence := dispatch("cancel")
	pending = open()
	require.Len(t, pending, 2)
	var second string
	for _, request := range pending {
		require.Equal(t, "pending", request.Status)
		require.Equal(t, 1000, request.QuoteQuota)
		require.Equal(t, token.Id, request.TokenID)
		if request.RequestID != first {
			second = request.RequestID
		}
	}
	require.NotEmpty(t, first)
	require.NotEmpty(t, second)
	check("rev0", 0, 0, 2000)
	var sealed model.ManagedSpendingProjection
	call("", map[string]any{"expected_revision": 0, "revision": 1, "ceiling_quota": 0}, &sealed)
	check("sealed", 1, 0, 2000)
	require.NoError(t, child.Process.Kill())
	require.Error(t, child.Wait())
	for range 2 {
		select {
		case <-exited:
		case <-time.After(5 * time.Second):
			t.Fatal("the terminated relay still has an HTTP client waiting")
		}
	}
	evidence := make(map[string]supplierReceipt)
	for range 2 {
		select {
		case record := <-receipts:
			evidence[record.reference] = record
		case <-time.After(5 * time.Second):
			t.Fatal("supplier did not return the request outcome")
		}
	}
	require.True(t, evidence[firstEvidence].completed)
	require.Equal(t, 1000, evidence[firstEvidence].quota)
	require.Equal(t, secondEvidence, evidence[secondEvidence].reference)
	require.False(t, evidence[secondEvidence].completed)

	admin = newAdmin()
	for _, id := range []string{first, second} {
		var request model.ManagedSpendingRequest
		call("/requests?"+identity.Encode()+"&request_id="+url.QueryEscape(id), nil, &request)
		require.Equal(t, "pending", request.Status)
		require.Equal(t, id, request.RequestID)
	}
	complete := func(id string, record supplierReceipt, status string) {
		t.Helper()
		decision := map[string]any{"request_id": id, "action": "refund", "evidence_ref": record.reference}
		if record.completed {
			decision["action"], decision["charged_quota"] = "settle", record.quota
		}
		var row model.ManagedSpendingRequest
		call("/requests", decision, &row)
		require.Equal(t, id, row.RequestID)
		require.Equal(t, status, row.Status)
	}
	complete(first, evidence[firstEvidence], "settled")
	check("A-paid", 1, 1000, 1000)
	var entry model.Log
	require.NoError(t, model.LOG_DB.Where("billing_context_ref = ? AND request_id = ? AND type = ?", ref, first, model.LogTypeConsume).Take(&entry).Error)
	require.True(t, entry.ManagedSpendingMetered)
	require.Equal(t, 1000, entry.Quota)
	require.Positive(t, entry.RequestStartedAtUs)
	events = append(events, map[string]any{"phase": "A-logged", "log": map[string]any{
		"id": entry.Id, "request_id": entry.RequestId, "request_started_at_us": entry.RequestStartedAtUs,
		"quota": entry.Quota, "managed_spending_metered": entry.ManagedSpendingMetered, "billing_context_ref": ref}})
	complete(first, evidence[firstEvidence], "settled")
	check("A-retry", 1, 1000, 1000)
	complete(second, evidence[secondEvidence], "refunded")
	check("B-refunded", 1, 1000, 0)
	complete(second, evidence[secondEvidence], "refunded")
	check("B-retry", 1, 1000, 0)
	require.Empty(t, open())
	require.NoError(t, model.DB.First(payer, payer.Id).Error)
	require.NoError(t, model.DB.First(token, token.Id).Error)
	require.Equal(t, 99000, payer.Quota)
	require.Equal(t, 9000, token.RemainQuota)
	require.Equal(t, 1000, token.UsedQuota)
	total, err := model.SumUsedQuota(model.LogTypeConsume, 0, 0, "", "", "", 0, "",
		model.LogFilter{UserID: &payer.Id, TokenID: &token.Id, BillingContextRef: &ref})
	require.NoError(t, err)
	require.EqualValues(t, 1, total.RequestCount)
	require.Equal(t, 1000, total.Quota)
	require.NotNil(t, total.ManagedSpendingQuota)
	require.EqualValues(t, 1000, *total.ManagedSpendingQuota)
	trace, err := common.Marshal(map[string]any{"limit_quota": 2000, "probe_quote": 1000, "events": events})
	require.NoError(t, err)
	t.Logf("managed request recovery receipts %s", trace)
}
