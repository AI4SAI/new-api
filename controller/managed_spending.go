package controller

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"unicode"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

func GetManagedSpending(c *gin.Context) {
	if !requireManagedProvisioner(c) {
		return
	}
	target := managedSpendingQuery(c)
	projection, err := target.Read()
	if err == nil {
		err = target.RecoverSettledLogs()
	}
	writeManagedSpending(c, projection, err)
}

func PutManagedSpending(c *gin.Context) {
	if !requireManagedProvisioner(c) {
		return
	}
	var request struct {
		model.ManagedSpendingTarget
		ExpectedRevision *int64            `json:"expected_revision"`
		Revision         int64             `json:"revision"`
		CeilingQuota     common.RawMessage `json:"ceiling_quota"`
	}
	var ceiling *int64
	if common.DecodeJson(c.Request.Body, &request) != nil || request.ExpectedRevision == nil || len(request.CeilingQuota) == 0 ||
		common.Unmarshal(request.CeilingQuota, &ceiling) != nil {
		c.AbortWithStatus(http.StatusBadRequest)
		return
	}
	projection, err := request.Apply(*request.ExpectedRevision, request.Revision, ceiling)
	if err == nil {
		recordManageAuditFor(c, request.UserID, "token.update", map[string]any{"token_id": request.TokenID, "spending_revision": request.Revision})
	}
	writeManagedSpending(c, projection, err)
}

func managedSpendingQuery(c *gin.Context) model.ManagedSpendingTarget {
	owner, _ := strconv.Atoi(c.Query("user_id"))
	token, _ := strconv.Atoi(c.Query("token_id"))
	return model.ManagedSpendingTarget{UserID: owner, TokenID: token, BillingContextRef: c.Query("billing_context_ref")}
}

func GetManagedSpendingRequests(c *gin.Context) {
	if !requireManagedProvisioner(c) {
		return
	}
	target := managedSpendingQuery(c)
	if requestID, provided := c.GetQuery("request_id"); provided {
		row, err := model.ReadManagedWalletRequest(target, requestID)
		writeManagedSpending(c, row, err)
		return
	}
	limit, err := strconv.Atoi(c.DefaultQuery("limit", "50"))
	if err != nil {
		c.AbortWithStatus(http.StatusBadRequest)
		return
	}
	rows, err := model.ListManagedWalletRequests(target, c.Query("after"), limit)
	next := ""
	if len(rows) > 0 && len(rows) == limit {
		next = rows[len(rows)-1].RequestID
	}
	writeManagedSpending(c, gin.H{"rows": rows, "next_cursor": next}, err)
}

func ReconcileManagedSpendingRequest(c *gin.Context) {
	if !requireManagedProvisioner(c) {
		return
	}
	var request struct {
		model.ManagedSpendingTarget
		RequestID    string `json:"request_id"`
		Action       string `json:"action"`
		EvidenceRef  string `json:"evidence_ref"`
		ChargedQuota *int   `json:"charged_quota"`
	}
	if common.DecodeJson(c.Request.Body, &request) != nil || len(request.EvidenceRef) > 128 ||
		strings.IndexFunc(request.EvidenceRef, unicode.IsControl) >= 0 ||
		(request.Action != "replay_log" && strings.TrimSpace(request.EvidenceRef) == "") {
		c.AbortWithStatus(http.StatusBadRequest)
		return
	}
	target, id := request.ManagedSpendingTarget, request.RequestID
	var err error
	switch {
	case request.Action == "settle" && request.ChargedQuota != nil:
		_, err = model.SettleManagedWalletRequest(target, id, *request.ChargedQuota, nil)
	case request.Action == "refund" && request.ChargedQuota == nil:
		_, err = model.RefundManagedWalletRequest(target, id)
	case request.Action == "replay_log" && request.ChargedQuota == nil:
	default:
		c.AbortWithStatus(http.StatusBadRequest)
		return
	}
	if err == nil {
		recordManageAuditFor(c, target.UserID, "token.update", map[string]any{"token_id": target.TokenID,
			"request_id": id, "action": request.Action, "charged_quota": request.ChargedQuota, "evidence_ref": request.EvidenceRef})
		if request.Action != "refund" {
			err = model.RecoverManagedWalletLog(target, id)
		}
	}
	if err != nil {
		writeManagedSpending(c, nil, err)
		return
	}
	row, err := model.ReadManagedWalletRequest(target, id)
	writeManagedSpending(c, row, err)
}

func writeManagedSpending(c *gin.Context, projection any, err error) {
	if err == nil {
		common.ApiSuccess(c, projection)
		return
	}
	status, code := http.StatusServiceUnavailable, "spending_projection_pending"
	switch {
	case errors.Is(err, model.ErrModelExecutionInvalid):
		status, code = http.StatusBadRequest, "invalid_spending_projection"
	case errors.Is(err, model.ErrModelExecutionConflict):
		status, code = http.StatusConflict, "spending_projection_conflict"
	case errors.Is(err, gorm.ErrRecordNotFound):
		status, code = http.StatusNotFound, "managed_token_not_found"
	}
	c.JSON(status, gin.H{"success": false, "code": code})
}
