package controller

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

func GetManagedSpending(c *gin.Context) {
	if !requireManagedProvisioner(c) {
		return
	}
	owner, ownerErr := strconv.Atoi(c.Query("user_id"))
	token, tokenErr := strconv.Atoi(c.Query("token_id"))
	if ownerErr != nil || tokenErr != nil {
		c.AbortWithStatus(http.StatusBadRequest)
		return
	}
	target := model.ManagedSpendingTarget{UserID: owner, TokenID: token, BillingContextRef: c.Query("billing_context_ref")}
	projection, err := target.Read()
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

func writeManagedSpending(c *gin.Context, projection *model.ManagedSpendingProjection, err error) {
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
