package controller

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/i18n"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/service"
	"github.com/QuantumNous/new-api/setting/operation_setting"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// logFilterFromQuery reads the log search shared by the log list and the log
// export. Username and channel are read only for administrators.
func logFilterFromQuery(c *gin.Context, admin bool) model.LogFilter {
	logType, _ := strconv.Atoi(c.Query("type"))
	startTimestamp, _ := strconv.ParseInt(c.Query("start_timestamp"), 10, 64)
	endTimestamp, _ := strconv.ParseInt(c.Query("end_timestamp"), 10, 64)
	filter := model.LogFilter{
		Type:              logType,
		StartTimestamp:    startTimestamp,
		EndTimestamp:      endTimestamp,
		ModelName:         c.Query("model_name"),
		TokenName:         c.Query("token_name"),
		Group:             c.Query("group"),
		RequestId:         c.Query("request_id"),
		UpstreamRequestId: c.Query("upstream_request_id"),
	}
	if admin {
		filter.Username = c.Query("username")
		filter.Channel, _ = strconv.Atoi(c.Query("channel"))
		filter.BillingProduct = c.Query("billing_product")
		if c.Query("user_id") != "" {
			id, err := strconv.Atoi(c.Query("user_id"))
			if err != nil || id <= 0 {
				id = -1
			}
			filter.UserID = &id
		}
	}
	if c.Query("token_id") != "" {
		id, err := strconv.Atoi(c.Query("token_id"))
		if err != nil || id < 0 {
			id = -1
		}
		filter.TokenID = &id
	}
	if value, exists := c.GetQuery("billing_context_ref"); exists {
		filter.BillingContextRef = &value
	}
	if epochs, exists := c.Request.URL.Query()["policy_epoch"]; exists && len(epochs) == 1 {
		filter.BillingPolicyEpoch = &epochs[0]
	}
	if service.ManagementAccount(c) != nil {
		value, _ := c.Get("management_token_visibility")
		visibility, _ := value.(map[int]model.TokenLogVisibility)
		if visibility == nil {
			visibility = map[int]model.TokenLogVisibility{}
		}
		filter.TokenVisibility = visibility
		scope := service.ManagementResourceScope(c)
		owner := scope.OwnerID
		filter.UserID = &owner
		filter.ResourceScope = &scope
	}
	return filter
}

// limitLogTimeRange returns the start of a log or dashboard search kept within
// the longest log time range. A missing start reaches back the whole range, and
// time after now does not count toward it.
func limitLogTimeRange(startTimestamp int64, endTimestamp int64) (int64, error) {
	maxRange := operation_setting.GetLogSetting().MaxRangeSeconds()
	end := common.GetTimestamp()
	if endTimestamp != 0 {
		end = min(end, endTimestamp)
	}
	if startTimestamp == 0 {
		return end - maxRange, nil
	}
	if end-startTimestamp > maxRange {
		return 0, common.NewMessage("The time range cannot exceed {{days}} days", map[string]any{"days": maxRange / (24 * 60 * 60)})
	}
	return startTimestamp, nil
}

func GetAllLogs(c *gin.Context) {
	pageInfo := common.GetPageQuery(c)
	logs, total, err := model.GetAllLogs(logFilterFromQuery(c, true), pageInfo.GetStartIdx(), pageInfo.GetPageSize())
	if err != nil {
		common.ApiError(c, err)
		return
	}
	if c.GetInt("role") < common.RoleRootUser {
		model.FormatAdminLogs(logs)
	} else {
		model.FormatRootLogs(logs)
	}
	pageInfo.SetTotal(int(total))
	pageInfo.SetItems(logs)
	common.ApiSuccess(c, pageInfo)
	return
}

func GetUserLogs(c *gin.Context) {
	pageInfo := common.GetPageQuery(c)
	filter := logFilterFromQuery(c, false)
	if c.GetInt("role") < common.RoleAdminUser {
		startTimestamp, err := limitLogTimeRange(filter.StartTimestamp, filter.EndTimestamp)
		if err != nil {
			common.ApiError(c, err)
			return
		}
		filter.StartTimestamp = startTimestamp
	}
	logs, total, err := model.GetUserLogs(service.ManagementResourceScope(c).OwnerID, filter, pageInfo.GetStartIdx(), pageInfo.GetPageSize())
	if err != nil {
		managedTokenError(c, err)
		return
	}
	items, err := presentUsageLogPage(c, logs, filter.TokenVisibility)
	if err != nil {
		common.ApiErrorStatus(c, http.StatusForbidden, common.NewMessage("Managed account access is unavailable"))
		return
	}
	pageInfo.SetTotal(int(total))
	pageInfo.SetItems(items)
	common.ApiSuccess(c, pageInfo)
	return
}

type usageLogResponse struct {
	*model.Log
	Attribution *service.ManagedKeyAttribution `json:"attribution,omitempty"`
}

// Reuse key attribution for the already-authorized page, including retired keys.
// The stored name, billing facts and private-log projection remain unchanged.
func presentUsageLogPage(c *gin.Context, logs []*model.Log, visibility map[int]model.TokenLogVisibility) ([]usageLogResponse, error) {
	items := make([]usageLogResponse, len(logs))
	references := []service.ManagedContextReference{}
	seen := make(map[string]int)
	for i, log := range logs {
		items[i].Log = log
		contextRef := log.ManagementBillingContextRef
		if service.ManagementAccount(c) != nil && contextRef != "" {
			items[i].Attribution = &service.ManagedKeyAttribution{State: "unavailable"}
			if previous, exists := seen[contextRef]; exists && previous != log.TokenId {
				return nil, service.ErrManagedAccountDenied
			} else if !exists {
				references = append(references, service.ManagedContextReference{TokenID: log.TokenId, ContextRef: contextRef})
				seen[contextRef] = log.TokenId
			}
		}
	}
	attributions, err := service.ReadManagedContextAttributions(c, references)
	if errors.Is(err, service.ErrManagedAccountDenied) {
		return nil, err
	}
	if err != nil {
		common.SysError(common.LogText("managed key attribution unavailable"))
	}
	for i := range items {
		if attribution := attributions[items[i].ManagementBillingContextRef]; attribution != nil {
			items[i].Attribution = attribution
		}
	}
	return items, nil
}

// ExportAllLogs streams every user's logs matching the search.
func ExportAllLogs(c *gin.Context) {
	exportLogs(c, true)
}

// ExportUserLogs streams the caller's own logs matching the search.
func ExportUserLogs(c *gin.Context) {
	if c.GetInt("role") < common.RoleAdminUser && !operation_setting.GetLogSetting().UserExportEnabled {
		common.ApiErrorT(c, "Log export is disabled")
		return
	}
	exportLogs(c, false)
}

// exportLogs writes one JSON log per line, newest first, and ends with an API
// response object: success with the log count, or the failure. Each user runs
// one export at a time, and every export stays within the longest log time
// range.
func exportLogs(c *gin.Context, all bool) {
	filter := logFilterFromQuery(c, all)
	startTimestamp, err := limitLogTimeRange(filter.StartTimestamp, filter.EndTimestamp)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	filter.StartTimestamp = startTimestamp

	userId := service.ManagementResourceScope(c).OwnerID
	release, ok, err := service.AcquireLogExportLock(userId)
	if err != nil {
		common.SysError(common.LogText("failed to lock log export: %s", err.Error()))
		common.ApiErrorT(c, "Failed to export logs")
		return
	}
	if !ok {
		common.ApiErrorT(c, "Another log export is running. Try again after it finishes.")
		return
	}
	defer release()

	c.Header("Content-Type", "application/x-ndjson; charset=utf-8")
	c.Header("Cache-Control", "no-store")
	c.Header("X-Accel-Buffering", "no")
	c.Status(http.StatusOK)

	count := 0
	page := make([]*model.Log, 0, 100)
	writePage := func() error {
		if err := service.RefreshManagedExportAuthorization(c); err != nil {
			return err
		}
		items, err := presentUsageLogPage(c, page, filter.TokenVisibility)
		if err != nil {
			return err
		}
		for _, item := range items {
			line, err := common.Marshal(item)
			if err != nil {
				return err
			}
			if _, err := c.Writer.Write(append(line, '\n')); err != nil {
				return err
			}
			count++
		}
		page = page[:0]
		return nil
	}
	writeLog := func(log *model.Log) error {
		page = append(page, log)
		if len(page) == cap(page) {
			return writePage()
		}
		return nil
	}
	ctx := c.Request.Context()
	if all {
		err = model.StreamAllLogs(ctx, filter, c.GetInt("role"), writeLog)
	} else {
		err = model.StreamUserLogs(ctx, userId, filter, writeLog)
	}
	if err == nil && len(page) > 0 {
		err = writePage()
	}
	if ctx.Err() != nil {
		return
	}
	// The status is already sent, so the result object becomes the last line.
	if err != nil {
		common.SysError(common.LogText("failed to export logs: %s", err.Error()))
		common.ApiErrorT(c, "Failed to export logs")
		return
	}
	common.ApiSuccess(c, gin.H{"count": count})
}

// Deprecated: SearchAllLogs 已废弃，前端未使用该接口。
func SearchAllLogs(c *gin.Context) {
	common.ApiErrorT(c, "This API is deprecated")
}

// Deprecated: SearchUserLogs 已废弃，前端未使用该接口。
func SearchUserLogs(c *gin.Context) {
	common.ApiErrorT(c, "This API is deprecated")
}

func GetLogByKey(c *gin.Context) {
	tokenId := c.GetInt("token_id")
	if tokenId == 0 {
		common.ApiErrorI18n(c, i18n.MsgTokenInvalid)
		return
	}
	logs, err := model.GetLogByTokenId(tokenId)
	if err != nil {
		c.JSON(200, gin.H{
			"success": false,
			"message": err.Error(),
		})
		return
	}
	c.JSON(200, gin.H{
		"success": true,
		"message": "",
		"data":    logs,
	})
}

func GetLogsStat(c *gin.Context) {
	if c.Query("activity") == "true" {
		userID, userErr := strconv.Atoi(c.Query("user_id"))
		tokenID, tokenErr := strconv.Atoi(c.Query("token_id"))
		ref, refErr := uuid.Parse(c.Query("billing_context_ref"))
		after, afterErr := strconv.ParseInt(c.Query("after_log_id"), 10, 64)
		pageAfter, pageErr := strconv.ParseInt(c.Query("page_after_log_id"), 10, 64)
		since, sinceErr := strconv.ParseInt(c.DefaultQuery("completed_since_timestamp", "0"), 10, 64)
		limit, limitErr := strconv.Atoi(c.DefaultQuery("page_size", "4096"))
		if userErr != nil || tokenErr != nil || refErr != nil || afterErr != nil || pageErr != nil || sinceErr != nil || limitErr != nil ||
			userID <= 0 || tokenID < 0 || after < 0 || pageAfter < 0 || since < 0 || limit < 1 || limit > 4096 {
			c.AbortWithStatus(http.StatusBadRequest)
			return
		}
		completionPeriods := c.Query("include_completion_periods") == "true"
		groups, next, more, err := model.CompletedModelUsage(c.Request.Context(), userID, tokenID, ref.String(), after, pageAfter, since, limit, completionPeriods)
		if err != nil {
			common.ApiError(c, err)
			return
		}
		data := gin.H{
			"user_id": userID, "token_id": tokenID, "billing_context_ref": ref.String(),
			"after_log_id": after, "page_after_log_id": pageAfter, "completed_since_timestamp": since,
			"next_log_id": next, "has_more": more, "groups": groups,
		}
		if completionPeriods {
			data["include_completion_periods"] = true
		}
		common.ApiSuccess(c, data)
		return
	}
	logType, _ := strconv.Atoi(c.Query("type"))
	startTimestamp, _ := strconv.ParseInt(c.Query("start_timestamp"), 10, 64)
	endTimestamp, _ := strconv.ParseInt(c.Query("end_timestamp"), 10, 64)
	tokenName := c.Query("token_name")
	username := c.Query("username")
	modelName := c.Query("model_name")
	channel, _ := strconv.Atoi(c.Query("channel"))
	group := c.Query("group")
	var nativeIdentity []model.LogFilter
	epochs, filterEpoch := c.Request.URL.Query()["policy_epoch"]
	epoch := ""
	if filterEpoch {
		if len(epochs) != 1 {
			c.AbortWithStatus(http.StatusBadRequest)
			return
		}
		epoch = epochs[0]
	}
	if filterEpoch && (c.Query("user_id") == "" || c.Query("token_id") == "") {
		c.AbortWithStatus(http.StatusBadRequest)
		return
	}
	if filterEpoch && epoch != "" {
		revision, err := strconv.ParseInt(epoch, 10, 64)
		if err != nil || revision <= 0 || strconv.FormatInt(revision, 10) != epoch ||
			c.Query("billing_context_ref") == "" || startTimestamp <= 0 || endTimestamp < startTimestamp {
			c.AbortWithStatus(http.StatusBadRequest)
			return
		}
	}
	if c.Query("user_id") != "" || c.Query("token_id") != "" {
		userID, userErr := strconv.Atoi(c.Query("user_id"))
		tokenID, tokenErr := strconv.Atoi(c.Query("token_id"))
		if userErr != nil || tokenErr != nil || userID <= 0 || tokenID < 0 {
			c.AbortWithStatus(http.StatusBadRequest)
			return
		}
		filter := model.LogFilter{UserID: &userID, TokenID: &tokenID,
			IncludeMetering: c.Query("include_metering") == "true" && startTimestamp > 0 &&
				endTimestamp >= startTimestamp && endTimestamp-startTimestamp <= 3600,
			Context: c.Request.Context()}
		// Descriptive metering is bounded independently; longer charge windows
		// retain their original SUM and explicitly report metering unavailable.
		if value, exists := c.GetQuery("billing_context_ref"); exists {
			filter.BillingContextRef = &value
		}
		if filterEpoch {
			filter.BillingPolicyEpoch = &epoch
		}
		nativeIdentity = []model.LogFilter{filter}
	}
	stat, err := model.SumUsedQuota(logType, startTimestamp, endTimestamp, modelName, username, tokenName, channel, group, nativeIdentity...)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	//tokenNum := model.SumUsedToken(logType, startTimestamp, endTimestamp, modelName, username, "")
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "",
		"data": gin.H{
			"quota":                   stat.Quota,
			"managed_spending_quota":  stat.ManagedSpendingQuota,
			"request_count":           stat.RequestCount,
			"metering_available":      stat.MeteringAvailable,
			"input_tokens":            stat.InputTokens,
			"cache_read_tokens":       stat.CacheReadTokens,
			"output_tokens":           stat.OutputTokens,
			"user_id":                 c.Query("user_id"),
			"token_id":                c.Query("token_id"),
			"billing_context_ref":     c.Query("billing_context_ref"),
			"policy_epoch":            epoch,
			"policy_epoch_filtered":   filterEpoch,
			"request_started_at":      stat.RequestStartedAt,
			"last_request_started_at": stat.LastRequestStartedAt,
			"rpm":                     stat.Rpm,
			"tpm":                     stat.Tpm,
		},
	})
	return
}

func GetLogsSelfStat(c *gin.Context) {
	username := c.GetString("username")
	if service.ManagementAccount(c) != nil {
		username = ""
	}
	logType, _ := strconv.Atoi(c.Query("type"))
	startTimestamp, _ := strconv.ParseInt(c.Query("start_timestamp"), 10, 64)
	endTimestamp, _ := strconv.ParseInt(c.Query("end_timestamp"), 10, 64)
	if c.GetInt("role") < common.RoleAdminUser {
		var err error
		if startTimestamp, err = limitLogTimeRange(startTimestamp, endTimestamp); err != nil {
			common.ApiError(c, err)
			return
		}
	}
	tokenName := c.Query("token_name")
	channel, _ := strconv.Atoi(c.Query("channel"))
	group := c.Query("group")
	filter := logFilterFromQuery(c, false)
	filter.StartTimestamp = startTimestamp
	quotaNum, err := model.SumUsedQuota(logType, startTimestamp, endTimestamp, "", username, tokenName, channel, group, filter)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	//tokenNum := model.SumUsedToken(logType, startTimestamp, endTimestamp, modelName, username, tokenName)
	c.JSON(200, gin.H{
		"success": true,
		"message": "",
		"data": gin.H{
			"quota": quotaNum.Quota,
			"rpm":   quotaNum.Rpm,
			"tpm":   quotaNum.Tpm,
			//"token": tokenNum,
		},
	})
	return
}
