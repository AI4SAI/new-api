package model

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/logger"
	"github.com/QuantumNous/new-api/types"

	"github.com/gin-gonic/gin"
	"github.com/shopspring/decimal"

	"gorm.io/gorm"
)

func applyExplicitLogTextFilter(tx *gorm.DB, column string, value string) (*gorm.DB, error) {
	if value == "" {
		return tx, nil
	}
	if strings.Contains(value, "%") {
		condition, pattern, err := buildLogLikeCondition(column, value)
		if err != nil {
			return nil, err
		}
		return tx.Where(condition, pattern), nil
	}
	return tx.Where(column+" = ?", value), nil
}

func buildLogLikeCondition(column string, value string) (string, string, error) {
	if common.UsingLogDatabase(common.DatabaseTypeClickHouse) {
		pattern, err := sanitizeClickHouseLikePattern(value)
		if err != nil {
			return "", "", err
		}
		return column + " LIKE ?", pattern, nil
	}

	pattern, err := sanitizeLikePattern(value)
	if err != nil {
		return "", "", err
	}
	return column + " LIKE ? ESCAPE '!'", pattern, nil
}

func sanitizeClickHouseLikePattern(input string) (string, error) {
	input = strings.ReplaceAll(input, `\`, `\\`)
	input = strings.ReplaceAll(input, `_`, `\_`)

	if err := validateLikePattern(input); err != nil {
		return "", err
	}
	return input, nil
}

type Log struct {
	Id                     int               `json:"id" gorm:"index:idx_created_at_id,priority:2;index:idx_user_id_id,priority:2;index:idx_model_usage_completion,priority:3;index:idx_log_managed_subject,priority:3"`
	UserId                 int               `json:"user_id" gorm:"index;index:idx_user_id_id,priority:1;index:idx_model_usage_period,priority:1;index:idx_model_usage_completion,priority:1;index:idx_model_usage_observed,priority:1;index:idx_model_receipt_updated,priority:1;index:idx_log_managed_subject,priority:1;index:idx_log_managed_subject_time,priority:1"`
	CreatedAt              int64             `json:"created_at" gorm:"bigint;index:idx_created_at_id,priority:1;index:idx_created_at_type;index:idx_model_usage_observed,priority:3;index:idx_log_managed_subject_time,priority:3"`
	ReceiptUpdatedAt       *int64            `json:"receipt_updated_at,omitempty" gorm:"type:bigint;index:idx_model_receipt_updated,priority:3"`
	Type                   int               `json:"type" gorm:"index:idx_created_at_type"`
	Content                string            `json:"content"`
	Username               string            `json:"username" gorm:"index;index:index_username_model_name,priority:2;default:''"`
	TokenName              string            `json:"token_name" gorm:"index;default:''"`
	ModelName              string            `json:"model_name" gorm:"index;index:index_username_model_name,priority:1;default:''"`
	Quota                  int               `json:"quota" gorm:"default:0"`
	PromptTokens           int               `json:"prompt_tokens" gorm:"default:0"`
	CompletionTokens       int               `json:"completion_tokens" gorm:"default:0"`
	UseTime                int               `json:"use_time" gorm:"default:0"`
	IsStream               bool              `json:"is_stream"`
	ChannelId              int               `json:"channel" gorm:"index"`
	ChannelName            string            `json:"channel_name" gorm:"->"`
	TokenId                int               `json:"token_id" gorm:"default:0;index"`
	ManagedSubjectRef      string            `json:"managed_subject_ref,omitempty" gorm:"type:varchar(128);not null;default:'';index:idx_log_managed_subject,priority:2;index:idx_log_managed_subject_time,priority:2"`
	BillingContextRef      string            `json:"billing_context_ref,omitempty" gorm:"type:varchar(36);index;index:idx_model_usage_period,priority:2;index:idx_model_usage_completion,priority:2;index:idx_model_usage_observed,priority:2;index:idx_model_receipt_updated,priority:2"`
	BillingPolicyEpoch     string            `json:"policy_epoch,omitempty" gorm:"type:varchar(20);not null;default:'';index:idx_model_usage_period,priority:3"`
	RequestStartedAt       int64             `json:"request_started_at,omitempty" gorm:"not null;default:0;index:idx_model_usage_period,priority:4"`
	RequestStartedAtUs     int64             `json:"request_started_at_us,omitempty" gorm:"column:request_started_at_us"`
	ManagedSpendingMetered bool              `json:"managed_spending_metered,omitempty"`
	BillingProduct         string            `json:"billing_product,omitempty" gorm:"type:varchar(256)"`
	Group                  string            `json:"group" gorm:"index"`
	Ip                     string            `json:"ip" gorm:"index;default:''"`
	RequestId              string            `json:"request_id,omitempty" gorm:"type:varchar(64);index:idx_logs_request_id;default:''"`
	ManagedRequestRef      *string           `json:"-" gorm:"type:char(64);uniqueIndex"`
	UpstreamRequestId      string            `json:"upstream_request_id,omitempty" gorm:"type:varchar(128);index:idx_logs_upstream_request_id;default:''"`
	Other                  string            `json:"other"`
	Metering               *LogTokenMetering `json:"metering,omitempty" gorm:"-"`
	MeteredInputTokens     *int64            `json:"-"`
	MeteredCacheReadTokens *int64            `json:"-"`
	MeteredOutputTokens    *int64            `json:"-"`

	ManagementBillingContextRef string `json:"-" gorm:"-"`
	ManagementSubjectRef        string `json:"-" gorm:"-"`
}

// don't use iota, avoid change log type value
const (
	LogTypeUnknown = 0
	LogTypeTopup   = 1
	LogTypeConsume = 2
	LogTypeManage  = 3
	LogTypeSystem  = 4
	LogTypeError   = 5
	LogTypeRefund  = 6
	LogTypeLogin   = 7
)

func ensureLogRequestId(log *Log) {
	if log != nil && log.RequestId == "" {
		log.RequestId = common.NewRequestId()
	}
}

func createLog(log *Log) error {
	ensureLogRequestId(log)
	if log.Type == LogTypeConsume {
		log.setTokenMetering()
	}
	// ClickHouse and ordinary historical logs do not participate in the
	// relational managed request receipt protocol.
	return LOG_DB.Omit("ManagedRequestRef").Create(log).Error
}

func (log *Log) setTokenMetering() {
	metering := log.TokenMetering()
	log.MeteredInputTokens, log.MeteredCacheReadTokens, log.MeteredOutputTokens =
		metering.InputTokens, metering.CacheReadTokens, metering.OutputTokens
}

// PersistConsumeLogReceipt publishes a settled managed request to its log DB.
// The independent unique key also fences an INSERT whose commit reply was lost.
func PersistConsumeLogReceipt(entry *Log) (created bool, err error) {
	if entry == nil || entry.UserId <= 0 || entry.TokenId <= 0 || entry.Type != LogTypeConsume ||
		entry.RequestId == "" || len(entry.RequestId) > 64 || entry.BillingContextRef == "" || entry.Quota < 0 {
		return false, ErrModelExecutionInvalid
	}
	if common.UsingLogDatabase(common.DatabaseTypeClickHouse) {
		return false, errors.New("managed wallet receipts require relational log storage")
	}
	if !entry.includeRequestStart(0, 0) {
		return false, ErrModelExecutionConflict
	}
	ref := fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%d/%d/%s/%s",
		entry.UserId, entry.TokenId, entry.BillingContextRef, entry.RequestId))))
	entry.ManagedRequestRef = &ref
	entry.setTokenMetering()
	err = LOG_DB.Transaction(func(tx *gorm.DB) error {
		var existing []Log
		// Old log rows lack the managed reference. Keep the original ID when the
		// same wallet request already produced exactly one consumption row.
		scope := lockForUpdate(tx).Where("user_id = ? AND token_id = ? AND billing_context_ref = ? AND request_id = ? AND type = ?",
			entry.UserId, entry.TokenId, entry.BillingContextRef, entry.RequestId, LogTypeConsume)
		if err := scope.Limit(2).Find(&existing).Error; err != nil {
			return err
		}
		if len(existing) == 0 {
			row := *entry
			row.Id = 0
			published := common.GetTimestamp()
			row.ReceiptUpdatedAt = &published
			if err := tx.Create(&row).Error; err != nil {
				return err
			}
			entry.Id, entry.ReceiptUpdatedAt, created = row.Id, row.ReceiptUpdatedAt, true
			return nil
		}
		if len(existing) != 1 || !entry.includeRequestStart(existing[0].RequestStartedAt, existing[0].RequestStartedAtUs) ||
			!sameManagedCharge(&existing[0], entry) ||
			existing[0].ManagedRequestRef != nil && *existing[0].ManagedRequestRef != ref {
			return ErrModelExecutionConflict
		}
		row := existing[0]
		entry.Id, entry.CreatedAt, entry.ReceiptUpdatedAt = row.Id, row.CreatedAt, row.ReceiptUpdatedAt
		changes := make(map[string]any)
		if row.ManagedRequestRef == nil {
			changes["managed_request_ref"] = ref
		}
		if row.RequestStartedAt != entry.RequestStartedAt || row.RequestStartedAtUs != entry.RequestStartedAtUs {
			changes["request_started_at"], changes["request_started_at_us"] = entry.RequestStartedAt, entry.RequestStartedAtUs
		}
		if entry.ManagedSpendingMetered && !row.ManagedSpendingMetered {
			changes["managed_spending_metered"] = true
		}
		// Source recovery can publish the price and identity before the normal
		// relay writer supplies the original provider and metering detail.
		if !row.hasManagedUsageDetails() && entry.hasManagedUsageDetails() {
			changes["other"], changes["content"], changes["channel_id"] = entry.Other, entry.Content, entry.ChannelId
			changes["prompt_tokens"], changes["completion_tokens"] = entry.PromptTokens, entry.CompletionTokens
			changes["metered_input_tokens"], changes["metered_cache_read_tokens"], changes["metered_output_tokens"] =
				entry.MeteredInputTokens, entry.MeteredCacheReadTokens, entry.MeteredOutputTokens
			changes["use_time"], changes["is_stream"], changes["group"] = entry.UseTime, entry.IsStream, entry.Group
			changes["ip"], changes["username"], changes["token_name"] = entry.Ip, entry.Username, entry.TokenName
		}
		if row.UpstreamRequestId == "" && entry.UpstreamRequestId != "" {
			changes["upstream_request_id"] = entry.UpstreamRequestId
		}
		if len(changes) == 0 {
			return nil
		}
		published := common.GetTimestamp()
		if row.ReceiptUpdatedAt != nil {
			published = max(published, *row.ReceiptUpdatedAt)
		}
		entry.ReceiptUpdatedAt = &published
		changes["receipt_updated_at"] = published
		return tx.Model(&Log{}).Where("id = ?", row.Id).Updates(changes).Error
	})
	if err == nil {
		return created, nil
	}
	if errors.Is(err, ErrModelExecutionConflict) {
		return false, err
	}
	// Read outside the failed transaction. A duplicate or lost commit reply
	// succeeds only if the original write contains the requested facts.
	var stored Log
	if readErr := LOG_DB.Where("managed_request_ref = ?", ref).Take(&stored).Error; readErr == nil && sameManagedCharge(&stored, entry) &&
		(entry.RequestStartedAt == 0 || entry.RequestStartedAt == stored.RequestStartedAt) &&
		(entry.RequestStartedAtUs == 0 || entry.RequestStartedAtUs == stored.RequestStartedAtUs) &&
		(!entry.ManagedSpendingMetered || stored.ManagedSpendingMetered) &&
		(!entry.hasManagedUsageDetails() || stored.hasManagedUsageDetails()) && (entry.UpstreamRequestId == "" || stored.UpstreamRequestId == entry.UpstreamRequestId) {
		entry.Id, entry.CreatedAt, entry.ReceiptUpdatedAt = stored.Id, stored.CreatedAt, stored.ReceiptUpdatedAt
		return false, nil
	}
	return false, err
}

func (log *Log) hasManagedUsageDetails() bool {
	return log.Other != "" || log.ChannelId != 0 || log.PromptTokens != 0 || log.CompletionTokens != 0
}

// Older receipts may lack either precision. Only the original request can add
// a clock reading, and its seconds and microseconds must agree.
func (log *Log) includeRequestStart(seconds, micros int64) bool {
	if log.RequestStartedAt < 0 || log.RequestStartedAtUs < 0 || seconds < 0 || micros < 0 ||
		seconds != 0 && log.RequestStartedAt != 0 && seconds != log.RequestStartedAt ||
		micros != 0 && log.RequestStartedAtUs != 0 && micros != log.RequestStartedAtUs {
		return false
	}
	micros = cmp.Or(log.RequestStartedAtUs, micros)
	seconds = cmp.Or(log.RequestStartedAt, seconds, micros/1_000_000)
	if micros > 0 && seconds != micros/1_000_000 {
		return false
	}
	log.RequestStartedAt, log.RequestStartedAtUs = seconds, micros
	return true
}

func sameManagedCharge(stored, entry *Log) bool {
	return stored.UserId == entry.UserId && stored.TokenId == entry.TokenId && stored.BillingContextRef == entry.BillingContextRef &&
		stored.RequestId == entry.RequestId && stored.Type == LogTypeConsume && stored.Quota == entry.Quota &&
		stored.ManagedSubjectRef == entry.ManagedSubjectRef && stored.BillingPolicyEpoch == entry.BillingPolicyEpoch &&
		cmp.Or(stored.BillingProduct, stored.ModelName) == cmp.Or(entry.BillingProduct, entry.ModelName) &&
		(stored.UpstreamRequestId == "" || entry.UpstreamRequestId == "" || stored.UpstreamRequestId == entry.UpstreamRequestId)
}

// StoreManagedSpendingLog binds a relay receipt back to its atomic wallet
// settlement. Recovery passes nil to publish the facts saved with the charge.
func StoreManagedSpendingLog(target ManagedSpendingTarget, requestID string, entry *Log) (bool, error) {
	var request *ManagedSpendingRequest
	var source Log
	err := DB.Transaction(func(tx *gorm.DB) error {
		var err error
		request, err = readManagedWalletRequest(lockForUpdate(tx), target, requestID)
		if err != nil {
			return err
		}
		if request.Status != ManagedSpendingSettled {
			return ErrModelExecutionConflict
		}
		if entry == nil && request.LogConfirmed {
			return nil
		}
		if err := common.UnmarshalJsonStr(request.LogPayload, &source); err != nil {
			return err
		}
		if source.UserId != target.UserID || source.TokenId != target.TokenID || source.BillingContextRef != target.BillingContextRef ||
			source.RequestId != requestID || source.Type != LogTypeConsume || source.Quota != request.ChargedQuota {
			return ErrModelExecutionConflict
		}
		if entry == nil {
			return nil
		}
		// Missing attribution can only come from the original wallet settlement.
		entry.ManagedSubjectRef = cmp.Or(entry.ManagedSubjectRef, source.ManagedSubjectRef)
		entry.BillingPolicyEpoch = cmp.Or(entry.BillingPolicyEpoch, source.BillingPolicyEpoch)
		if !entry.includeRequestStart(source.RequestStartedAt, source.RequestStartedAtUs) {
			return ErrModelExecutionConflict
		}
		entry.BillingProduct = cmp.Or(entry.BillingProduct, source.BillingProduct)
		entry.ModelName = cmp.Or(entry.ModelName, source.ModelName)
		if !sameManagedCharge(&source, entry) {
			return ErrModelExecutionConflict
		}
		newDetails := !source.hasManagedUsageDetails() && entry.hasManagedUsageDetails()
		newUpstreamID := source.UpstreamRequestId == "" && entry.UpstreamRequestId != ""
		newRequestTime := source.RequestStartedAt != entry.RequestStartedAt || source.RequestStartedAtUs != entry.RequestStartedAtUs
		if !newDetails && !newUpstreamID && !newRequestTime {
			return nil
		}
		if newDetails {
			entry.ManagedSpendingMetered, entry.CreatedAt = source.ManagedSpendingMetered, source.CreatedAt
			entry.Username, entry.TokenName = cmp.Or(entry.Username, source.Username), cmp.Or(entry.TokenName, source.TokenName)
			entry.UpstreamRequestId = cmp.Or(entry.UpstreamRequestId, source.UpstreamRequestId)
			source = *entry
		} else if newUpstreamID {
			source.UpstreamRequestId = entry.UpstreamRequestId
		}
		source.RequestStartedAt, source.RequestStartedAtUs = entry.RequestStartedAt, entry.RequestStartedAtUs
		// Keep details across a log database outage and process exit. A replay
		// of the earlier, minimal payload must not acknowledge this version.
		payload, err := common.Marshal(source)
		if err != nil {
			return err
		}
		request.LogPayload, request.LogConfirmed = string(payload), false
		return tx.Model(request).Updates(map[string]any{"log_payload": request.LogPayload, "log_confirmed": false}).Error
	})
	if err != nil || entry == nil && request.LogConfirmed {
		return false, err
	}
	created, err := PersistConsumeLogReceipt(&source)
	if err == nil && entry != nil {
		*entry = source
	}
	if err != nil || request.LogConfirmed {
		return created, err
	}
	err = DB.Model(request).Where("log_payload = ?", request.LogPayload).UpdateColumn("log_confirmed", true).Error
	return created, err
}

func RecoverManagedWalletLog(target ManagedSpendingTarget, requestID string) error {
	_, err := StoreManagedSpendingLog(target, requestID, nil)
	return err
}

func clickHouseLogOrder(prefix string) string {
	return prefix + "created_at desc, " + prefix + "request_id desc"
}

func assignDisplayLogIds(logs []*Log, startIdx int) {
	for i := range logs {
		logs[i].Id = startIdx + i + 1
	}
}

func formatUserLogs(logs []*Log, startIdx int, tokenVisibility ...map[int]TokenLogVisibility) {
	for i := range logs {
		formatUserLog(logs[i], tokenVisibility...)
	}
	assignDisplayLogIds(logs, startIdx)
}

func formatUserLog(log *Log, tokenVisibility ...map[int]TokenLogVisibility) {
	log.ManagementBillingContextRef = log.BillingContextRef
	log.ManagementSubjectRef = log.ManagedSubjectRef
	log.ManagedSubjectRef = ""
	if log.Type == LogTypeConsume {
		log.Metering = log.TokenMetering()
	}
	visibility := logOtherVisibilityUser
	if len(tokenVisibility) != 0 && tokenVisibility[0] != nil {
		// Delegated usage access does not grant the caller another user's
		// request content, even when they created or can reveal the key.
		log.Content, log.Ip, log.Username = "", "", ""
		log.ChannelId = 0
		log.RequestId, log.UpstreamRequestId, log.BillingContextRef = "", "", ""
		log.BillingPolicyEpoch, log.RequestStartedAt, log.RequestStartedAtUs = "", 0, 0
		log.ManagedSpendingMetered = false
		visibility = logOtherVisibilityDelegated
	}
	log.ChannelName = ""
	log.Other = formatLogOtherJSON(log.Other, visibility)
}

// FormatAdminLogs removes root-only diagnostics while retaining operational
// admin_info. Root callers must not pass their results through this formatter.
func FormatAdminLogs(logs []*Log) {
	for i := range logs {
		if logs[i].Type == LogTypeConsume {
			logs[i].Metering = logs[i].TokenMetering()
		}
		logs[i].Other = formatLogOtherJSON(logs[i].Other, logOtherVisibilityAdmin)
	}
}

// FormatRootLogs normalizes legacy metadata into the current scoped shape
// without removing root-only diagnostics.
func FormatRootLogs(logs []*Log) {
	for i := range logs {
		if logs[i].Type == LogTypeConsume {
			logs[i].Metering = logs[i].TokenMetering()
		}
		logs[i].Other = formatLogOtherJSON(logs[i].Other, logOtherVisibilityRoot)
	}
}

func GetLogByTokenId(tokenId int) (logs []*Log, err error) {
	order := "id desc"
	if common.UsingLogDatabase(common.DatabaseTypeClickHouse) {
		order = clickHouseLogOrder("")
	}
	err = LOG_DB.Model(&Log{}).Where("token_id = ?", tokenId).Order(order).Limit(common.MaxRecentItems).Find(&logs).Error
	formatUserLogs(logs, 0)
	return logs, err
}

func RecordLog(userId int, logType int, content *common.Message) {
	if logType == LogTypeConsume && !common.LogConsumeEnabled {
		return
	}
	username, _ := GetUsernameById(userId, false)
	other := NewLogOther()
	log := &Log{
		UserId:    userId,
		Username:  username,
		CreatedAt: common.GetTimestamp(),
		Type:      logType,
		Content:   other.setContent([]*common.Message{content}),
		Other:     other.JSONString(),
	}
	err := createLog(log)
	if err != nil {
		common.SysLog(common.LogText("failed to record log: %s", err.Error()))
	}
}

// RecordLogWithAdminInfo stores operator metadata under other.admin_info and
// an optional, user-visible operation descriptor under other.op for localization.
func RecordLogWithAdminInfo(userId int, logType int, content string, adminInfo *AuditAdminInfo, operation *AuditOperation, request ...*gin.Context) {
	if logType == LogTypeConsume && !common.LogConsumeEnabled {
		return
	}
	username, _ := GetUsernameById(userId, false)
	log := &Log{
		UserId:    userId,
		Username:  username,
		CreatedAt: common.GetTimestamp(),
		Type:      logType,
		Content:   content,
	}
	if logType == LogTypeManage {
		var c *gin.Context
		if len(request) > 0 {
			c = request[0]
		}
		actorRole := 0
		if c != nil {
			actorRole = c.GetInt("role")
		}
		RecordAuditLog(c, AuditLog{UserId: userId, Username: username, ActorRole: actorRole, Category: AuditCategoryOperation, Content: content, Other: AuditOther{AdminInfo: adminInfo, Op: operation}, Success: true})
		return
	}
	if len(request) > 0 && request[0] != nil {
		log.RequestId = request[0].GetString(common.RequestIdKey)
	}
	if adminInfo != nil || operation != nil {
		data, err := common.Marshal(AuditOther{AdminInfo: adminInfo, Op: operation})
		if err != nil {
			common.SysError(common.LogText("failed to encode log admin info: %s", err.Error()))
			return
		}
		log.Other = string(data)
	}
	if err := createLog(log); err != nil {
		common.SysLog(common.LogText("failed to record log: %s", err.Error()))
	}
}

// RecordLoginLog writes new login events to the independent audit table.
// username 由调用方传入（登录流程已持有用户对象），避免额外的数据库查询。
// content 为英文兜底文本（用于导出）；action+params 供前端本地化渲染。
// other 包含 login_method、user_agent 等结构化信息。
func RecordLoginLog(userId, actorRole int, username string, content string, ip string, action string, params map[string]any, other AuditOther, request ...*gin.Context) {
	other.Op = &AuditOperation{Action: action, Params: params}
	var c *gin.Context
	if len(request) > 0 {
		c = request[0]
	}
	RecordAuditLog(c, AuditLog{UserId: userId, Username: username, ActorRole: actorRole, Category: AuditCategoryLogin, Action: action, Content: content, Ip: ip, Other: other, Success: true})
}

// RecordOperationAuditLog writes new operation/security events to the audit table.
// logUserId 为日志归属者，管理审计日志应归属实际操作者；目标资源/用户放入
// action params。username 内部按 logUserId 查询。content 为英文兜底文本（供导出使用）。
// action+params 写入 Other.op，供前端本地化渲染（普通用户可见，不含敏感信息）。
// adminInfo 存放操作者身份（写入 Other.admin_info，普通用户查询时剥离）；
// auditInfo 存放路由/方法/结果等中间件兜底信息（写入 Other.audit_info，普通用户查询时剥离）。
func RecordOperationAuditLog(logUserId, actorRole int, content string, ip string, action string, params map[string]any, adminInfo *AuditAdminInfo, auditInfo *AuditRequestInfo, request ...*gin.Context) {
	username, _ := GetUsernameById(logUserId, false)
	other := AuditOther{
		Op:        &AuditOperation{Action: action, Params: params},
		AdminInfo: adminInfo,
		AuditInfo: auditInfo,
	}
	var c *gin.Context
	if len(request) > 0 {
		c = request[0]
	}
	category := AuditCategoryOperation
	if adminInfo == nil {
		category = AuditCategorySecurity
	}
	status, success := 200, true
	if auditInfo != nil {
		status = auditInfo.Status
		success = auditInfo.Success
	}
	RecordAuditLog(c, AuditLog{UserId: logUserId, Username: username, ActorRole: actorRole, Category: category, Action: action, Content: content, Ip: ip, Status: status, Success: success, Other: other})
}

func RecordTopupLog(userId int, content *common.Message, callerIp string, paymentMethod string, callbackPaymentMethod string) {
	username, _ := GetUsernameById(userId, false)
	other := NewLogOther()
	other.MergeAdmin(map[string]any{
		"server_ip":               common.GetIp(),
		"node_name":               common.NodeName,
		"caller_ip":               callerIp,
		"payment_method":          paymentMethod,
		"callback_payment_method": callbackPaymentMethod,
		"version":                 common.Version,
	})
	log := &Log{
		UserId:    userId,
		Username:  username,
		CreatedAt: common.GetTimestamp(),
		Type:      LogTypeTopup,
		Content:   other.setContent([]*common.Message{content}),
		Ip:        callerIp,
		Other:     other.JSONString(),
	}
	err := createLog(log)
	if err != nil {
		common.SysLog(common.LogText("failed to record topup log: %s", err.Error()))
	}
}

func RecordErrorLog(c *gin.Context, userId int, channelId int, modelName string, tokenName string, content string, tokenId int, useTimeSeconds int,
	isStream bool, group string, other *LogOther) {
	logger.LogInfo(c, common.LogText("record error log: userId=%d, channelId=%d, modelName=%s, tokenName=%s, content=%s", userId, channelId, modelName, tokenName, common.LocalLogPreview(content)))
	username := c.GetString("username")
	requestId := c.GetString(common.RequestIdKey)
	upstreamRequestId := c.GetString(common.UpstreamRequestIdKey)
	otherStr := other.JSONString()
	// 判断是否需要记录 IP
	needRecordIp := false
	if settingMap, err := GetUserSetting(userId, false); err == nil {
		if settingMap.RecordIpLog {
			needRecordIp = true
		}
	}
	log := &Log{
		UserId:            userId,
		Username:          username,
		CreatedAt:         common.GetTimestamp(),
		Type:              LogTypeError,
		Content:           content,
		PromptTokens:      0,
		CompletionTokens:  0,
		TokenName:         tokenName,
		ModelName:         modelName,
		Quota:             0,
		ChannelId:         channelId,
		TokenId:           tokenId,
		ManagedSubjectRef: c.GetString("managed_subject_ref"),
		BillingContextRef: c.GetString("model_billing_context_ref"),
		UseTime:           useTimeSeconds,
		IsStream:          isStream,
		Group:             group,
		Ip: func() string {
			if needRecordIp {
				return c.ClientIP()
			}
			return ""
		}(),
		RequestId:         requestId,
		UpstreamRequestId: upstreamRequestId,
		Other:             otherStr,
	}
	err := createLog(log)
	if err != nil {
		logger.LogError(c, common.LogText("failed to record log: %s", err.Error()))
	}
}

type RecordConsumeLogParams struct {
	ChannelId        int               `json:"channel_id"`
	PromptTokens     int               `json:"prompt_tokens"`
	CompletionTokens int               `json:"completion_tokens"`
	ModelName        string            `json:"model_name"`
	TokenName        string            `json:"token_name"`
	Quota            int               `json:"quota"`
	Content          []*common.Message `json:"content"`
	TokenId          int               `json:"token_id"`
	UseTimeSeconds   int               `json:"use_time_seconds"`
	IsStream         bool              `json:"is_stream"`
	Group            string            `json:"group"`
	Other            *LogOther         `json:"other"`
}

func RecordConsumeLog(c *gin.Context, userId int, params RecordConsumeLogParams) (*Log, error) {
	managedRequestID := c.GetString("managed_spending_request_id")
	if !common.LogConsumeEnabled && managedRequestID == "" {
		return nil, nil
	}
	logger.LogInfo(c, common.LogText("record consume log: userId=%d, params=%s", userId, common.GetJsonString(params)))
	username := c.GetString("username")
	requestId := c.GetString(common.RequestIdKey)
	upstreamRequestId := c.GetString(common.UpstreamRequestIdKey)
	createdAt := common.GetTimestamp()
	other := params.Other
	content := other.setContent(params.Content)
	otherStr := other.JSONString()
	// 判断是否需要记录 IP
	needRecordIp := false
	if settingMap, err := GetUserSetting(userId, false); err == nil {
		if settingMap.RecordIpLog {
			needRecordIp = true
		}
	}
	log := &Log{
		UserId:                 userId,
		Username:               username,
		CreatedAt:              createdAt,
		Type:                   LogTypeConsume,
		Content:                content,
		PromptTokens:           params.PromptTokens,
		CompletionTokens:       params.CompletionTokens,
		TokenName:              params.TokenName,
		ModelName:              params.ModelName,
		Quota:                  params.Quota,
		ChannelId:              params.ChannelId,
		TokenId:                params.TokenId,
		ManagedSubjectRef:      c.GetString("managed_subject_ref"),
		BillingContextRef:      c.GetString("model_billing_context_ref"),
		BillingPolicyEpoch:     c.GetString("model_billing_policy_epoch"),
		RequestStartedAt:       c.GetInt64("model_billing_request_started_at"),
		RequestStartedAtUs:     c.GetInt64("model_billing_request_started_at_us"),
		ManagedSpendingMetered: c.GetBool("managed_spending_metered"),
		BillingProduct:         c.GetString("model_billing_product"),
		UseTime:                params.UseTimeSeconds,
		IsStream:               params.IsStream,
		Group:                  params.Group,
		Ip: func() string {
			if needRecordIp {
				return c.ClientIP()
			}
			return ""
		}(),
		RequestId:         requestId,
		UpstreamRequestId: upstreamRequestId,
		Other:             otherStr,
	}
	created := true
	var err error
	if managedRequestID != "" {
		log.RequestId = managedRequestID
		target := ManagedSpendingTarget{UserID: userId, TokenID: params.TokenId, BillingContextRef: log.BillingContextRef}
		created, err = StoreManagedSpendingLog(target, managedRequestID, log)
	} else {
		err = createLog(log)
	}
	if err != nil {
		logger.LogError(c, common.LogText("failed to record log: %s", err.Error()))
		if managedRequestID != "" {
			return nil, err
		}
	}
	if common.DataExportEnabled && created {
		var cacheReadTokens, cacheCreationTokens int
		if other != nil {
			cacheReadTokens, _ = other.public["cache_tokens"].(int)
			// The settlement path already normalizes the cache creation total.
			// Do not add the 5m/1h breakdown again or infer tokens from prices.
			cacheCreationTokens, _ = other.public["cache_write_tokens"].(int)
		}
		LogQuotaData(QuotaDataLogParams{
			UserID:              userId,
			Username:            username,
			ModelName:           params.ModelName,
			Quota:               params.Quota,
			CreatedAt:           createdAt,
			TokenUsed:           params.PromptTokens + params.CompletionTokens,
			CacheReadTokens:     int64(cacheReadTokens),
			CacheCreationTokens: int64(cacheCreationTokens),
			UseGroup:            params.Group,
			TokenID:             params.TokenId,
			ChannelID:           params.ChannelId,
			NodeName:            common.NodeName,
		})
	}
	return log, err
}

type RecordTaskBillingLogParams struct {
	UserId    int
	LogType   int
	Content   []*common.Message
	ChannelId int
	ModelName string
	Quota     int
	TokenId   int
	Group     string
	Other     *LogOther
	NodeName  string // 任务发起节点；为空时回退当前节点
}

func RecordTaskBillingLog(params RecordTaskBillingLogParams) {
	if params.LogType == LogTypeConsume && !common.LogConsumeEnabled {
		return
	}
	username, _ := GetUsernameById(params.UserId, false)
	tokenName := ""
	subjectRef := ""
	billingContextRef := ""
	if params.TokenId > 0 {
		var token Token
		if err := DB.Unscoped().Where("id = ? AND user_id = ?", params.TokenId, params.UserId).First(&token).Error; err == nil {
			tokenName = token.Name
			subjectRef = token.ManagedSubjectRef
			if token.BillingContextRef != nil {
				billingContextRef = *token.BillingContextRef
			}
		}
	}
	createdAt := common.GetTimestamp()
	other := params.Other
	log := &Log{
		UserId:            params.UserId,
		Username:          username,
		CreatedAt:         createdAt,
		Type:              params.LogType,
		Content:           other.setContent(params.Content),
		TokenName:         tokenName,
		ModelName:         params.ModelName,
		Quota:             params.Quota,
		ChannelId:         params.ChannelId,
		TokenId:           params.TokenId,
		ManagedSubjectRef: subjectRef,
		BillingContextRef: billingContextRef,
		Group:             params.Group,
		Other:             other.JSONString(),
	}
	err := createLog(log)
	if err != nil {
		common.SysLog(common.LogText("failed to record task billing log: %s", err.Error()))
	}
	if params.LogType == LogTypeConsume && common.DataExportEnabled {
		nodeName := params.NodeName
		if nodeName == "" {
			nodeName = common.NodeName
		}
		LogQuotaData(QuotaDataLogParams{
			UserID:    params.UserId,
			Username:  username,
			ModelName: params.ModelName,
			Quota:     params.Quota,
			CreatedAt: createdAt,
			UseGroup:  params.Group,
			TokenID:   params.TokenId,
			ChannelID: params.ChannelId,
			NodeName:  nodeName,
		})
	}
}

// LogFilter is the usage-log search shared by the log list and the log export.
// Username and Channel are administrator filters.
type LogFilter struct {
	Type               int
	StartTimestamp     int64
	EndTimestamp       int64
	ModelName          string
	Username           string
	TokenName          string
	Channel            int
	Group              string
	RequestId          string
	UpstreamRequestId  string
	UserID             *int
	TokenID            *int
	ResourceScope      *ManagedResourceScope
	TokenVisibility    map[int]TokenLogVisibility
	BillingContextRef  *string
	BillingPolicyEpoch *string
	BillingProduct     string
	IncludeMetering    bool
	Context            context.Context
}

func (f LogFilter) apply(tx *gorm.DB) (*gorm.DB, error) {
	var err error
	if f.ResourceScope != nil {
		tx, err = f.ResourceScope.apply(tx, "logs.")
		if err != nil {
			return nil, err
		}
	}
	if f.Context != nil {
		tx = tx.WithContext(f.Context)
	}
	if f.UserID != nil {
		tx = tx.Where("logs.user_id = ?", *f.UserID)
	}
	if f.TokenID != nil {
		tx = tx.Where("logs.token_id = ?", *f.TokenID)
	}
	if f.TokenVisibility != nil {
		// Management grants read model usage, not unrelated owner account events.
		tx = tx.Where("logs.type IN ?", []int{LogTypeConsume, LogTypeError, LogTypeRefund})
	}
	if f.BillingContextRef != nil {
		tx = tx.Where("logs.billing_context_ref = ?", *f.BillingContextRef)
	}
	if f.BillingPolicyEpoch != nil {
		tx = tx.Where("logs.billing_policy_epoch = ?", *f.BillingPolicyEpoch)
	}
	if f.BillingProduct != "" {
		tx = tx.Where("(logs.billing_product = ? OR ((logs.billing_product IS NULL OR logs.billing_product = '') AND logs.model_name = ?))", f.BillingProduct, f.BillingProduct)
	}
	if f.Type != LogTypeUnknown {
		tx = tx.Where("logs.type = ?", f.Type)
	}
	if tx, err = applyExplicitLogTextFilter(tx, "logs.model_name", f.ModelName); err != nil {
		return nil, err
	}
	if tx, err = applyExplicitLogTextFilter(tx, "logs.username", f.Username); err != nil {
		return nil, err
	}
	if f.TokenName != "" {
		tx = tx.Where("logs.token_name = ?", f.TokenName)
	}
	if f.RequestId != "" {
		tx = tx.Where("logs.request_id = ?", f.RequestId)
	}
	if f.UpstreamRequestId != "" {
		tx = tx.Where("logs.upstream_request_id = ?", f.UpstreamRequestId)
	}
	timeColumn := "logs.created_at"
	if f.BillingPolicyEpoch != nil && *f.BillingPolicyEpoch != "" {
		timeColumn = "logs.request_started_at"
	}
	if f.StartTimestamp != 0 {
		tx = tx.Where(timeColumn+" >= ?", f.StartTimestamp)
	}
	if f.EndTimestamp != 0 {
		tx = tx.Where(timeColumn+" <= ?", f.EndTimestamp)
	}
	if f.Channel != 0 {
		tx = tx.Where("logs.channel_id = ?", f.Channel)
	}
	if f.Group != "" {
		tx = tx.Where("logs."+logGroupCol+" = ?", f.Group)
	}
	return tx, nil
}

func GetAllLogs(filter LogFilter, startIdx int, num int) (logs []*Log, total int64, err error) {
	tx, err := filter.apply(LOG_DB)
	if err != nil {
		return nil, 0, err
	}
	err = tx.Model(&Log{}).Count(&total).Error
	if err != nil {
		return nil, 0, err
	}
	order := "logs.created_at desc, logs.id desc"
	if common.UsingLogDatabase(common.DatabaseTypeClickHouse) {
		order = clickHouseLogOrder("logs.")
	}
	err = tx.Order(order).Limit(num).Offset(startIdx).Find(&logs).Error
	if err != nil {
		return nil, 0, err
	}
	if common.UsingLogDatabase(common.DatabaseTypeClickHouse) {
		assignDisplayLogIds(logs, startIdx)
	}

	channelIds := types.NewSet[int]()
	for _, log := range logs {
		if log.ChannelId != 0 {
			channelIds.Add(log.ChannelId)
		}
	}

	if channelIds.Len() > 0 {
		var channels []struct {
			Id   int    `gorm:"column:id"`
			Name string `gorm:"column:name"`
		}
		if common.MemoryCacheEnabled {
			// Cache get channel
			for _, channelId := range channelIds.Items() {
				if cacheChannel, err := CacheGetChannel(channelId); err == nil {
					channels = append(channels, struct {
						Id   int    `gorm:"column:id"`
						Name string `gorm:"column:name"`
					}{
						Id:   channelId,
						Name: cacheChannel.Name,
					})
				}
			}
		} else {
			// Bulk query channels from DB
			if err = DB.Table("channels").Select("id, name").Where("id IN ?", channelIds.Items()).Find(&channels).Error; err != nil {
				return logs, total, err
			}
		}
		channelMap := make(map[int]string, len(channels))
		for _, channel := range channels {
			channelMap[channel.Id] = channel.Name
		}
		for i := range logs {
			logs[i].ChannelName = channelMap[logs[i].ChannelId]
		}
	}

	return logs, total, err
}

const logSearchCountLimit = 10000

func GetUserLogs(userId int, filter LogFilter, startIdx int, num int) (logs []*Log, total int64, err error) {
	tx, err := filter.apply(LOG_DB.Where("logs.user_id = ?", userId))
	if err != nil {
		return nil, 0, err
	}
	err = tx.Model(&Log{}).Limit(logSearchCountLimit).Count(&total).Error
	if err != nil {
		common.SysError(common.LogText("failed to count user logs: %s", err.Error()))
		return nil, 0, common.NewMessage("Failed to query logs")
	}
	order := "logs.created_at desc, logs.id desc"
	if common.UsingLogDatabase(common.DatabaseTypeClickHouse) {
		order = clickHouseLogOrder("logs.")
	}
	err = tx.Order(order).Limit(num).Offset(startIdx).Find(&logs).Error
	if err != nil {
		common.SysError(common.LogText("failed to search user logs: %s", err.Error()))
		return nil, 0, common.NewMessage("Failed to query logs")
	}

	formatUserLogs(logs, startIdx, filter.TokenVisibility)
	return logs, total, err
}

// StreamAllLogs calls fn with each log matching filter, newest first, as an
// administrator with role sees it. Rows are read one at a time, so an export
// never holds the whole result in memory.
func StreamAllLogs(ctx context.Context, filter LogFilter, role int, fn func(*Log) error) error {
	tx, err := filter.apply(LOG_DB.WithContext(ctx))
	if err != nil {
		return err
	}
	visibility := logOtherVisibilityAdmin
	if role >= common.RoleRootUser {
		visibility = logOtherVisibilityRoot
	}
	channelNames := make(map[int]string)
	return streamLogs(tx, "logs.created_at desc, logs.id desc", func(log *Log) error {
		if log.ChannelId != 0 {
			name, ok := channelNames[log.ChannelId]
			if !ok {
				if channel, err := CacheGetChannel(log.ChannelId); err == nil {
					name = channel.Name
				}
				channelNames[log.ChannelId] = name
			}
			log.ChannelName = name
		}
		log.Other = formatLogOtherJSON(log.Other, visibility)
		return fn(log)
	})
}

// StreamUserLogs is StreamAllLogs for one user's own logs, shaped like the
// user log list.
func StreamUserLogs(ctx context.Context, userId int, filter LogFilter, fn func(*Log) error) error {
	tx, err := filter.apply(LOG_DB.WithContext(ctx).Where("logs.user_id = ?", userId))
	if err != nil {
		return err
	}
	count := 0
	return streamLogs(tx, "logs.created_at desc, logs.id desc", func(log *Log) error {
		count++
		log.Id = count
		formatUserLog(log, filter.TokenVisibility)
		return fn(log)
	})
}

func streamLogs(tx *gorm.DB, order string, fn func(*Log) error) error {
	if common.UsingLogDatabase(common.DatabaseTypeClickHouse) {
		order = clickHouseLogOrder("logs.")
	}
	rows, err := tx.Model(&Log{}).Order(order).Rows()
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var log Log
		if err := LOG_DB.ScanRows(rows, &log); err != nil {
			return err
		}
		if err := fn(&log); err != nil {
			return err
		}
	}
	return rows.Err()
}

type ModelUsageActivity struct {
	PolicyEpoch   string `json:"policy_epoch"`
	Model         string `json:"model"`
	FromTimestamp int64  `json:"from_timestamp"`
	ToTimestamp   int64  `json:"to_timestamp"`
}

// CompletedModelUsage discovers affected billing periods without copying raw
// requests or their financial amounts to the control plane. Completion overlap
// catches ordinary out-of-order commits; request start can be arbitrarily old.
func CompletedModelUsage(ctx context.Context, userID, tokenID int, bindingRef string,
	afterLogID, pageAfterLogID, completedSince int64, limit int, includeCompletionPeriods ...bool) ([]ModelUsageActivity, int64, bool, error) {
	if common.UsingLogDatabase(common.DatabaseTypeClickHouse) {
		return nil, 0, false, fmt.Errorf("model usage collection requires relational log identifiers")
	}
	query := LOG_DB.WithContext(ctx).Model(&Log{}).Where(
		"user_id = ? AND token_id = ? AND billing_context_ref = ? AND type = ? AND id > ?",
		userID, tokenID, bindingRef, LogTypeConsume, pageAfterLogID)
	if len(includeCompletionPeriods) == 0 || !includeCompletionPeriods[0] {
		query = query.Where("billing_policy_epoch <> ''")
	}
	if completedSince > 0 {
		query = query.Where("(id > ? OR created_at >= ? OR receipt_updated_at >= ?)", afterLogID, completedSince, completedSince)
	} else {
		query = query.Where("id > ?", afterLogID)
	}
	var logs []Log
	if err := query.Select("id, billing_policy_epoch, billing_product, model_name, request_started_at, created_at").
		Order("id").Limit(limit + 1).Find(&logs).Error; err != nil {
		return nil, 0, false, err
	}
	more := len(logs) > limit
	if more {
		logs = logs[:limit]
	}
	type activityKey struct {
		epoch, model string
		hour         int64
	}
	groups := make(map[activityKey]ModelUsageActivity)
	next := pageAfterLogID
	for _, entry := range logs {
		product := entry.BillingProduct
		if product == "" {
			product = entry.ModelName
		}
		period := entry.RequestStartedAt
		if entry.BillingPolicyEpoch == "" {
			period = entry.CreatedAt
		}
		key := activityKey{entry.BillingPolicyEpoch, product, period / 3600}
		group, exists := groups[key]
		if !exists {
			group = ModelUsageActivity{entry.BillingPolicyEpoch, product, period, period}
		} else {
			group.FromTimestamp = min(group.FromTimestamp, period)
			group.ToTimestamp = max(group.ToTimestamp, period)
		}
		groups[key] = group
		next = int64(entry.Id)
	}
	result := make([]ModelUsageActivity, 0, len(groups))
	for _, group := range groups {
		result = append(result, group)
	}
	slices.SortFunc(result, func(a, b ModelUsageActivity) int {
		if a.PolicyEpoch == b.PolicyEpoch {
			if a.Model == b.Model {
				return cmp.Compare(a.FromTimestamp, b.FromTimestamp)
			}
			return cmp.Compare(a.Model, b.Model)
		}
		return cmp.Compare(a.PolicyEpoch, b.PolicyEpoch)
	})
	return result, next, more, nil
}

type Stat struct {
	Quota                int    `json:"quota"`
	ManagedSpendingQuota *int64 `json:"managed_spending_quota,omitempty"`
	Rpm                  int    `json:"rpm"`
	Tpm                  int    `json:"tpm"`
	RequestCount         int64  `json:"request_count"`
	RequestStartedAt     *int64 `json:"request_started_at"`
	LastRequestStartedAt *int64 `json:"last_request_started_at"`
	InputTokens          *int64 `json:"input_tokens"`
	CacheReadTokens      *int64 `json:"cache_read_tokens"`
	OutputTokens         *int64 `json:"output_tokens"`
	MeteringAvailable    bool   `json:"metering_available" gorm:"-"`
}

// Metering uses the same source rows as the charge. Parse optional metadata in
// Go so malformed historical JSON or an oversized counter cannot break quota SUM.
func (stat *Stat) readMetering(query *gorm.DB) {
	rows, err := query.Session(&gorm.Session{}).Select("quota, prompt_tokens, completion_tokens, other").Rows()
	if err != nil {
		common.SysError(common.LogText("failed to query log stat: %s", err.Error()))
		return
	}
	defer rows.Close()
	total := LogTokenMetering{InputTokens: new(int64), CacheReadTokens: new(int64), OutputTokens: new(int64)}
	count, quota := int64(0), decimal.Zero
	for rows.Next() {
		var entry Log
		if err = LOG_DB.ScanRows(rows, &entry); err != nil {
			break
		}
		count++
		quota = quota.Add(decimal.NewFromInt(int64(entry.Quota)))
		measured := entry.TokenMetering()
		total.InputTokens = addLogTokenCounts(total.InputTokens, measured.InputTokens)
		total.CacheReadTokens = addLogTokenCounts(total.CacheReadTokens, measured.CacheReadTokens)
		total.OutputTokens = addLogTokenCounts(total.OutputTokens, measured.OutputTokens)
	}
	if err == nil {
		err = rows.Err()
	}
	if err != nil {
		common.SysError(common.LogText("failed to query log stat: %s", err.Error()))
		return
	}
	// A log may arrive or expire between these reads. Do not attach counters from
	// a different source set to the original charge observation.
	if count != stat.RequestCount || !quota.Equal(decimal.NewFromInt(int64(stat.Quota))) {
		return
	}
	stat.InputTokens, stat.CacheReadTokens, stat.OutputTokens = total.InputTokens, total.CacheReadTokens, total.OutputTokens
	stat.MeteringAvailable = true
}

func SumUsedQuota(logType int, startTimestamp int64, endTimestamp int64, modelName string, username string, tokenName string, channel int, group string, nativeIdentity ...LogFilter) (stat Stat, err error) {
	fields := "COALESCE(sum(quota), 0) quota, COUNT(*) request_count"
	if len(nativeIdentity) == 1 && nativeIdentity[0].BillingContextRef != nil && *nativeIdentity[0].BillingContextRef != "" {
		fields += ", COALESCE(SUM(CASE WHEN managed_spending_metered THEN quota ELSE 0 END), 0) managed_spending_quota"
	}
	timeColumn := "created_at"
	if len(nativeIdentity) == 1 && nativeIdentity[0].BillingPolicyEpoch != nil && *nativeIdentity[0].BillingPolicyEpoch != "" {
		timeColumn = "request_started_at"
		fields += ", MIN(request_started_at) request_started_at, MAX(request_started_at) last_request_started_at"
		if nativeIdentity[0].IncludeMetering {
			for _, field := range []string{"input_tokens", "cache_read_tokens", "output_tokens"} {
				column := "metered_" + field
				fields += fmt.Sprintf(", CASE WHEN COUNT(%s) = COUNT(*) AND COALESCE(SUM(%s), 0) <= %d THEN COALESCE(SUM(%s), 0) ELSE NULL END %s",
					column, column, common.MaxWalletQuota, column, field)
			}
		}
	}
	tx := LOG_DB.Table("logs").Select(fields)

	// 为rpm和tpm创建单独的查询
	rpmTpmQuery := LOG_DB.Table("logs").Select("count(*) rpm, COALESCE(sum(prompt_tokens), 0) + COALESCE(sum(completion_tokens), 0) tpm")
	if len(nativeIdentity) == 1 {
		nativeIdentity[0].BillingProduct = modelName
		modelName = ""
		tx, err = nativeIdentity[0].apply(tx)
		if err != nil {
			return stat, err
		}
		rpmTpmQuery, err = nativeIdentity[0].apply(rpmTpmQuery)
		if err != nil {
			return stat, err
		}
		if nativeIdentity[0].TokenVisibility != nil {
			tokenName = ""
		}
	}

	if tx, err = applyExplicitLogTextFilter(tx, "username", username); err != nil {
		return stat, err
	}
	if rpmTpmQuery, err = applyExplicitLogTextFilter(rpmTpmQuery, "username", username); err != nil {
		return stat, err
	}
	if tokenName != "" {
		tx = tx.Where("token_name = ?", tokenName)
		rpmTpmQuery = rpmTpmQuery.Where("token_name = ?", tokenName)
	}
	if startTimestamp != 0 {
		tx = tx.Where(timeColumn+" >= ?", startTimestamp)
	}
	if endTimestamp != 0 {
		tx = tx.Where(timeColumn+" <= ?", endTimestamp)
	}
	if tx, err = applyExplicitLogTextFilter(tx, "model_name", modelName); err != nil {
		return stat, err
	}
	if rpmTpmQuery, err = applyExplicitLogTextFilter(rpmTpmQuery, "model_name", modelName); err != nil {
		return stat, err
	}
	if channel != 0 {
		tx = tx.Where("channel_id = ?", channel)
		rpmTpmQuery = rpmTpmQuery.Where("channel_id = ?", channel)
	}
	if group != "" {
		tx = tx.Where(logGroupCol+" = ?", group)
		rpmTpmQuery = rpmTpmQuery.Where(logGroupCol+" = ?", group)
	}

	tx = tx.Where("type = ?", LogTypeConsume)
	rpmTpmQuery = rpmTpmQuery.Where("type = ?", LogTypeConsume)

	// 只统计最近60秒的rpm和tpm
	rpmTpmQuery = rpmTpmQuery.Where("created_at >= ?", time.Now().Add(-60*time.Second).Unix())

	// 执行查询
	if err := tx.Scan(&stat).Error; err != nil {
		common.SysError(common.LogText("failed to query log stat: %s", err.Error()))
		return stat, common.NewMessage("Failed to query statistics")
	}
	if len(nativeIdentity) == 1 && nativeIdentity[0].IncludeMetering {
		if timeColumn == "request_started_at" {
			stat.MeteringAvailable = true
		} else {
			stat.readMetering(tx)
		}
	}
	if len(nativeIdentity) == 1 && nativeIdentity[0].BillingPolicyEpoch != nil {
		return stat, nil // Financial collection does not need the console's last-minute rate.
	}
	var rateStat struct {
		Rpm int
		Tpm int
	}
	if err := rpmTpmQuery.Scan(&rateStat).Error; err != nil {
		common.SysError(common.LogText("failed to query rpm/tpm stat: %s", err.Error()))
		return stat, common.NewMessage("Failed to query statistics")
	}
	stat.Rpm = rateStat.Rpm
	stat.Tpm = rateStat.Tpm

	return stat, nil
}

func SumUsedToken(logType int, startTimestamp int64, endTimestamp int64, modelName string, username string, tokenName string) (token int) {
	tx := LOG_DB.Table("logs").Select("COALESCE(sum(prompt_tokens), 0) + COALESCE(sum(completion_tokens), 0)")
	if username != "" {
		tx = tx.Where("username = ?", username)
	}
	if tokenName != "" {
		tx = tx.Where("token_name = ?", tokenName)
	}
	if startTimestamp != 0 {
		tx = tx.Where("created_at >= ?", startTimestamp)
	}
	if endTimestamp != 0 {
		tx = tx.Where("created_at <= ?", endTimestamp)
	}
	if modelName != "" {
		tx = tx.Where("model_name = ?", modelName)
	}
	tx.Where("type = ?", LogTypeConsume).Scan(&token)
	return token
}

func CountOldLog(ctx context.Context, targetTimestamp int64) (int64, error) {
	var total int64
	if err := LOG_DB.WithContext(ctx).Model(&Log{}).Where("created_at < ?", targetTimestamp).Count(&total).Error; err != nil {
		return 0, err
	}
	return total, nil
}

func DeleteOldLogBatch(ctx context.Context, targetTimestamp int64, limit int) (int64, error) {
	if limit <= 0 {
		limit = 100
	}
	if nil != ctx.Err() {
		return 0, ctx.Err()
	}

	if common.UsingLogDatabase(common.DatabaseTypeClickHouse) {
		// ClickHouse DELETE is a heavy mutation that rewrites data parts, so
		// per-batch mutations would be pathologically slow. Remove all matching
		// rows in a single synchronous mutation regardless of limit; the reported
		// count lets the caller's progress loop complete in one pass.
		total, err := CountOldLog(ctx, targetTimestamp)
		if err != nil {
			return 0, err
		}
		if total == 0 {
			return 0, nil
		}
		if err := LOG_DB.WithContext(ctx).Exec(
			"ALTER TABLE logs DELETE WHERE created_at < ? SETTINGS mutations_sync = 1",
			targetTimestamp,
		).Error; err != nil {
			return 0, err
		}
		return total, nil
	}

	result := LOG_DB.WithContext(ctx).Where("created_at < ?", targetTimestamp).Limit(limit).Delete(&Log{})
	if nil != result.Error {
		return 0, result.Error
	}
	return result.RowsAffected, nil
}
