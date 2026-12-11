package model

import (
	"errors"
	"fmt"
	"strings"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/setting/operation_setting"
	"github.com/bytedance/gopkg/util/gopool"
	"gorm.io/gorm"
)

type Token struct {
	Id                      int            `json:"id" gorm:"index:idx_token_managed_subject,priority:3"`
	UserId                  int            `json:"user_id" gorm:"index;index:idx_token_managed_subject,priority:1"`
	Key                     string         `json:"key" gorm:"type:varchar(128);uniqueIndex"`
	Status                  int            `json:"status" gorm:"default:1"`
	SelfDisabledByUserID    int            `json:"-" gorm:"not null;default:0"`
	Name                    string         `json:"name" gorm:"index" `
	CreatedTime             int64          `json:"created_time" gorm:"bigint"`
	AccessedTime            int64          `json:"accessed_time" gorm:"bigint"`
	ExpiredTime             int64          `json:"expired_time" gorm:"bigint;default:-1"` // -1 means never expired
	RemainQuota             int            `json:"remain_quota" gorm:"default:0"`
	UnlimitedQuota          bool           `json:"unlimited_quota"`
	ModelLimitsEnabled      bool           `json:"model_limits_enabled"`
	ModelLimits             string         `json:"model_limits" gorm:"type:text"`
	AllowIps                *string        `json:"allow_ips" gorm:"default:''"`
	UsedQuota               int            `json:"used_quota" gorm:"default:0"` // used quota
	Group                   string         `json:"group" gorm:"default:''"`
	CrossGroupRetry         bool           `json:"cross_group_retry"` // 跨分组重试，仅auto分组有效
	AutoGroups              string         `json:"-" gorm:"type:text"`
	DeletedAt               gorm.DeletedAt `gorm:"index"`
	QuotaRevision           int64          `json:"quota_revision" gorm:"not null;default:0"`
	SpendingRevision        int64          `json:"-" gorm:"not null;default:0"`
	SpendingCeiling         *int64         `json:"-"`
	SpendingUsed            int64          `json:"-" gorm:"not null;default:0"`
	SpendingInFlight        int64          `json:"-" gorm:"not null;default:0"`
	SpendingMeteringRevision int64         `json:"-" gorm:"not null;default:0"`
	MetadataRevision        int64          `json:"-" gorm:"not null;default:1"`
	QuotaMutationRef        string         `json:"-" gorm:"type:varchar(32)"`
	ManagementCreatorID     int            `json:"management_creator_id,omitempty" gorm:"not null;default:0"`
	ManagedSubjectRef       string         `json:"managed_subject_ref,omitempty" gorm:"type:varchar(128);not null;default:'';index:idx_token_managed_subject,priority:2"`
	ManagedBindingRef       string         `json:"managed_binding_ref,omitempty" gorm:"type:varchar(36)"`
	BillingContextRef       *string        `json:"billing_context_ref,omitempty" gorm:"type:varchar(36);uniqueIndex"`
	CreationRequestSHA      string         `json:"-" gorm:"type:varchar(64)"`
	BillingContextConfirmed bool           `json:"-" gorm:"not null;default:false"`
	CacheSchemaVersion      int            `json:"-" gorm:"-"`
	// 允许用此令牌查询所属用户的额度；新建令牌默认开启，已有令牌升级后保持关闭
	AllowUserQuotaQuery bool   `json:"allow_user_quota_query"`
	CacheExpiresAt      int64  `json:"-" gorm:"-"`
	CacheMAC            string `json:"-" gorm:"-"`
	resourceScope       *ManagedResourceScope
}

var ErrManagedResourceScopeDenied = errors.New("managed resource scope denied")
var ErrTokenDeletionNotAllowed = errors.New("API keys cannot be deleted. Disable the key instead.")

// ManagedResourceScope comes from the trusted authorizer, never request JSON.
// A restricted scope without a subject cannot fall back to the whole account.
type ManagedResourceScope struct {
	OwnerID     int
	ActorID     int
	SubjectRef  string
	Restricted  bool
	StrictBatch bool
}

func validManagedSubjectRef(subject string) bool {
	return subject != "" && len(subject) <= 128 && subject == strings.TrimSpace(subject) && !strings.ContainsRune(subject, '\x00')
}

func (scope ManagedResourceScope) apply(query *gorm.DB, prefix string) (*gorm.DB, error) {
	if scope.OwnerID <= 0 || scope.Restricted && !validManagedSubjectRef(scope.SubjectRef) {
		return nil, ErrManagedResourceScopeDenied
	}
	query = query.Where(prefix+"user_id = ?", scope.OwnerID)
	if scope.Restricted {
		query = query.Where(prefix+"managed_subject_ref = ?", scope.SubjectRef)
		// Preserve the indexed predicate and exact identity with MySQL's
		// commonly case-insensitive default text collation.
		mysql := common.UsingMainDatabase(common.DatabaseTypeMySQL)
		if prefix == "logs." {
			mysql = common.UsingLogDatabase(common.DatabaseTypeMySQL)
		}
		if mysql {
			query = query.Where("BINARY "+prefix+"managed_subject_ref = ?", scope.SubjectRef)
		}
	}
	return query, nil
}

func (token *Token) mutationQuery(tx *gorm.DB) (*gorm.DB, error) {
	scope := ManagedResourceScope{OwnerID: token.UserId}
	if token.resourceScope != nil {
		scope = *token.resourceScope
	}
	return scope.apply(lockForUpdate(tx), "")
}

func (token *Token) GetAutoGroups() ([]string, error) {
	if token.AutoGroups == "" {
		return nil, nil
	}
	var groups []string
	if err := common.UnmarshalJsonStr(token.AutoGroups, &groups); err != nil {
		return nil, err
	}
	return groups, nil
}

func (token *Token) SetAutoGroups(groups []string) error {
	if len(groups) == 0 {
		token.AutoGroups = ""
		return nil
	}
	data, err := common.Marshal(groups)
	if err != nil {
		return err
	}
	token.AutoGroups = string(data)
	return nil
}

func (token *Token) Clean() {
	token.Key = ""
}

func MaskTokenKey(key string) string {
	if key == "" {
		return ""
	}
	if len(key) <= 4 {
		return strings.Repeat("*", len(key))
	}
	if len(key) <= 8 {
		return key[:2] + "****" + key[len(key)-2:]
	}
	return key[:4] + "**********" + key[len(key)-4:]
}

func (token *Token) GetFullKey() string {
	return token.Key
}

func (token *Token) GetMaskedKey() string {
	return MaskTokenKey(token.Key)
}

func (token *Token) GetIpLimits() []string {
	// delete empty spaces
	//split with \n
	ipLimits := make([]string, 0)
	if token.AllowIps == nil {
		return ipLimits
	}
	cleanIps := strings.ReplaceAll(*token.AllowIps, " ", "")
	if cleanIps == "" {
		return ipLimits
	}
	ips := strings.SplitSeq(cleanIps, "\n")
	for ip := range ips {
		ip = strings.TrimSpace(ip)
		ip = strings.ReplaceAll(ip, ",", "")
		if ip != "" {
			ipLimits = append(ipLimits, ip)
		}
	}
	return ipLimits
}

func GetAllUserTokens(userId int, startIdx int, num int, externalOnly ...bool) ([]*Token, error) {
	return (ManagedResourceScope{OwnerID: userId}).GetAllTokens(startIdx, num, externalOnly...)
}

func (scope ManagedResourceScope) GetAllTokens(startIdx int, num int, externalOnly ...bool) ([]*Token, error) {
	var tokens []*Token
	query, err := scope.apply(visibleTokenQuery(DB, externalOnly), "")
	if err != nil {
		return nil, err
	}
	err = query.Order("id desc").Limit(num).Offset(startIdx).Find(&tokens).Error
	for _, token := range tokens {
		token.resourceScope = &scope
	}
	return tokens, err
}

// sanitizeLikePattern 校验并清洗用户输入的 LIKE 搜索模式。
// 规则：
//  1. 转义 ! 和 _（使用 ! 作为 ESCAPE 字符，兼容 MySQL/PostgreSQL/SQLite）
//  2. 连续的 % 合并为单个 %
//  3. 最多允许 2 个 %
//  4. 含 % 时（模糊搜索），去掉 % 后关键词长度必须 >= 2
//  5. 不含 % 时按精确匹配
func sanitizeLikePattern(input string) (string, error) {
	// 1. 先转义 ESCAPE 字符 ! 自身，再转义 _
	//    使用 ! 而非 \ 作为 ESCAPE 字符，避免 MySQL 中反斜杠的字符串转义问题
	input = strings.ReplaceAll(input, "!", "!!")
	input = strings.ReplaceAll(input, `_`, `!_`)

	if err := validateLikePattern(input); err != nil {
		return "", err
	}

	// 5. 无 % 时，精确全匹配
	return input, nil
}

func validateLikePattern(input string) error {
	// 1. 连续的 % 直接拒绝
	if strings.Contains(input, "%%") {
		return common.NewMessage("The search pattern cannot contain consecutive % wildcards")
	}

	// 2. 统计 % 数量，不得超过 2
	count := strings.Count(input, "%")
	if count > 2 {
		return common.NewMessage("The search pattern can contain at most 2 % wildcards")
	}

	// 3. 含 % 时，去掉 % 后关键词长度必须 >= 2
	if count > 0 {
		stripped := strings.ReplaceAll(input, "%", "")
		if len(stripped) < 2 {
			return common.NewMessage("Fuzzy search keywords must be at least 2 characters long")
		}
	}

	return nil
}

const searchHardLimit = 100

func SearchUserTokens(userId int, keyword string, token string, offset int, limit int, humanMetadata bool) (tokens []*Token, total int64, err error) {
	return (ManagedResourceScope{OwnerID: userId}).SearchTokens(keyword, token, offset, limit, humanMetadata)
}

func (scope ManagedResourceScope) SearchTokens(keyword string, token string, offset int, limit int, humanMetadata bool) (tokens []*Token, total int64, err error) {
	// model 层强制截断
	if limit <= 0 || limit > searchHardLimit {
		limit = searchHardLimit
	}
	if offset < 0 {
		offset = 0
	}

	if token != "" {
		token = strings.TrimPrefix(token, "sk-")
	}
	baseQuery, err := scope.apply(visibleTokenQuery(DB.Model(&Token{}), []bool{humanMetadata && token != ""}), "")
	if err != nil {
		return nil, 0, err
	}

	// 超量用户（令牌数超过上限）只允许精确搜索，禁止模糊搜索
	maxTokens := operation_setting.GetMaxUserTokens()
	hasFuzzy := strings.Contains(keyword, "%") || strings.Contains(token, "%")
	if hasFuzzy {
		count, err := scope.CountTokens()
		if err != nil {
			common.SysLog(common.LogText("failed to count user tokens: %s", err.Error()))
			return nil, 0, common.NewMessage("Failed to get the token count")
		}
		if int(count) > maxTokens {
			return nil, 0, common.NewMessage("Token count exceeds the limit. Only exact search is allowed, do not use the % wildcard")
		}
	}

	// 非空才加 LIKE 条件，空则跳过（不过滤该字段）
	if keyword != "" {
		keywordPattern, err := sanitizeLikePattern(keyword)
		if err != nil {
			return nil, 0, err
		}
		baseQuery = baseQuery.Where("name LIKE ? ESCAPE '!'", keywordPattern)
	}
	if token != "" {
		tokenPattern, err := sanitizeLikePattern(token)
		if err != nil {
			return nil, 0, err
		}
		baseQuery = baseQuery.Where(commonKeyCol+" LIKE ? ESCAPE '!'", tokenPattern)
	}

	// 先查匹配总数（用于分页，受 maxTokens 上限保护，避免全表 COUNT）
	err = baseQuery.Limit(maxTokens).Count(&total).Error
	if err != nil {
		common.SysError(common.LogText("failed to count search tokens: %s", err.Error()))
		return nil, 0, common.NewMessage("Failed to search tokens")
	}

	// 再分页查数据
	err = baseQuery.Order("id desc").Offset(offset).Limit(limit).Find(&tokens).Error
	if err != nil {
		common.SysError(common.LogText("failed to search tokens: %s", err.Error()))
		return nil, 0, common.NewMessage("Failed to search tokens")
	}
	for _, token := range tokens {
		token.resourceScope = &scope
	}
	return tokens, total, nil
}

func ValidateUserToken(key string) (token *Token, err error) {
	if key == "" {
		return nil, ErrTokenNotProvided
	}
	token, err = GetTokenByKey(key, false)
	if err == nil && common.RedisEnabled && token.hasManagedBillingContext() && token.Status == common.TokenStatusEnabled {
		// Signed authentication metadata may be cached, while managed wallet
		// admissions and readbacks use the committed SQL balance.
		token, err = GetTokenByKey(key, true)
	}
	if err == nil {
		if token.Status == common.TokenStatusExhausted ||
			token.Status == common.TokenStatusExpired ||
			token.Status != common.TokenStatusEnabled {
			return token, ErrTokenInvalid
		}
		if token.ExpiredTime != -1 && token.ExpiredTime < common.GetTimestamp() {
			if !common.RedisEnabled {
				token.Status = common.TokenStatusExpired
				err := token.SelectUpdate()
				if err != nil {
					common.SysLog(common.LogText("failed to update token status%s", err.Error()))
				}
			}
			return token, ErrTokenInvalid
		}
		if !token.UnlimitedQuota && token.RemainQuota <= 0 {
			if !common.RedisEnabled {
				token.Status = common.TokenStatusExhausted
				err := token.SelectUpdate()
				if err != nil {
					common.SysLog(common.LogText("failed to update token status%s", err.Error()))
				}
			}
			return token, ErrTokenInvalid
		}
		return token, nil
	}
	common.SysLog(common.LogText("ValidateUserToken: failed to get token: %s", err.Error()))
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrTokenInvalid
	}
	return nil, fmt.Errorf("%w: %v", ErrDatabase, err)
}

func GetTokenByIds(id int, userId int, externalOnly ...bool) (*Token, error) {
	return (ManagedResourceScope{OwnerID: userId}).GetToken(id, externalOnly...)
}

func (scope ManagedResourceScope) GetToken(id int, externalOnly ...bool) (*Token, error) {
	if id <= 0 {
		return nil, common.NewMessage("Token ID or user ID is empty")
	}
	query, err := scope.apply(visibleTokenQuery(DB, externalOnly), "")
	if err != nil {
		return nil, err
	}
	token := Token{Id: id, resourceScope: &scope}
	err = query.First(&token, "id = ?", id).Error
	if scope.Restricted && errors.Is(err, gorm.ErrRecordNotFound) {
		err = ErrManagedResourceScopeDenied
	}
	return &token, err
}

func GetTokenById(id int) (*Token, error) {
	if id == 0 {
		return nil, errors.New("token id is empty")
	}
	token := Token{Id: id}
	var err error = nil
	err = DB.First(&token, "id = ?", id).Error
	return &token, err
}

func GetTokenByKey(key string, fromDB bool) (token *Token, err error) {
	if !fromDB && common.RedisEnabled {
		// Try Redis first
		token, err := cacheGetTokenByKey(key)
		if err == nil {
			return token, nil
		}
		// Don't return error - fall through to DB
	}
	token = &Token{}
	if err = DB.Where(commonKeyCol+" = ?", key).First(token).Error; err != nil {
		return nil, err
	}
	if common.RedisEnabled {
		// 用数据库快照初始化或修复元数据，Lua 保留正在使用的额度计数。
		// 初始化失败不影响本次读取。
		if _, cacheErr := cacheInitToken(*token); cacheErr != nil {
			if errors.Is(cacheErr, ErrTokenQuotaUpdateUnknown) || errors.Is(cacheErr, ErrTokenMetadataStale) {
				return nil, cacheErr
			}
			common.SysLog(common.LogText("failed to init token cache: %s", cacheErr.Error()))
		}
	}
	return token, nil
}

func (token *Token) hasManagedBillingContext() bool {
	return token.BillingContextRef != nil && *token.BillingContextRef != ""
}

func (token *Token) Insert() error {
	token.SelfDisabledByUserID = 0
	var err error
	err = DB.Create(token).Error
	return err
}

var ErrBillingContextConflict = errors.New("key billing context conflicts with its original creation")
var ErrBillingContextRetired = errors.New("the original key creation was retired")

// BindPlaygroundBillingContext applies a confirmed control-plane receipt once.
func BindPlaygroundBillingContext(userID int, reference string) error {
	if userID <= 0 || len(reference) != 36 {
		return ErrBillingContextConflict
	}
	err := DB.Transaction(func(tx *gorm.DB) error {
		var user User
		if err := lockForUpdate(tx).Select("id", "playground_billing_context_ref").First(&user, userID).Error; err != nil {
			return err
		}
		if user.PlaygroundBillingContextRef != nil {
			if *user.PlaygroundBillingContextRef != reference {
				return ErrBillingContextConflict
			}
			return nil
		}
		return tx.Model(&user).Update("playground_billing_context_ref", reference).Error
	})
	if err != nil {
		return err
	}
	user, err := GetUserById(userID, false)
	if err != nil {
		return err
	}
	return updateUserCache(*user)
}

func GetPlaygroundBillingContext(userID int) (*string, error) {
	var user User
	err := DB.Select("id", "playground_billing_context_ref").First(&user, userID).Error
	return user.PlaygroundBillingContextRef, err
}

func GetTokenByBillingContext(userID int, reference string) (*Token, error) {
	var token Token
	err := DB.Where("user_id = ? AND billing_context_ref = ?", userID, reference).First(&token).Error
	return &token, err
}

// InsertPendingBillingToken creates one disabled key per immutable context.
// A retry never changes the original key, parameters, or later user status.
func (token *Token) InsertPendingBillingToken() error {
	if token.BillingContextRef == nil || *token.BillingContextRef == "" || len(token.CreationRequestSHA) != 64 || token.ManagedSubjectRef != "" {
		return ErrBillingContextConflict
	}
	var previous Token
	read := func() error {
		err := DB.Unscoped().Where("billing_context_ref = ?", *token.BillingContextRef).First(&previous).Error
		if err == nil {
			if previous.UserId != token.UserId || previous.CreationRequestSHA != token.CreationRequestSHA || previous.ManagedBindingRef != token.ManagedBindingRef {
				return ErrBillingContextConflict
			}
			if previous.DeletedAt.Valid {
				return ErrBillingContextRetired
			}
			*token = previous
		}
		return err
	}
	err := read()
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return err
	}
	token.Status, token.BillingContextConfirmed, token.SelfDisabledByUserID = common.TokenStatusDisabled, false, 0
	if err = DB.Create(token).Error; err != nil {
		if recovered := read(); !errors.Is(recovered, gorm.ErrRecordNotFound) {
			return recovered
		}
	}
	return err
}

// ConfirmBillingContext accepts a subject only from the trusted creation receipt.
// Existing confirmed attribution, including legacy empty attribution, is immutable.
func (token *Token) ConfirmBillingContext(subject ...string) (err error) {
	if len(subject) > 1 || len(subject) == 1 && subject[0] != "" && !validManagedSubjectRef(subject[0]) {
		return ErrBillingContextConflict
	}
	var attempted int64
	defer func() { token.resolveMetadataOutcome(&err, attempted) }()
	err = DB.Transaction(func(tx *gorm.DB) error {
		var current Token
		if err := lockForUpdate(tx).Where("id = ? AND user_id = ?", token.Id, token.UserId).First(&current).Error; err != nil {
			return err
		}
		if current.BillingContextRef == nil || token.BillingContextRef == nil || *current.BillingContextRef != *token.BillingContextRef || current.CreationRequestSHA != token.CreationRequestSHA {
			return ErrBillingContextConflict
		}
		if current.BillingContextConfirmed && len(subject) == 1 && current.ManagedSubjectRef != subject[0] {
			return ErrBillingContextConflict
		}
		if !current.BillingContextConfirmed {
			if len(subject) == 1 {
				if current.ManagedSubjectRef != "" && current.ManagedSubjectRef != subject[0] {
					return ErrBillingContextConflict
				}
				current.ManagedSubjectRef = subject[0]
			}
			next := max(current.MetadataRevision, 1) + 1
			attempted, token.Key = next, current.Key
			if err := setTokenMetadataFence(current.Key, next); err != nil {
				return err
			}
			if err := tx.Model(&current).Updates(map[string]any{"billing_context_confirmed": true, "status": common.TokenStatusEnabled,
				"metadata_revision": next, "managed_subject_ref": current.ManagedSubjectRef, "self_disabled_by_user_id": 0}).Error; err != nil {
				return err
			}
			current.BillingContextConfirmed, current.Status, current.SelfDisabledByUserID = true, common.TokenStatusEnabled, 0
			current.MetadataRevision = next
		}
		current.resourceScope = token.resourceScope
		*token = current
		return nil
	})
	if err == nil {
		err = publishCommittedTokenMetadata(token.Key, token.MetadataRevision)
	}
	return err
}

var ErrTokenQuotaRevisionConflict = errors.New("token quota revision conflict")
var ErrTokenQuotaUpdateUnknown = errors.New("token quota update outcome is unknown")

type TokenQuotaAdjustment struct {
	Delta            int
	ExpectedRevision int64
}

// Update never writes a loaded balance. Explicit quota increments are bound to
// a management revision, so a lost response cannot turn a retry into more quota.
func (token *Token) Update(adjustments ...TokenQuotaAdjustment) (err error) {
	if token.resourceScope != nil && token.resourceScope.Restricted {
		return ErrManagedResourceScopeDenied
	}
	var attempted int64
	defer func() { token.resolveMetadataOutcome(&err, attempted) }()
	if len(adjustments) > 1 {
		return errors.New("invalid quota adjustment")
	}
	adjustment := TokenQuotaAdjustment{}
	if len(adjustments) == 1 {
		adjustment = adjustments[0]
	}
	delta := adjustment.Delta
	if delta > common.MaxWalletQuota || delta < -common.MaxWalletQuota || adjustment.ExpectedRevision < 0 {
		return errors.New("invalid quota adjustment")
	}
	cacheAdjusted := false
	mutationRef := common.GetUUID()
	bodyCompleted := false
	compensate := func() {
		if !cacheAdjusted {
			return
		}
		result, compensateErr := cacheReverseTokenBudget(token.Id, token.Key, -delta, adjustment.ExpectedRevision)
		if compensateErr != nil || result != cacheQuotaOK {
			common.SysError("failed to compensate token quota adjustment")
			err = errors.Join(ErrTokenQuotaUpdateUnknown, err, errors.New("token quota adjustment compensation failed"), compensateErr)
		}
		cacheAdjusted = false
	}
	err = DB.Transaction(func(tx *gorm.DB) (writeErr error) {
		var current Token
		lockedQuery, writeErr := token.mutationQuery(tx)
		if writeErr != nil {
			return writeErr
		}
		if writeErr = lockedQuery.First(&current, token.Id).Error; writeErr != nil {
			return writeErr
		}
		if current.ManagedSubjectRef != token.ManagedSubjectRef {
			return ErrManagedResourceScopeDenied
		}
		if current.SpendingCeiling != nil && (delta > 0 || token.UnlimitedQuota && !current.UnlimitedQuota) &&
			(token.UnlimitedQuota || int64(delta) > *current.SpendingCeiling-current.SpendingUsed-current.SpendingInFlight) {
			return ErrManagedSpendingLimit
		}
		if delta != 0 {
			if current.QuotaRevision != adjustment.ExpectedRevision {
				return ErrTokenQuotaRevisionConflict
			}
			if common.RedisEnabled && !current.hasManagedBillingContext() {
				result, cacheErr := cacheAdjustTokenBudget(token.Id, token.Key, delta, adjustment.ExpectedRevision)
				if cacheErr == nil && result == cacheQuotaMiss {
					// Hydrate from the transaction's locked snapshot without a second DB connection.
					if _, cacheErr = cacheInitToken(current); cacheErr == nil {
						result, cacheErr = cacheAdjustTokenBudget(token.Id, token.Key, delta, adjustment.ExpectedRevision)
					}
				}
				if cacheErr != nil {
					return errors.Join(ErrTokenQuotaUpdateUnknown, cacheErr)
				}
				if result == cacheQuotaConflict {
					return ErrTokenQuotaRevisionConflict
				}
				if result == cacheQuotaUnknown {
					return ErrTokenQuotaUpdateUnknown
				}
				if result != cacheQuotaOK {
					return errors.New("token quota adjustment unavailable or insufficient")
				}
				cacheAdjusted = true
			}
		}
		// Run failed-write compensation while the DB row lock is still held.
		defer func() {
			if writeErr != nil && cacheAdjusted {
				err = writeErr
				compensate()
				writeErr = err
			}
		}()
		next := max(current.MetadataRevision, 1) + 1
		attempted, token.Key = next, current.Key
		if cacheErr := setTokenMetadataFence(current.Key, next); cacheErr != nil {
			return cacheErr
		}
		changes := map[string]any{"name": token.Name, "expired_time": token.ExpiredTime,
			"unlimited_quota": token.UnlimitedQuota, "model_limits_enabled": token.ModelLimitsEnabled,
			"model_limits": token.ModelLimits, "allow_ips": token.AllowIps, "group": token.Group,
			"cross_group_retry": token.CrossGroupRetry, "auto_groups": token.AutoGroups,
			"allow_user_quota_query": token.AllowUserQuotaQuery, "metadata_revision": next}
		query := tx.Model(token)
		if delta != 0 {
			changes["remain_quota"] = gorm.Expr("remain_quota + ?", delta)
			changes["quota_revision"] = gorm.Expr("quota_revision + 1")
			changes["quota_mutation_ref"] = mutationRef
			query = query.Where("quota_revision = ? AND remain_quota + ? >= 0 AND remain_quota + ? <= ?", adjustment.ExpectedRevision, delta, delta, common.MaxWalletQuota)
		}
		result := query.Updates(changes)
		if result.Error != nil {
			return result.Error
		}
		if delta != 0 && result.RowsAffected != 1 {
			return errors.New("token quota adjustment unavailable or insufficient")
		}
		bodyCompleted = true
		token.MetadataRevision = next
		return nil
	})
	if err != nil && delta != 0 && bodyCompleted {
		commitErr := err
		// COMMIT can succeed even when its acknowledgement is lost. Read the
		// exact mutation marker under the same row lock before any compensation.
		resolutionErr := DB.Transaction(func(tx *gorm.DB) error {
			var current Token
			if readErr := lockForUpdate(tx).First(&current, token.Id).Error; readErr != nil {
				return readErr
			}
			if current.QuotaMutationRef == mutationRef {
				err = nil
				return nil
			}
			if current.QuotaRevision != adjustment.ExpectedRevision {
				return ErrTokenQuotaUpdateUnknown
			}
			err = commitErr
			compensate()
			return nil
		})
		if resolutionErr != nil {
			return errors.Join(ErrTokenQuotaUpdateUnknown, commitErr, resolutionErr)
		}
	}
	if err == nil && cacheAdjusted {
		result, cacheErr := cacheConfirmTokenBudget(token.Id, token.Key, adjustment.ExpectedRevision+1)
		if cacheErr != nil || (result != cacheQuotaOK && result != cacheQuotaMiss) {
			return errors.Join(ErrTokenQuotaUpdateUnknown, cacheErr)
		}
	}
	if err == nil {
		err = publishCommittedTokenMetadata(token.Key, token.MetadataRevision)
	}
	return err
}

func (token *Token) SelectUpdate() (err error) {
	if token.Status == common.TokenStatusEnabled && token.BillingContextRef != nil && !token.BillingContextConfirmed {
		return ErrBillingContextConflict
	}
	return token.mutateMetadata(map[string]any{"status": token.Status})
}

// CanSelfEnable is a presentation hint over the current stored facts. The
// mutation checks them again under the row lock and retains quota reservations.
func (token *Token) CanSelfEnable(actorID int) bool {
	return actorID > 0 && token.SelfDisabledByUserID == actorID && token.ManagedSubjectRef != "" &&
		token.Status == common.TokenStatusDisabled && !token.DeletedAt.Valid && token.ManagedBindingRef == "" &&
		(token.BillingContextRef == nil || token.BillingContextConfirmed) &&
		(token.ExpiredTime == -1 || token.ExpiredTime > common.GetTimestamp()) &&
		(token.UnlimitedQuota || token.RemainQuota > 0)
}

// UpdateManagedName cannot overwrite concurrently updated quota or routing.
func (token *Token) UpdateManagedName(name string) error {
	if len(name) > 50 {
		return errors.New("token name is too long")
	}
	return token.mutateMetadata(map[string]any{"name": name})
}

// Created model keys retain their identity and history. Revocation uses status.
func (token *Token) Delete() error {
	return ErrTokenDeletionNotAllowed
}

// mutateMetadata serializes control-plane mutations, not inference requests.
func (token *Token) mutateMetadata(fields map[string]any) (err error) {
	var attempted int64
	defer func() { token.resolveMetadataOutcome(&err, attempted) }()
	err = DB.Transaction(func(tx *gorm.DB) error {
		var current Token
		query, err := token.mutationQuery(tx)
		if err != nil {
			return err
		}
		if err := query.First(&current, token.Id).Error; err != nil {
			if token.resourceScope != nil && token.resourceScope.Restricted && errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrManagedResourceScopeDenied
			}
			return err
		}
		if current.ManagedSubjectRef != token.ManagedSubjectRef {
			return ErrManagedResourceScopeDenied
		}
		if token.resourceScope != nil && token.resourceScope.Restricted {
			for field, value := range fields {
				if field != "name" && (field != "status" || value != common.TokenStatusDisabled && value != common.TokenStatusEnabled) {
					return ErrManagedResourceScopeDenied
				}
			}
		}
		if status, changed := fields["status"].(int); changed {
			selfDisabledBy := 0
			if token.resourceScope != nil && token.resourceScope.Restricted {
				actorID := token.resourceScope.ActorID
				if current.ManagedBindingRef != "" {
					return ErrManagedResourceScopeDenied
				}
				if status == common.TokenStatusEnabled {
					if !current.CanSelfEnable(actorID) {
						return ErrManagedResourceScopeDenied
					}
					if common.RedisEnabled && !current.hasManagedBillingContext() {
						if _, err := cacheInitToken(current); err != nil {
							return err
						}
						cached, err := cacheGetTokenByKey(current.Key)
						if err != nil {
							return err
						}
						if !current.UnlimitedQuota && cached.RemainQuota <= 0 {
							return ErrManagedResourceScopeDenied
						}
					}
				} else if current.Status == common.TokenStatusEnabled {
					selfDisabledBy = max(actorID, 0)
				} else if current.Status == common.TokenStatusDisabled {
					selfDisabledBy = current.SelfDisabledByUserID
				}
			}
			if status == common.TokenStatusEnabled && current.BillingContextRef != nil && !current.BillingContextConfirmed {
				return ErrBillingContextConflict
			}
			fields["self_disabled_by_user_id"] = selfDisabledBy
		}
		next := max(current.MetadataRevision, 1) + 1
		attempted, token.Key = next, current.Key
		if err := setTokenMetadataFence(current.Key, next); err != nil {
			return err
		}
		fields["metadata_revision"] = next
		if err := tx.Model(&current).Updates(fields).Error; err != nil {
			return err
		}
		token.Key, token.MetadataRevision = current.Key, next
		if name, ok := fields["name"].(string); ok {
			token.Name = name
		}
		if source, ok := fields["self_disabled_by_user_id"].(int); ok {
			token.SelfDisabledByUserID = source
		}
		return nil
	})
	if err == nil {
		err = publishCommittedTokenMetadata(token.Key, token.MetadataRevision)
	}
	return err
}

// A locked control-plane read distinguishes rollback from committed state.
// It never clears a concurrently newer mutation's fence or changes Key status.
func (token *Token) resolveMetadataOutcome(operationErr *error, attempted int64) {
	if *operationErr == nil || attempted <= 0 || !common.RedisEnabled {
		return
	}
	if err := DB.Transaction(func(tx *gorm.DB) error {
		var current Token
		if err := lockForUpdate(tx.Unscoped()).First(&current, token.Id).Error; err != nil {
			return err
		}
		if current.Key != token.Key {
			return ErrBillingContextConflict
		}
		return resolveTokenMetadataFence(current.Key, max(current.MetadataRevision, 1), attempted)
	}); err != nil {
		*operationErr = errors.Join(*operationErr, ErrTokenMetadataStale)
	}
}

func (token *Token) IsModelLimitsEnabled() bool {
	return token.ModelLimitsEnabled
}

func (token *Token) GetModelLimits() []string {
	if token.ModelLimits == "" {
		return []string{}
	}
	return strings.Split(token.ModelLimits, ",")
}

func (token *Token) GetModelLimitsMap() map[string]bool {
	limits := token.GetModelLimits()
	limitsMap := make(map[string]bool)
	for _, limit := range limits {
		limitsMap[limit] = true
	}
	return limitsMap
}

func DisableModelLimits(tokenId int) error {
	token, err := GetTokenById(tokenId)
	if err != nil {
		return err
	}
	token.ModelLimitsEnabled = false
	token.ModelLimits = ""
	return token.Update()
}

func DeleteTokenById(id int, userId int) (err error) {
	// Why we need userId here? In case user want to delete other's token.
	if id == 0 || userId == 0 {
		return common.NewMessage("Token ID or user ID is empty")
	}
	token := Token{Id: id, UserId: userId}
	err = DB.Where(token).First(&token).Error
	if err != nil {
		return err
	}
	return token.Delete()
}

func IncreaseTokenQuota(id int, key string, quota int) error {
	if quota < 0 {
		return errors.New("quota cannot be negative")
	}
	return adjustTokenQuota(id, key, quota)
}

func DecreaseTokenQuota(id int, key string, quota int) error {
	if quota < 0 {
		return errors.New("quota cannot be negative")
	}
	return adjustTokenQuota(id, key, -quota)
}

func adjustTokenQuota(id int, key string, delta int) error {
	if common.RedisEnabled || common.BatchUpdateEnabled {
		token, err := managedQuotaToken(id)
		if err != nil {
			return err
		}
		if token != nil {
			if token.Key != key {
				return gorm.ErrRecordNotFound
			}
			if err = increaseTokenQuota(id, delta); err == nil {
				invalidateManagedWalletQuotaCache(0, token.Key)
			}
			return err
		}
	}
	if common.RedisEnabled {
		gopool.Go(func() {
			if _, err := cacheApplyTokenQuotaDelta(id, key, int64(delta)); err != nil {
				common.SysLog(common.LogText("failed to update cached token quota: %s", err.Error()))
			}
		})
	}
	if common.BatchUpdateEnabled {
		addNewRecord(BatchUpdateTypeTokenQuota, id, delta)
		return nil
	}
	return increaseTokenQuota(id, delta)
}

func increaseTokenQuota(id int, quota int) (err error) {
	err = DB.Model(&Token{}).Where("id = ?", id).Updates(
		map[string]any{
			"remain_quota":  gorm.Expr("remain_quota + ?", quota),
			"used_quota":    gorm.Expr("used_quota - ?", quota),
			"accessed_time": common.GetTimestamp(),
		},
	).Error
	return err
}

// CountUserTokens returns total number of tokens for the given user, used for pagination
func CountUserTokens(userId int, externalOnly ...bool) (int64, error) {
	return (ManagedResourceScope{OwnerID: userId}).CountTokens(externalOnly...)
}

func (scope ManagedResourceScope) CountTokens(externalOnly ...bool) (int64, error) {
	var total int64
	query, err := scope.apply(visibleTokenQuery(DB.Model(&Token{}), externalOnly), "")
	if err != nil {
		return 0, err
	}
	err = query.Count(&total).Error
	return total, err
}

func (scope ManagedResourceScope) batch(query *gorm.DB, ids []int, externalOnly []bool) ([]Token, error) {
	if scope.Restricted || scope.StrictBatch {
		query = query.Unscoped()
	}
	query, err := scope.apply(visibleTokenQuery(query, externalOnly), "")
	if err != nil {
		return nil, err
	}
	var tokens []Token
	if err := query.Where("id IN ?", ids).Find(&tokens).Error; err != nil {
		return nil, err
	}
	if scope.Restricted || scope.StrictBatch {
		unique := make(map[int]struct{}, len(ids))
		for _, id := range ids {
			if id <= 0 {
				return nil, ErrManagedResourceScopeDenied
			}
			unique[id] = struct{}{}
		}
		if len(tokens) != len(unique) {
			return nil, ErrManagedResourceScopeDenied
		}
	}
	return tokens, nil
}

// BatchDeleteTokens retains the legacy entrypoint and rejects key deletion.
func BatchDeleteTokens(ids []int, userId int, externalOnly ...bool) (count int, operationErr error) {
	return (ManagedResourceScope{OwnerID: userId}).BatchDeleteTokens(ids, externalOnly...)
}

func (scope ManagedResourceScope) BatchDeleteTokens(ids []int, externalOnly ...bool) (count int, operationErr error) {
	if len(ids) == 0 {
		return 0, common.NewMessage("Token IDs cannot be empty")
	}

	return 0, ErrTokenDeletionNotAllowed
}

func GetTokenKeysByIds(ids []int, userId int, externalOnly ...bool) ([]Token, error) {
	return (ManagedResourceScope{OwnerID: userId}).GetTokenKeys(ids, externalOnly...)
}

func (scope ManagedResourceScope) GetTokenKeys(ids []int, externalOnly ...bool) ([]Token, error) {
	selected, err := scope.batch(DB, ids, externalOnly)
	if err != nil {
		return nil, err
	}
	tokens := make([]Token, 0, len(selected))
	for _, token := range selected {
		if !token.DeletedAt.Valid && (token.BillingContextRef == nil || token.BillingContextConfirmed) {
			tokens = append(tokens, Token{Id: token.Id, Key: token.Key})
		}
	}
	return tokens, nil
}

// InvalidateUserTokensCache 清理指定用户所有令牌在 Redis 中的缓存，
// 配合 InvalidateUserCache 使用，可在用户被禁用/删除时立即阻断其令牌的请求。
// 下一次请求将从数据库重新加载令牌及用户状态，从而立即识别出被禁用的用户。
func InvalidateUserTokensCache(userId int) error {
	if !common.RedisEnabled {
		return nil
	}
	if userId <= 0 {
		return errors.New("invalid user id")
	}
	var tokens []Token
	if err := DB.Unscoped().
		Select("id", commonKeyCol).
		Where("user_id = ?", userId).
		Find(&tokens).Error; err != nil {
		return err
	}
	return invalidateTokensCache(tokens)
}

func invalidateTokensCache(tokens []Token) error {
	if !common.RedisEnabled {
		return nil
	}
	var firstErr error
	for _, t := range tokens {
		if t.Key == "" {
			continue
		}
		if err := invalidateTokenCacheForMutation(t.Key); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func visibleTokenQuery(query *gorm.DB, externalOnly []bool) *gorm.DB {
	if len(externalOnly) > 0 && externalOnly[0] {
		return query.Where("managed_binding_ref IS NULL OR managed_binding_ref = ?", "")
	}
	return query
}

type TokenLogVisibility struct {
	Managed    bool
	BindingRef string
}

// Derive disclosure from immutable provenance, including retired credentials.
// Log and primary databases can be separate; names never establish provenance.
func UserTokenLogVisibility(userID int) (map[int]TokenLogVisibility, error) {
	return (ManagedResourceScope{OwnerID: userID}).UserTokenLogVisibility()
}

func (scope ManagedResourceScope) UserTokenLogVisibility() (map[int]TokenLogVisibility, error) {
	var tokens []Token
	query, err := scope.apply(DB.Unscoped().Select("id", "managed_binding_ref"), "")
	if err != nil {
		return nil, err
	}
	if err := query.Find(&tokens).Error; err != nil {
		return nil, err
	}
	visibility := make(map[int]TokenLogVisibility, len(tokens))
	for _, token := range tokens {
		managed := token.ManagedBindingRef != ""
		visibility[token.Id] = TokenLogVisibility{Managed: managed, BindingRef: token.ManagedBindingRef}
	}
	return visibility, nil
}
