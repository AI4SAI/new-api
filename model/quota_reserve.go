package model

import (
	"context"
	"errors"

	"github.com/QuantumNous/new-api/common"
	"github.com/go-redis/redis/v8"
	"gorm.io/gorm"
)

// Managed wallets and tokens share their SQL balances with durable request
// settlement. A batch or Redis balance cannot authorize a separate debit.
func managedQuotaUser(id int) (*User, error) {
	var user User
	found := DB.Select("id", "quota", "quota_reclaimed_total").
		Where("id = ? AND model_execution_revision > 0", id).Limit(1).Find(&user)
	if found.Error != nil || found.RowsAffected == 0 {
		return nil, found.Error
	}
	return &user, nil
}

func managedQuotaToken(id int) (*Token, error) {
	var token Token
	found := DB.Select("id", "key").Where("id = ? AND billing_context_ref IS NOT NULL AND billing_context_ref <> ''", id).
		Limit(1).Find(&token)
	if found.Error != nil || found.RowsAffected == 0 {
		return nil, found.Error
	}
	return &token, nil
}

// The reclaim fence covers a control-plane transaction whose outcome may not
// yet be known. Accepted settlements/refunds do not consult it.
func checkManagedWalletReclaim(userID int, reclaimedTotal int64) error {
	_, _, floor, err := getUserCacheVersionFloors(userID)
	if err != nil {
		// Match native quota admission during a Redis outage. The debit and
		// any concurrent reclaim still serialize against the same SQL wallet.
		common.SysLog(common.LogText("could not read wallet reclaim fence; using database quota: %s", err.Error()))
		return nil
	}
	if floor > reclaimedTotal {
		return ErrUserQuotaReclaimPending
	}
	return nil
}

// A cache outage cannot roll back a committed financial operation. Readers of
// these objects use SQL for quotas even if stale hashes survive invalidation.
func invalidateManagedWalletQuotaCache(userID int, tokenKey string) {
	if !common.RedisEnabled {
		return
	}
	var err error
	if userID > 0 {
		err = invalidateUserCache(userID)
	}
	if tokenKey != "" {
		// Retain an unresolved quota-configuration fence from an older writer.
		const script = `if redis.call('HGET', KEYS[1], 'CacheSchemaVersion') ~= '-1' then redis.call('DEL', KEYS[1]) end return 1`
		cacheErr := common.RDB.Eval(context.Background(), script, []string{getTokenCacheKey(tokenKey)}).Err()
		err = errors.Join(err, cacheErr)
	}
	if err != nil {
		common.SysError(common.LogText("failed to invalidate managed quota cache: %s", err.Error()))
	}
}

type cacheQuotaResult int

const (
	cacheQuotaInsufficient cacheQuotaResult = iota
	cacheQuotaOK
	cacheQuotaMiss
	cacheQuotaConflict
	cacheQuotaUnknown
)

const userQuotaReserveScript = `
local reclaimed = tonumber(redis.call('HGET', KEYS[1], 'QuotaReclaimedTotal') or '0')
if math.max(tonumber(redis.call('GET', KEYS[2]) or '0'), tonumber(redis.call('GET', KEYS[3]) or '0')) > reclaimed then return -3 end
if tonumber(redis.call('HGET', KEYS[1], 'Id') or '0') ~= tonumber(ARGV[2])
  or tonumber(redis.call('HGET', KEYS[1], 'CacheSchema') or '0') ~= tonumber(ARGV[3])
  or redis.call('HEXISTS', KEYS[1], 'Quota') == 0 then
  return -1
end
local quota = tonumber(redis.call('HGET', KEYS[1], 'Quota'))
if quota == nil or quota < tonumber(ARGV[1]) then
  return 0
end
redis.call('HINCRBY', KEYS[1], 'Quota', -tonumber(ARGV[1]))
return 1`

const userQuotaDeltaScript = `
if tonumber(redis.call('HGET', KEYS[1], 'Id') or '0') ~= tonumber(ARGV[2])
  or tonumber(redis.call('HGET', KEYS[1], 'CacheSchema') or '0') ~= tonumber(ARGV[3])
  or redis.call('HEXISTS', KEYS[1], 'Quota') == 0 then
  return -1
end
redis.call('HINCRBY', KEYS[1], 'Quota', ARGV[1])
return 1`

const tokenQuotaReserveScript = `
if tonumber(redis.call('HGET', KEYS[1], 'CacheSchemaVersion') or '0') == -1 then return -3 end
if tonumber(redis.call('HGET', KEYS[1], 'Id') or '0') ~= tonumber(ARGV[2])
  or redis.call('HEXISTS', KEYS[1], 'RemainQuota') == 0
  or redis.call('HEXISTS', KEYS[1], 'UsedQuota') == 0 then
  return -1
end
local remain = tonumber(redis.call('HGET', KEYS[1], 'RemainQuota'))
if remain == nil or remain < tonumber(ARGV[1]) then
  return 0
end
redis.call('HINCRBY', KEYS[1], 'RemainQuota', -tonumber(ARGV[1]))
redis.call('HINCRBY', KEYS[1], 'UsedQuota', tonumber(ARGV[1]))
redis.call('HSET', KEYS[1], 'AccessedTime', ARGV[3])
return 1`

const tokenQuotaDeltaScript = `
if tonumber(redis.call('HGET', KEYS[1], 'Id') or '0') ~= tonumber(ARGV[2])
  or redis.call('HEXISTS', KEYS[1], 'RemainQuota') == 0
  or redis.call('HEXISTS', KEYS[1], 'UsedQuota') == 0 then
  return -1
end
redis.call('HINCRBY', KEYS[1], 'RemainQuota', tonumber(ARGV[1]))
redis.call('HINCRBY', KEYS[1], 'UsedQuota', -tonumber(ARGV[1]))
redis.call('HSET', KEYS[1], 'AccessedTime', ARGV[3])
return 1`

func quotaResultFromLua(result int, err error) (cacheQuotaResult, error) {
	if err != nil {
		return cacheQuotaMiss, err
	}
	switch result {
	case 1:
		return cacheQuotaOK, nil
	case 0:
		return cacheQuotaInsufficient, nil
	case -2:
		return cacheQuotaConflict, nil
	case -3:
		return cacheQuotaUnknown, nil
	default:
		return cacheQuotaMiss, nil
	}
}

func cacheTryReserveUserQuota(userID int, amount int64) (cacheQuotaResult, error) {
	result, err := common.RDB.Eval(context.Background(), userQuotaReserveScript,
		[]string{getUserCacheKey(userID), getUserQuotaReclaimFenceKey(userID), getUserQuotaReclaimVersionKey(userID)}, amount, userID, userCacheSchemaVersion).Int()
	return quotaResultFromLua(result, err)
}

func cacheApplyUserQuotaDelta(userID int, delta int64) (cacheQuotaResult, error) {
	result, err := common.RDB.Eval(context.Background(), userQuotaDeltaScript,
		[]string{getUserCacheKey(userID)}, delta, userID, userCacheSchemaVersion).Int()
	return quotaResultFromLua(result, err)
}

func cacheTryReserveTokenQuota(id int, key string, amount int64) (cacheQuotaResult, error) {
	result, err := common.RDB.Eval(context.Background(), tokenQuotaReserveScript,
		[]string{getTokenCacheKey(key)}, amount, id, common.GetTimestamp()).Int()
	return quotaResultFromLua(result, err)
}

func cacheApplyTokenQuotaDelta(id int, key string, delta int64) (cacheQuotaResult, error) {
	result, err := common.RDB.Eval(context.Background(), tokenQuotaDeltaScript,
		[]string{getTokenCacheKey(key)}, delta, id, common.GetTimestamp()).Int()
	return quotaResultFromLua(result, err)
}

// Configuration adjustments change available quota without rewriting usage or
// pending batch deductions. Redis and database each apply the same increment.
func cacheAdjustTokenBudget(id int, key string, delta int, revision int64) (cacheQuotaResult, error) {
	const script = `
if tonumber(redis.call('HGET', KEYS[1], 'CacheSchemaVersion') or '0') == -1 then return -3 end
if tonumber(redis.call('HGET', KEYS[1], 'Id') or '0') ~= tonumber(ARGV[2])
  or redis.call('HEXISTS', KEYS[1], 'RemainQuota') == 0 then return -1 end
if tonumber(redis.call('HGET', KEYS[1], 'QuotaRevision') or '0') ~= tonumber(ARGV[4]) then return -2 end
local remaining = tonumber(redis.call('HGET', KEYS[1], 'RemainQuota')) + tonumber(ARGV[1])
if remaining < 0 or remaining > tonumber(ARGV[3]) then return 0 end
redis.call('HINCRBY', KEYS[1], 'RemainQuota', ARGV[1])
redis.call('HSET', KEYS[1], 'QuotaRevision', tonumber(ARGV[4]) + 1, 'CacheSchemaVersion', -1)
return 1`
	result, err := common.RDB.Eval(context.Background(), script,
		[]string{getTokenCacheKey(key)}, delta, id, common.MaxWalletQuota, revision).Int()
	return quotaResultFromLua(result, err)
}

// A reversal restores the original authorization even when concurrent real
// consumption has exhausted it. A negative remainder blocks future reservations.
func cacheReverseTokenBudget(id int, key string, delta int, revision int64) (cacheQuotaResult, error) {
	const script = `
if tonumber(redis.call('HGET', KEYS[1], 'Id') or '0') ~= tonumber(ARGV[2])
  or redis.call('HEXISTS', KEYS[1], 'RemainQuota') == 0 then return -1 end
if tonumber(redis.call('HGET', KEYS[1], 'QuotaRevision') or '0') ~= tonumber(ARGV[3]) + 1 then return -2 end
redis.call('HINCRBY', KEYS[1], 'RemainQuota', ARGV[1])
redis.call('HSET', KEYS[1], 'QuotaRevision', ARGV[3])
redis.call('HDEL', KEYS[1], 'CacheSchemaVersion')
return 1`
	result, err := common.RDB.Eval(context.Background(), script,
		[]string{getTokenCacheKey(key)}, delta, id, revision).Int()
	return quotaResultFromLua(result, err)
}

// Confirm only the exact revision whose DB transaction was proven committed.
// Outstanding actual consumption remains untouched.
func cacheConfirmTokenBudget(id int, key string, revision int64) (cacheQuotaResult, error) {
	const script = `
if tonumber(redis.call('HGET', KEYS[1], 'Id') or '0') ~= tonumber(ARGV[1]) then return -1 end
if tonumber(redis.call('HGET', KEYS[1], 'QuotaRevision') or '0') ~= tonumber(ARGV[2]) then return -2 end
if tonumber(redis.call('HGET', KEYS[1], 'CacheSchemaVersion') or '0') == -1 then redis.call('HDEL', KEYS[1], 'CacheSchemaVersion') end
return 1`
	result, err := common.RDB.Eval(context.Background(), script, []string{getTokenCacheKey(key)}, id, revision).Int()
	return quotaResultFromLua(result, err)
}

// persistUserQuotaDelta 把已在缓存侧预扣成功的增量落库；批量模式下入队，
// 直写模式下要求行存在（用户已删除时报错，交由调用方补偿缓存）。
func persistUserQuotaDelta(id int, delta int) error {
	if common.BatchUpdateEnabled {
		addNewRecord(BatchUpdateTypeUserQuota, id, delta)
		return nil
	}
	result := DB.Model(&User{}).Where("id = ?", id).Update("quota", gorm.Expr("quota + ?", delta))
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return gorm.ErrRecordNotFound
	}
	return nil
}

func persistTokenQuotaDelta(id int, delta int) error {
	if common.BatchUpdateEnabled {
		addNewRecord(BatchUpdateTypeTokenQuota, id, delta)
		return nil
	}
	result := DB.Model(&Token{}).Where("id = ?", id).Updates(
		map[string]any{
			"remain_quota":  gorm.Expr("remain_quota + ?", delta),
			"used_quota":    gorm.Expr("used_quota - ?", delta),
			"accessed_time": common.GetTimestamp(),
		},
	)
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return gorm.ErrRecordNotFound
	}
	return nil
}

func reserveUserQuotaDB(id int, quota int) (bool, error) {
	result := DB.Model(&User{}).
		Where("id = ? AND quota >= ?", id, quota).
		Update("quota", gorm.Expr("quota - ?", quota))
	return result.RowsAffected == 1, result.Error
}

func reserveTokenQuotaDB(id int, quota int) (bool, error) {
	result := DB.Model(&Token{}).
		Where("id = ? AND remain_quota >= ?", id, quota).
		Updates(map[string]any{
			"remain_quota":  gorm.Expr("remain_quota - ?", quota),
			"used_quota":    gorm.Expr("used_quota + ?", quota),
			"accessed_time": common.GetTimestamp(),
		})
	return result.RowsAffected == 1, result.Error
}

// TryReserveUserQuota atomically checks and deducts a user's wallet quota.
// 缓存命中时以缓存余额为准（避免批量模式下过期的数据库余额放大并发超扣）；
// Redis 异常或水合失败时降级为数据库条件更新，保证服务可用。
func TryReserveUserQuota(id int, quota int) (bool, error) {
	if quota < 0 {
		return false, errors.New("quota cannot be negative")
	}
	if quota == 0 {
		return true, nil
	}
	if !common.RedisEnabled {
		return reserveUserQuotaDB(id, quota)
	}
	user, err := managedQuotaUser(id)
	if err != nil {
		return false, err
	}
	if user != nil {
		if err := checkManagedWalletReclaim(id, user.QuotaReclaimedTotal); err != nil {
			return false, err
		}
		reserved, err := reserveUserQuotaDB(id, quota)
		if reserved {
			invalidateManagedWalletQuotaCache(id, "")
		}
		return reserved, err
	}

	result, err := cacheTryReserveUserQuota(id, int64(quota))
	if err == nil && result == cacheQuotaMiss {
		if _, hydrateErr := GetUserCache(id); hydrateErr == nil {
			result, err = cacheTryReserveUserQuota(id, int64(quota))
		}
	}
	if err == nil && result == cacheQuotaUnknown {
		return false, ErrUserQuotaReclaimPending
	}
	if err != nil || result == cacheQuotaMiss {
		if err != nil {
			common.SysLog(common.LogText("user quota cache reserve unavailable, falling back to database: %s", err.Error()))
		}
		return reserveUserQuotaDB(id, quota)
	}
	if result == cacheQuotaInsufficient {
		return false, nil
	}
	if err = persistUserQuotaDelta(id, -quota); err != nil {
		compensated, compensateErr := cacheApplyUserQuotaDelta(id, int64(quota))
		if compensateErr != nil || compensated != cacheQuotaOK {
			common.SysError(common.LogText("failed to compensate reserved user quota: result=%d error=%v", compensated, compensateErr))
		}
		return false, err
	}
	return true, nil
}

// TryReserveTokenQuota atomically checks and deducts a token quota. Unlimited
// tokens skip the balance check but still update remain/used accounting.
func TryReserveTokenQuota(id int, key string, quota int, unlimited bool) (bool, error) {
	if quota < 0 {
		return false, errors.New("quota cannot be negative")
	}
	if quota == 0 {
		return true, nil
	}
	token, err := managedQuotaToken(id)
	if err != nil {
		return false, err
	}
	if token != nil {
		if token.Key != key {
			return false, gorm.ErrRecordNotFound
		}
		// Read the current manual budget and unlimited flag in the debit itself.
		result := DB.Model(&Token{}).Where("id = ? AND (unlimited_quota = ? OR remain_quota >= ?)", id, true, quota).
			Updates(map[string]any{"remain_quota": gorm.Expr("remain_quota - ?", quota), "used_quota": gorm.Expr("used_quota + ?", quota), "accessed_time": common.GetTimestamp()})
		if result.Error == nil && result.RowsAffected == 1 {
			invalidateManagedWalletQuotaCache(0, token.Key)
		}
		return result.RowsAffected == 1, result.Error
	}
	if unlimited {
		if common.RedisEnabled {
			state, err := common.RDB.HGet(context.Background(), getTokenCacheKey(key), "CacheSchemaVersion").Int()
			if err == nil && state == -1 {
				return false, ErrTokenQuotaUpdateUnknown
			}
			if err != nil && err != redis.Nil {
				return false, err
			}
		}
		return true, DecreaseTokenQuota(id, key, quota)
	}
	if !common.RedisEnabled {
		return reserveTokenQuotaDB(id, quota)
	}

	result, err := cacheTryReserveTokenQuota(id, key, int64(quota))
	if result == cacheQuotaUnknown {
		return false, ErrTokenQuotaUpdateUnknown
	}
	if err == nil && result == cacheQuotaMiss {
		if _, hydrateErr := GetTokenByKey(key, true); hydrateErr == nil {
			result, err = cacheTryReserveTokenQuota(id, key, int64(quota))
		}
	}
	if result == cacheQuotaUnknown {
		return false, ErrTokenQuotaUpdateUnknown
	}
	if err != nil || result == cacheQuotaMiss {
		if err != nil {
			common.SysLog(common.LogText("token quota cache reserve unavailable, falling back to database: %s", err.Error()))
		}
		return reserveTokenQuotaDB(id, quota)
	}
	if result == cacheQuotaInsufficient {
		return false, nil
	}
	if err = persistTokenQuotaDelta(id, -quota); err != nil {
		compensated, compensateErr := cacheApplyTokenQuotaDelta(id, key, int64(quota))
		if compensateErr != nil || compensated != cacheQuotaOK {
			common.SysError(common.LogText("failed to compensate reserved token quota: result=%d error=%v", compensated, compensateErr))
		}
		return false, err
	}
	return true, nil
}
