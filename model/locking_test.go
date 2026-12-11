package model

import (
	"testing"

	"github.com/QuantumNous/new-api/common"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"gorm.io/gorm/utils/tests"
)

type lockingTestDialect struct {
	tests.DummyDialector
	name string
}

func (d lockingTestDialect) Name() string { return d.name }

// lockForUpdate must emit FOR UPDATE on databases that support it and skip
// it on SQLite, where the syntax does not exist.
//
// The dummy dialector is used because SQLite drivers strip locking clauses
// from the generated SQL, which would mask what the helper itself does.
func TestLockForUpdateEmitsRowLock(t *testing.T) {
	buildSQL := func(dialect common.DatabaseType) string {
		dummyDB, err := gorm.Open(lockingTestDialect{name: string(dialect)}, &gorm.Config{DryRun: true})
		require.NoError(t, err)
		var rows []Redemption
		return lockForUpdate(dummyDB).Where("id = ?", 1).Find(&rows).Statement.SQL.String()
	}

	assert.Contains(t, buildSQL(common.DatabaseTypeMySQL), "FOR UPDATE")
	assert.Contains(t, buildSQL(common.DatabaseTypePostgreSQL), "FOR UPDATE")
	assert.NotContains(t, buildSQL(common.DatabaseTypeSQLite), "FOR UPDATE")
}
