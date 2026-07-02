package sonicdb

import "time"

const (
	ApplDB        = 0
	AsicDB        = 1
	CountersDB    = 2
	LogLevelDB    = 3
	ConfigDB      = 4
	FlexCounterDB = 5
	StateDB       = 6
	SnmpDB        = 7
)

func DBName(idx int) string {
	names := map[int]string{
		ApplDB:        "APPL_DB",
		AsicDB:        "ASIC_DB",
		CountersDB:    "COUNTERS_DB",
		LogLevelDB:    "LOGLEVEL_DB",
		ConfigDB:      "CONFIG_DB",
		FlexCounterDB: "FLEX_COUNTER_DB",
		StateDB:       "STATE_DB",
		SnmpDB:        "SNMP_OVERLAY_DB",
	}
	if v, ok := names[idx]; ok {
		return v
	}
	return "UNKNOWN_DB"
}

type KeyEvent struct {
	DB        int               `json:"db"`
	Table     string            `json:"table"`
	KeyField  string            `json:"key"`
	Operation string            `json:"op"`
	Fields    map[string]string `json:"fields,omitempty"`
	Timestamp time.Time         `json:"ts"`
	Severity  int
}
