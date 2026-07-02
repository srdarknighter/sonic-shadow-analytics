package alertmgr

import (
	"hash/fnv"
	"strconv"
	"strings"

	"github.com/sonic-net/sonic-shadow-analytics/pkg/sonicdb"
)

type AlertSignature struct {
	DB         int
	Table      string
	KeyField   string
	Operation  string
	FieldName  string
	FieldValue string
}

var DefaultExcludedFields = []string{
	"last_update_time",
	"last_update",
	"last_change_time",
	"update_time",
	"timestamp",
	"time",
	"seqno",
	"sequence",
	"reconcile_count",
	"update_count",
}

func NewSignature(ev sonicdb.KeyEvent, fieldName, fieldValue string) AlertSignature {
	return AlertSignature{
		DB:         ev.DB,
		Table:      ev.Table,
		KeyField:   ev.KeyField,
		Operation:  "hset",
		FieldName:  fieldName,
		FieldValue: fieldValue,
	}
}

func NewDelSignature(ev sonicdb.KeyEvent) AlertSignature {
	return AlertSignature{
		DB:        ev.DB,
		Table:     ev.Table,
		KeyField:  ev.KeyField,
		Operation: "del",
	}
}

func SignaturesFromEvent(ev sonicdb.KeyEvent, excludedFields []string) []AlertSignature {
	if excludedFields == nil {
		excludedFields = DefaultExcludedFields
	}

	switch ev.Operation {
	case "del":
		return []AlertSignature{NewDelSignature(ev)}

	case "hset":
		if len(ev.Fields) == 0 {
			return nil
		}

		excl := buildExclusionSet(excludedFields)
		sigs := make([]AlertSignature, 0, len(ev.Fields))

		for fieldName, fieldValue := range ev.Fields {
			if _, skip := excl[strings.ToLower(fieldName)]; skip {
				continue
			}
			sigs = append(sigs, NewSignature(ev, fieldName, fieldValue))
		}

		if len(sigs) == 0 {
			return nil
		}
		return sigs

	default:
		return nil
	}
}

func (s AlertSignature) Hash() uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(s.String()))
	return h.Sum64()
}

func (s AlertSignature) String() string {
	var b strings.Builder
	b.WriteString(strconv.Itoa(s.DB))
	b.WriteByte(':')
	b.WriteString(s.Table)
	b.WriteByte('|')
	b.WriteString(s.KeyField)

	if s.Operation == "del" {
		b.WriteString(":DEL")
		return b.String()
	}

	b.WriteByte(':')
	b.WriteString(s.FieldName)
	b.WriteByte('=')
	b.WriteString(s.FieldValue)
	return b.String()
}

func buildExclusionSet(excludedFields []string) map[string]struct{} {
	m := make(map[string]struct{}, len(excludedFields))
	for _, name := range excludedFields {
		m[strings.ToLower(name)] = struct{}{}
	}
	return m
}
