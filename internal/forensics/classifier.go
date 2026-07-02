package forensics

import (
	"slices"

	"github.com/sonic-net/sonic-shadow-analytics/pkg/sonicdb"
)

type Rule struct {
	Table       string
	Field       string
	Operations  []string
	Interesting bool
	Severity    int
}

type Classifier struct {
	rules []Rule
}

func NewClassifier(rules []Rule) *Classifier {
	cp := make([]Rule, len(rules))
	copy(cp, rules)
	return &Classifier{rules: cp}
}

func (c *Classifier) Classify(ev sonicdb.KeyEvent) (interesting bool, severity int) {
	for _, r := range c.rules {
		if !matches(r, ev) {
			continue
		}
		if !r.Interesting {
			return false, 0
		}
		return true, r.Severity
	}
	return false, 0
}

func matches(r Rule, ev sonicdb.KeyEvent) bool {
	if r.Table != ev.Table {
		return false
	}

	if r.Field != "" {
		if _, ok := ev.Fields[r.Field]; !ok {
			return false
		}
	}

	if len(r.Operations) > 0 {
		found := slices.Contains(r.Operations, ev.Operation)
		if !found {
			return false
		}
	}
	return true
}

func DefaultRules() []Rule {
	return []Rule{
		{Table: "PORT_TABLE", Field: "oper_status", Interesting: true, Severity: 4},
		{Table: "BGP_NEIGHBOR_TABLE", Field: "state", Interesting: true, Severity: 4},
		{Table: "ROUTE_TABLE", Operations: []string{"del"}, Interesting: true, Severity: 3},
		{Table: "LAG_TABLE", Interesting: true, Severity: 2},
		{Table: "FDB_TABLE", Interesting: false},
	}
}
