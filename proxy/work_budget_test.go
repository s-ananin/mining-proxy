package proxy

import (
	"encoding/json"
	"math"
	"sync"
	"testing"
	"time"
)

func nearWork(t *testing.T, got, want float64) {
	t.Helper()
	if math.Abs(got-want) > 1e-8*math.Max(1, math.Abs(want)) {
		t.Fatalf("got %g, want %g", got, want)
	}
}

func TestWorkBudgetChargesMinerDifficulty(t *testing.T) {
	c := NewCommission("fee", 1, 0, 5*time.Minute, 0, NewStats())
	acceptShares(c, testMiner, 300, 16384)
	now := c.windowStart.Add(time.Minute)
	c.iterate(now)
	target := 3 * 16384.0
	nearWork(t, budgetOf(c, testMiner), target)

	// The pool credits only 8192, the ASIC still spent a 16384 share.
	at := time.Now()
	if !c.reserve("a", testMiner, 16384) {
		t.Fatal("missing budget")
	}
	c.countSteal("a", 8192)
	c.countResult("a", true, 8192, at)
	// A rejected share is spent as well and is not re-issued on later ticks.
	if !c.reserve("a", testMiner, 16384) {
		t.Fatal("remaining work was lost")
	}
	c.countSteal("a", 16384)
	c.countResult("a", false, 16384, at)
	// An unsent share is refunded.
	if !c.reserve("a", testMiner, 16384) {
		t.Fatal("missing third share")
	}
	c.refund(testMiner, at, 16384)
	c.iterate(now.Add(5 * time.Minute))
	nearWork(t, budgetOf(c, testMiner), target-2*16384)
	rep := c.Snapshot()
	nearWork(t, rep.EffectivePercent, 8192/(300*16384.0)*100)
	nearWork(t, rep.ChargedPercent, 2*16384/(300*16384.0)*100)
}

func TestConcurrentReservationsNeverOverdraw(t *testing.T) {
	c := NewCommission("fee", 1, 0, time.Minute, 0, NewStats())
	setBudget(c, testMiner, 100)
	var wg sync.WaitGroup
	successes := make(chan bool, 100)
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); successes <- c.reserve("pool", testMiner, 40) }()
	}
	wg.Wait()
	close(successes)
	count := 0
	for ok := range successes {
		if ok {
			count++
		}
	}
	if count != 2 {
		t.Fatalf("reservations=%d, want 2", count)
	}
	nearWork(t, budgetOf(c, testMiner), 20)
}

func TestLateCommissionResultsDoNotAffectNewWindow(t *testing.T) {
	c := NewCommission("fee", 1, 0, time.Minute, 0, NewStats())
	old := c.windowStart
	c.iterate(old.Add(25 * time.Hour))
	c.countResult("pool", false, 100, old)
	c.countResult("pool", true, 100, old)
	c.lostWork(100, old)
	c.refund(testMiner, old, 100)
	if len(c.accounts) != 0 {
		t.Fatal("old refund leaked into the new window")
	}
	if c.Snapshot().TakenToday != 0 {
		t.Fatal("old result included in new window")
	}
	nearWork(t, c.workAccepted-c.baseFeeWork, 0)
}

func TestCommissionJSONCompact(t *testing.T) {
	c := NewCommission("fee", 1, 0, time.Minute, 0, NewStats())
	c.countSteal("pool", 32)
	raw, err := json.Marshal(c.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err = json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"work_issued", "work_accepted", "work_rejected", "pools", "window_worker", "target_today"} {
		if _, ok := fields[key]; ok {
			t.Fatalf("obsolete %s in %s", key, raw)
		}
	}
	if _, ok := fields["effective_percent"]; !ok {
		t.Fatal("missing effective_percent")
	}
}
