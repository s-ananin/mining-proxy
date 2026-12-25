package proxy

import (
	"strconv"
	"testing"
	"time"
)

var (
	testMiner  = newAccountKey("10.0.0.1", "w")
	testClient = newAccountKey("10.0.0.1", "client.w")
)

// setBudget задаёт счёту доступный бюджет напрямую, минуя планировщик.
func setBudget(c *Commission, key accountKey, work float64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.accountLocked(key).balance = work
}

func budgetOf(c *Commission, key accountKey) float64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if a := c.accounts[key]; a != nil {
		return a.balance
	}
	return 0
}

// acceptShares имитирует n принятых пулом обычных шар машинки.
func acceptShares(c *Commission, key accountKey, n int, diff float64) {
	for i := 0; i < n; i++ {
		c.stats.Result("pool:3333", key.worker, diff, true, "")
		c.accrue(key, diff)
	}
}

// checkAccount сверяет суммы по счетам: остаток, выдано, сгорело.
func checkAccount(t *testing.T, c *Commission, balance, issued, forfeited float64) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	total := c.accountTotalsLocked()
	nearWork(t, total.balance, balance)
	nearWork(t, total.issued, issued)
	nearWork(t, c.forfeited, forfeited)
}

// Регрессия 2026-12-20: бюджет считался с 500 PH всей фермы, а забирался с
// 20 PH на ViaBTC. Работа на неразрешённом пуле не должна никому добавлять
// комиссии.
func TestForeignPoolWorkIsNotChargedToAnyone(t *testing.T) {
	stats := NewStats()
	c := NewCommission("fee", 1, 0, 5*time.Minute, 0, stats, WithBTCOnly(), WithCommissionPools([]string{"viabtc"}))
	mine := func(source, worker, domain string, shares int) {
		se := newSession(stats, domain+":3333", source, c)
		defer se.close()
		se.poolDomain = domain
		se.authorize(worker)
		se.setDifficulty(16384)
		se.observeNotify("j", 1.4e14)
		for i := 0; i < shares; i++ {
			id := strconv.Itoa(i)
			se.submitJob(id, worker, "j")
			se.resolve(PoolResponse{ID: id, Accepted: true})
		}
	}
	mine("10.0.0.1", "via.1", "btc.viabtc.io", 200)
	mine("10.0.0.2", "emcd.1", "gate.emcd.network", 5000)
	c.iterate(c.windowStart.Add(5 * time.Minute))

	nearWork(t, budgetOf(c, newAccountKey("10.0.0.1", "via.1")), 2*16384)
	if len(c.accounts) != 1 {
		t.Fatalf("accounts=%d, want only the ViaBTC miner", len(c.accounts))
	}
	avg := stats.Report().Avg["10m"]
	nearWork(t, avg.EligibleTHs/avg.PoolsTHs, 200.0/5200)
}

// Сосед не платит за соседа, даже если они за одним IP (NAT клиента).
func TestMinersPayOnlyFromOwnAccount(t *testing.T) {
	c := NewCommission("fee", 1, 0, 5*time.Minute, 0, NewStats())
	big := newAccountKey("10.0.0.1", "owner1.a")
	small := newAccountKey("10.0.0.1", "owner2.b")
	acceptShares(c, big, 1000, 64)
	acceptShares(c, small, 99, 64)
	c.iterate(c.windowStart.Add(5 * time.Minute))

	if c.reserve("pool", small, 64) {
		t.Fatal("99 shares do not cover a whole commission share yet")
	}
	taken := 0
	for c.reserve("pool", big, 64) {
		taken++
	}
	if taken != 10 {
		t.Fatalf("big miner paid %d shares, want 10", taken)
	}
	if c.hasBudget("pool", big, 64) {
		t.Fatal("exhausted miner must be restored immediately")
	}
}

// Машинки с разной скоростью и сложностью за сутки: ни одна в любой момент не
// отдаёт больше процента, и каждая отдаёт почти весь процент. Порция первой
// меньше одной её шары, она копит на неё много тиков.
func TestEveryMinerStaysWithinPercentAllDay(t *testing.T) {
	c := NewCommission("fee", 1, 0, 5*time.Minute, 0, NewStats())
	type rig struct {
		key    accountKey
		shares int // за тик
		diff   float64
	}
	rigs := []rig{
		{newAccountKey("10.0.0.1", "slow"), 7, 524288},
		{newAccountKey("10.0.0.2", "mid"), 130, 65536},
		{newAccountKey("10.0.0.3", "fast"), 840, 16384},
	}
	for tick := 1; tick < 288; tick++ {
		for _, r := range rigs {
			acceptShares(c, r.key, r.shares, r.diff)
		}
		c.iterate(c.windowStart.Add(time.Duration(tick) * 5 * time.Minute))
		for _, r := range rigs {
			for c.reserve("pool", r.key, r.diff) {
			}
		}
		if m := c.Snapshot().MaxMinerPercent; m > 1+1e-9 {
			t.Fatalf("tick %d: a miner was charged %v%%", tick, m)
		}
	}
	rep := c.Snapshot()
	if len(rep.Miners) != len(rigs) {
		t.Fatalf("miners=%d, want %d", len(rep.Miners), len(rigs))
	}
	for _, m := range rep.Miners {
		if m.ChargedPercent < 0.94 {
			t.Errorf("%s: charged only %v%%", m.Worker, m.ChargedPercent)
		}
	}
}
