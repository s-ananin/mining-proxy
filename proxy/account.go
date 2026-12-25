// Файл account.go — персональные счета комиссии.
//
// Каждая машинка платит только за себя: счёт ведётся по паре «IP + воркер»
// (за одним IP могут стоять десятки ASIC разных владельцев). В базу счёта
// входит лишь работа, с которой комиссия вообще может браться (монета и домен
// пула разрешены, см. session.billableLocked).
//
// Инвариант окна: списано <= percent% принятой работы ЭТОГО счёта. Он держится,
// потому что шара берётся, только когда на счёте накоплена её полная
// стоимость, а списывается она по сложности майнера — столько работы ASIC
// реально отдал, даже если пул зачёл комиссии меньше.
package proxy

import (
	"math"
	"sort"
	"time"
)

// commissionCarryBatches — сколько порций неизрасходованного бюджета счёт
// переносит на следующий тик. Вход в комиссию сериализован (reserveEntry), и
// при сотнях ASIC очередь до конкретной машинки доходит не на каждом тике.
// Излишек сгорает, поэтому после долгого простоя нет догоняющего всплеска.
const commissionCarryBatches = 4

// accountKey — плательщик комиссии: одна машинка.
type accountKey struct {
	source string // IP майнера
	worker string // воркер майнера
}

// newAccountKey приводит пустое имя воркера к той же заглушке, что и статистика.
func newAccountKey(source, worker string) accountKey {
	return accountKey{source: source, worker: normalizeWorker(worker)}
}

// minerAccount — счёт машинки за текущее суточное окно, в сумме сложностей.
type minerAccount struct {
	work      float64 // принятая облагаемая работа
	issued    float64 // выдано бюджета (не больше percent% от work)
	balance   float64 // доступно к изъятию
	charged   float64 // списано отправленными комиссионными шарами
	shareDiff float64 // сложность последней обычной шары
}

func (c *Commission) accountLocked(key accountKey) *minerAccount {
	a := c.accounts[key]
	if a == nil {
		a = &minerAccount{}
		c.accounts[key] = a
	}
	return a
}

// accrue добавляет принятую облагаемую шару в базу счёта её машинки.
func (c *Commission) accrue(key accountKey, diff float64) {
	if diff <= 0 || math.IsNaN(diff) || math.IsInf(diff, 0) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	a := c.accountLocked(key)
	a.work += diff
	a.shareDiff = diff
	c.eligibleSinceTick += diff
}

// issueLocked выдаёт каждому счёту порцию до percent% его работы, делённую на
// split (1 — вся сразу). Возвращает суммарно выданное. Вызывается под c.mu.
func (c *Commission) issueLocked(split float64) float64 {
	var issued, burnt float64
	for _, a := range c.accounts {
		batch := math.Max(0, a.work*c.percent/100-a.issued) / split
		// Одну целую шару счёт сохраняет всегда: у машинки с высокой
		// сложностью порция меньше шары, и она копит на неё много тиков.
		limit := math.Max(batch*commissionCarryBatches, a.shareDiff)
		if a.balance > limit {
			burnt += a.balance - limit
			a.balance = limit
		}
		a.balance += batch
		a.issued += batch
		issued += batch
	}
	c.forfeited += burnt
	return issued
}

// refund возвращает счёту резерв шары, которая так и не ушла в комиссию.
// Резерв прошлого окна не возвращается: счета уже обнулены.
func (c *Commission) refund(key accountKey, at time.Time, work float64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.refundLocked(key, at, work)
}

func (c *Commission) refundLocked(key accountKey, at time.Time, work float64) {
	if at.Before(c.windowStart) {
		return
	}
	a := c.accountLocked(key)
	a.balance += work
	a.charged -= work
}

// accountTotals — сумма по всем счетам окна.
func (c *Commission) accountTotalsLocked() (total minerAccount) {
	for _, a := range c.accounts {
		total.work += a.work
		total.issued += a.issued
		total.balance += a.balance
		total.charged += a.charged
	}
	return total
}

// MinerCommissionReport — комиссия одной машинки за текущее окно. Работа — в
// сумме сложностей шар.
type MinerCommissionReport struct {
	Source         string  `json:"source"`
	Worker         string  `json:"worker"`
	AcceptedWork   float64 `json:"accepted_work"`
	ChargedWork    float64 `json:"charged_work"`
	ChargedPercent float64 `json:"charged_percent"`
}

// minerReportsLocked — счета окна, отсортированные по IP и воркеру.
func (c *Commission) minerReportsLocked() []MinerCommissionReport {
	out := make([]MinerCommissionReport, 0, len(c.accounts))
	for key, a := range c.accounts {
		out = append(out, MinerCommissionReport{
			Source:         key.source,
			Worker:         key.worker,
			AcceptedWork:   a.work,
			ChargedWork:    a.charged,
			ChargedPercent: workPercent(a.charged, a.work),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Source != out[j].Source {
			return out[i].Source < out[j].Source
		}
		return out[i].Worker < out[j].Worker
	})
	return out
}
