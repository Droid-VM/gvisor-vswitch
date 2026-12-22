package switchcore

import (
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"
)

const maxInFlightDelayedFrames = 4096

type byteBucket struct {
	mu     sync.Mutex
	tokens float64
	last   time.Time
}

func (b *byteBucket) allow(rateKbps uint32, frameBytes int) bool {
	if rateKbps == 0 {
		return true
	}
	bytesPerSec := float64(rateKbps) * 1000.0 / 8.0
	burst := bytesPerSec * 0.25
	if burst < float64(frameBytes) {
		burst = float64(frameBytes)
	}
	if burst < 16384 {
		burst = 16384
	}
	now := time.Now()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.last.IsZero() {
		b.tokens = burst
		b.last = now
	} else {
		elapsed := now.Sub(b.last).Seconds()
		if elapsed > 0 {
			b.tokens += elapsed * bytesPerSec
			if b.tokens > burst {
				b.tokens = burst
			}
			b.last = now
		}
	}
	cost := float64(frameBytes)
	if b.tokens < cost {
		return false
	}
	b.tokens -= cost
	return true
}

type portQoS struct {
	rx       byteBucket
	tx       byteBucket
	inFlight atomic.Int32
}

func dropByLoss(lossPercent float64) bool {
	if lossPercent <= 0 {
		return false
	}
	if lossPercent >= 100 {
		return true
	}
	return rand.Float64()*100.0 < lossPercent
}

func computeDelay(delayMs, jitterMs uint32) time.Duration {
	if delayMs == 0 && jitterMs == 0 {
		return 0
	}
	ms := int64(delayMs)
	if jitterMs > 0 {
		j := int64(jitterMs)
		ms += rand.Int64N(2*j+1) - j
	}
	if ms <= 0 {
		return 0
	}
	return time.Duration(ms) * time.Millisecond
}

func (q *portQoS) allowRx(attrs PortAttrs, frameBytes int) bool {
	if dropByLoss(attrs.LossPercent) {
		return false
	}
	return q.rx.allow(attrs.RxRateKbps, frameBytes)
}

func (q *portQoS) allowTx(attrs PortAttrs, frameBytes int) bool {
	if dropByLoss(attrs.LossPercent) {
		return false
	}
	return q.tx.allow(attrs.TxRateKbps, frameBytes)
}
