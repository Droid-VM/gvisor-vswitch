package switchcore

import (
	"math/rand/v2"
	"sync"
	"time"
)

const (
	// maxQueuedFrames bounds what one direction of a port holds back.
	maxQueuedFrames = 4096
	// qosBurst is how much unused time a limited direction may catch up on.
	qosBurst = 20 * time.Millisecond
	// A frame that would wait longer than its queue holds is dropped. The
	// queue holds qosQueueBytes, but always at least qosMinWait and at most
	// qosMaxWait worth of traffic. A longer queue does not help: once it
	// overflows, the sender has that many more frames to recover.
	qosQueueBytes = 128 << 10
	qosMinWait    = 25 * time.Millisecond
	qosMaxWait    = 2 * time.Second
)

// portQoS limits one port. Frames above the rate are queued rather than
// dropped: TCP adapts to a growing delay, but a limiter that only drops makes
// it collapse far below the rate that was set.
type portQoS struct {
	rx, tx frameQueue
}

// limitsChanged tells whether queued frames were timed with other limits.
func limitsChanged(a, b PortAttrs) bool {
	return a.RxRateKbps != b.RxRateKbps || a.TxRateKbps != b.TxRateKbps || a.DelayMs != b.DelayMs || a.JitterMs != b.JitterMs
}

// reset drops everything queued and forgets the pacing.
func (q *portQoS) reset() {
	q.rx.reset()
	q.tx.reset()
}

type queuedFrame struct {
	release time.Time
	send    func()
}

// frameQueue sends frames in order, each at its own time.
type frameQueue struct {
	mu     sync.Mutex
	frames []queuedFrame
	// next is when the limited line is free again.
	next time.Time
	// last is the newest release time; later frames never overtake it.
	last time.Time
	// draining is set while a goroutine works on frames.
	draining bool
	wake     chan struct{}
}

type verdict int

const (
	sendNow verdict = iota
	sendLater
	dropFrame
)

// offer decides about one frame of size bytes. For sendLater it keeps the
// function that send returns and calls it when the frame is due.
func (q *frameQueue) offer(rateKbps uint32, delay time.Duration, size int, send func() func()) verdict {
	q.mu.Lock()
	defer q.mu.Unlock()
	now := time.Now()
	release := now
	if rateKbps > 0 {
		perByte := float64(8*time.Second) / (float64(rateKbps) * 1000)
		start := q.next
		if earliest := now.Add(-qosBurst); start.Before(earliest) {
			start = earliest
		}
		limit := min(max(time.Duration(qosQueueBytes*perByte), qosMinWait), qosMaxWait)
		if start.Sub(now) > limit {
			return dropFrame
		}
		q.next = start.Add(time.Duration(float64(size) * perByte))
		if start.After(now) {
			release = start
		}
	}
	release = release.Add(delay)
	if release.Before(q.last) {
		release = q.last
	}
	if !q.draining && !release.After(now) {
		return sendNow
	}
	if len(q.frames) >= maxQueuedFrames {
		return dropFrame
	}
	q.last = release
	q.frames = append(q.frames, queuedFrame{release: release, send: send()})
	if !q.draining {
		q.draining = true
		q.wake = make(chan struct{}, 1)
		go q.drain(q.wake)
	}
	return sendLater
}

func (q *frameQueue) drain(wake <-chan struct{}) {
	for {
		q.mu.Lock()
		if len(q.frames) == 0 {
			q.frames = nil
			q.draining = false
			q.mu.Unlock()
			return
		}
		head := q.frames[0]
		wait := time.Until(head.release)
		if wait <= 0 {
			q.frames[0] = queuedFrame{}
			q.frames = q.frames[1:]
		}
		q.mu.Unlock()
		if wait <= 0 {
			head.send()
			continue
		}
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-wake:
			timer.Stop()
		}
	}
}

func (q *frameQueue) reset() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.frames = nil
	q.next, q.last = time.Time{}, time.Time{}
	if q.draining {
		select {
		case q.wake <- struct{}{}:
		default:
		}
	}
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
