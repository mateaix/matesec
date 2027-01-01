package harness

import (
	"math"
	"runtime"
	"sync/atomic"

	"github.com/matesec/matesec-hub/internal/store"
)

const histogramBuckets = 12

var bucketUpperUs = [histogramBuckets]int64{
	50, 100, 200, 400, 800, 1500, 3000, 6000, 12000, 25000, 50000, math.MaxInt64,
}

// RuntimeHealth exposes lock-free Go Hub latency percentiles, memory, resilience, and SQLite telemetry.
type RuntimeHealth struct {
	P50Us           int64               `json:"p50_us"`
	P95Us           int64               `json:"p95_us"`
	P99Us           int64               `json:"p99_us"`
	MaxUs           int64               `json:"max_us"`
	TotalSamples    int64               `json:"total_samples"`
	Goroutines      int                 `json:"goroutines"`
	HeapAllocMB     float64             `json:"heap_alloc_mb"`
	NumGC           uint32              `json:"num_gc"`
	PanicRecoveries int64               `json:"panic_recoveries"`
	BurstShedCount  int64               `json:"burst_shed_count"`
	Storage         store.StorageHealth `json:"storage"`
}

// latencyHistogram records microsecond durations using pure atomics with zero allocations.
type latencyHistogram struct {
	buckets [histogramBuckets]atomic.Int64
	maxUs   atomic.Int64
	total   atomic.Int64
}

func (h *latencyHistogram) Observe(us int64) {
	if us < 0 {
		us = 0
	}
	idx := histogramBuckets - 1
	for i, upper := range bucketUpperUs {
		if us <= upper {
			idx = i
			break
		}
	}
	h.buckets[idx].Add(1)
	h.total.Add(1)

	for {
		cur := h.maxUs.Load()
		if us <= cur {
			break
		}
		if h.maxUs.CompareAndSwap(cur, us) {
			break
		}
	}
}

func (h *latencyHistogram) percentile(pct float64, maxSeen int64) int64 {
	var total int64
	var counts [histogramBuckets]int64
	for i := range h.buckets {
		v := h.buckets[i].Load()
		counts[i] = v
		total += v
	}
	if total == 0 {
		return 0
	}
	target := int64(math.Ceil(float64(total) * pct))
	if target < 1 {
		target = 1
	}
	var cum int64
	for i, c := range counts {
		cum += c
		if cum >= target {
			upper := bucketUpperUs[i]
			if upper > maxSeen && maxSeen > 0 {
				return maxSeen
			}
			if upper == math.MaxInt64 {
				return maxSeen
			}
			return upper
		}
	}
	return maxSeen
}

func (h *latencyHistogram) Percentiles() (p50, p95, p99, maxUs, total int64) {
	maxUs = h.maxUs.Load()
	total = h.total.Load()
	return h.percentile(0.50, maxUs), h.percentile(0.95, maxUs), h.percentile(0.99, maxUs), maxUs, total
}

func captureGoMem() (goroutines int, heapMB float64, numGC uint32) {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	goroutines = runtime.NumGoroutine()
	heapMB = math.Round((float64(ms.HeapAlloc)/(1024*1024))*100) / 100
	return goroutines, heapMB, ms.NumGC
}
