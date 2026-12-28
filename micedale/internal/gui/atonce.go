package gui

// lmice runs at once. Every lmice command micedale starts (a page's view,
// a background job, a vault or join request) first takes one of a fixed
// number of slots, so many panels or several open tabs cannot pile up lmice
// processes and slow the machine. A run that finds no free slot within
// lmiceSlotWait (or before its own deadline or cancellation) is answered
// with an error that says what to do; it never hangs. The slot is given
// back when lmice exits, a cancelled or timed-out run included.

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// lmiceAtOnceKey sets how many lmice commands run at once; read once, at
// the first run. The default is the CPU count, at least 2.
const lmiceAtOnceKey = "MICEDALE_LMICE_AT_ONCE"

// lmiceSlotWait is how long a run waits for a free slot (a variable: a
// test makes it shorter).
var lmiceSlotWait = 30 * time.Second

var lmiceSlots struct {
	once sync.Once
	ch   chan struct{}
}

// lmiceAtOnce is the number of slots: MICEDALE_LMICE_AT_ONCE when it is a
// whole number above 0, else the CPU count, at least 2.
func lmiceAtOnce() int {
	if n, err := strconv.Atoi(strings.TrimSpace(os.Getenv(lmiceAtOnceKey))); err == nil && n > 0 {
		return n
	}
	return max(runtime.NumCPU(), 2)
}

func lmiceSlotChan() chan struct{} {
	lmiceSlots.once.Do(func() {
		if lmiceSlots.ch == nil {
			lmiceSlots.ch = make(chan struct{}, lmiceAtOnce())
		}
	})
	return lmiceSlots.ch
}

// takeLmiceSlot waits for a free slot until lmiceSlotWait passes or ctx
// ends. release gives the slot back; call it once lmice has exited.
func takeLmiceSlot(ctx context.Context) (release func(), err error) {
	slots := lmiceSlotChan()
	release = func() { <-slots }
	select {
	case slots <- struct{}{}:
		return release, nil
	default:
	}
	timer := time.NewTimer(lmiceSlotWait)
	defer timer.Stop()
	select {
	case slots <- struct{}{}:
		return release, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("%d lmice commands were already running and this one was stopped while it waited (%v); try again in a minute, or raise %s in %s", cap(slots), context.Cause(ctx), lmiceAtOnceKey, DefaultEnvFile())
	case <-timer.C:
		return nil, fmt.Errorf("%d lmice commands were already running and none finished within %s; try again in a minute, or raise %s in %s and restart micedale", cap(slots), lmiceSlotWait, lmiceAtOnceKey, DefaultEnvFile())
	}
}
