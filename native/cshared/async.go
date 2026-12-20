package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"sync"
	"time"
	"unsafe"

	"github.com/yokai7482/tamamo/native"
)

// Native async (AsyncSession): tamamo_call_start and tamamo_stream_read_start run their
// work on a goroutine and return at once; the framed result (framedOut, freed with
// tamamo_free) joins a completion queue under the caller's token, and tamamo_call_wait
// hands the queue out. One Python thread waits for every request of the process,
// instead of a pool thread per request.

type completion struct {
	token uint64
	out   unsafe.Pointer
}

var completions = struct {
	sync.Mutex
	done   []completion
	notify chan struct{}
}{notify: make(chan struct{}, 1)}

func complete(token uint64, out unsafe.Pointer) {
	completions.Lock()
	completions.done = append(completions.done, completion{token, out})
	completions.Unlock()
	select {
	case completions.notify <- struct{}{}:
	default:
	}
}

//export tamamo_call_start
func tamamo_call_start(input *C.char, body *C.char, bodyLen C.longlong, token C.ulonglong) {
	rawInput, reqBody := []byte(C.GoString(input)), copyBody(body, bodyLen)
	go func() { complete(uint64(token), framedOut(native.CallRaw(rawInput, reqBody))) }()
}

// tamamo_stream_read_start: tamamo_stream_read of up to size bytes, whose data comes
// back after the JSON of the result ("bodyLen" bytes) instead of in a caller's buffer.
//
//export tamamo_stream_read_start
func tamamo_stream_read_start(streamId *C.char, size C.int, token C.ulonglong) {
	id, n := C.GoString(streamId), int(size)
	go func() {
		complete(uint64(token), framedOut(native.SafeCall(func() map[string]any {
			buf := make([]byte, max(n, 0))
			out := native.StreamRead(id, buf)
			if got, _ := out["n"].(int); got > 0 {
				out[native.RawBodyKey], out["bodyLen"] = buf[:got], got
			}
			return out
		})))
	}()
}

// tamamo_call_wait moves up to capacity completions into tokens and outs and returns
// their number: at once when some are queued, else after the first one arrives or
// after timeoutMs (0 then).
//
//export tamamo_call_wait
func tamamo_call_wait(tokens *C.ulonglong, outs *unsafe.Pointer, capacity C.int, timeoutMs C.int) C.int {
	if capacity <= 0 {
		return 0
	}
	var timer *time.Timer
	for {
		completions.Lock()
		n := min(len(completions.done), int(capacity))
		if n > 0 {
			ts, ps := unsafe.Slice(tokens, n), unsafe.Slice(outs, n)
			for i, c := range completions.done[:n] {
				ts[i], ps[i] = C.ulonglong(c.token), c.out
			}
			rest := copy(completions.done, completions.done[n:])
			clear(completions.done[rest:])
			completions.done = completions.done[:rest]
			completions.Unlock()
			if timer != nil {
				timer.Stop()
			}
			return C.int(n)
		}
		completions.Unlock()
		if timeoutMs <= 0 {
			return 0
		}
		if timer == nil {
			timer = time.NewTimer(time.Duration(timeoutMs) * time.Millisecond)
		}
		select {
		case <-completions.notify:
		case <-timer.C:
			return 0
		}
	}
}
