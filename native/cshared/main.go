// Package main is the C library of the engine (tamamo.dll / libtamamo.so /
// libtamamo.dylib, go build -buildmode=c-shared): the exports that tamamo/__init__.py
// loads with ctypes. They only convert the C arguments and results; the work is done
// by the entry points of github.com/yokai7482/tamamo/native (native/api.go). Every
// string or buffer returned here is allocated with malloc and released with tamamo_free.
package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"encoding/json"
	"unsafe"

	"github.com/yokai7482/tamamo/native"
)

// jsonOut: the JSON of a result as a C string (tamamo_free).
func jsonOut(v any) *C.char {
	b, err := json.Marshal(v)
	if err != nil {
		return C.CString(`{"status":0,"body":"response encoding failed","errorKind":"request"}`)
	}
	return C.CString(string(b))
}

// framedOut: an 8-byte little-endian length, the JSON of payload, and the raw
// response body (payload["bodyLen"] bytes), in one C allocation (tamamo_free).
func framedOut(payload map[string]any) unsafe.Pointer {
	data, _ := payload[native.RawBodyKey].([]byte)
	delete(payload, native.RawBodyKey)
	js, err := json.Marshal(payload)
	if err != nil {
		js, data = []byte(`{"status":0,"body":"response encoding failed","errorKind":"request"}`), nil
	}
	total := 8 + len(js) + len(data)
	p := C.malloc(C.size_t(total))
	if p == nil {
		return nil
	}
	out := unsafe.Slice((*byte)(p), total)
	n := uint64(len(js))
	for i := 0; i < 8; i++ {
		out[i] = byte(n >> (8 * i))
	}
	copy(out[8:], js)
	copy(out[8+len(js):], data)
	return p
}

// bytesOf: the size bytes at p without a copy (nil for size <= 0); valid only during
// the call.
func bytesOf(p unsafe.Pointer, size int) []byte {
	if size <= 0 {
		return nil
	}
	return unsafe.Slice((*byte)(p), size)
}

// tamamo_ca_add: native.CAAdd.
//
//export tamamo_ca_add
func tamamo_ca_add(pem *C.char, length C.int) *C.char {
	return jsonOut(native.CAAdd(C.GoBytes(unsafe.Pointer(pem), length)))
}

// tamamo_cert_add: native.CertAdd.
//
//export tamamo_cert_add
func tamamo_cert_add(cert *C.char, certLength C.int, key *C.char, keyLength C.int) *C.char {
	certPEM := C.GoBytes(unsafe.Pointer(cert), certLength)
	keyPEM := C.GoBytes(unsafe.Pointer(key), keyLength)
	return jsonOut(native.CertAdd(certPEM, keyPEM))
}

// tamamo_host: native.Host.
//
//export tamamo_host
func tamamo_host(input *C.char) *C.char {
	return jsonOut(native.Host([]byte(C.GoString(input))))
}

// tamamo_call: native.Call.
//
//export tamamo_call
func tamamo_call(input *C.char) *C.char {
	return jsonOut(native.Call([]byte(C.GoString(input))))
}

// tamamo_call_raw: native.CallRaw, the result framed by framedOut.
//
//export tamamo_call_raw
func tamamo_call_raw(input *C.char, body *C.char, bodyLen C.longlong) unsafe.Pointer {
	return framedOut(native.CallRaw([]byte(C.GoString(input)), copyBody(body, bodyLen)))
}

// copyBody: a copy of a request body (the transport may read it after the call: a
// stream, a resend); nil when there is none.
func copyBody(body *C.char, bodyLen C.longlong) []byte {
	if body == nil || bodyLen <= 0 {
		return nil
	}
	reqBody := make([]byte, int(bodyLen))
	copy(reqBody, unsafe.Slice((*byte)(unsafe.Pointer(body)), int(bodyLen)))
	return reqBody
}

// tamamo_stream_read: native.StreamRead into the caller's buffer.
//
//export tamamo_stream_read
func tamamo_stream_read(streamId *C.char, buf unsafe.Pointer, size C.int) *C.char {
	return jsonOut(native.StreamRead(C.GoString(streamId), bytesOf(buf, int(size))))
}

// tamamo_stream_close: native.StreamClose.
//
//export tamamo_stream_close
func tamamo_stream_close(streamId *C.char) { native.StreamClose(C.GoString(streamId)) }

// tamamo_debug_stats: native.DebugStats.
//
//export tamamo_debug_stats
func tamamo_debug_stats() *C.char { return jsonOut(native.DebugStats()) }

// tamamo_cancel: native.Cancel, 1 when a request was cancelled.
//
//export tamamo_cancel
func tamamo_cancel(requestId *C.char) C.int {
	if native.Cancel(C.GoString(requestId)) {
		return 1
	}
	return 0
}

// tamamo_close: native.CloseSession.
//
//export tamamo_close
func tamamo_close(session *C.char) { native.CloseSession(C.GoString(session)) }

// tamamo_free releases a string or a buffer returned by the exports.
//
//export tamamo_free
func tamamo_free(p *C.char) { C.free(unsafe.Pointer(p)) }

// tamamo_upload_open: native.UploadOpen.
//
//export tamamo_upload_open
func tamamo_upload_open(id *C.char) { native.UploadOpen(C.GoString(id)) }

// tamamo_upload_write: native.UploadWrite of n bytes at data, used without a copy.
//
//export tamamo_upload_write
func tamamo_upload_write(id *C.char, data *C.char, n C.longlong) C.int {
	return C.int(native.UploadWrite(C.GoString(id), bytesOf(unsafe.Pointer(data), int(n))))
}

// tamamo_upload_close: native.UploadClose; errMsg NULL ends the body at its end.
//
//export tamamo_upload_close
func tamamo_upload_close(id *C.char, errMsg *C.char) {
	var msg *string
	if errMsg != nil {
		s := C.GoString(errMsg)
		msg = &s
	}
	native.UploadClose(C.GoString(id), msg)
}

// tamamo_upload_release: native.UploadRelease.
//
//export tamamo_upload_release
func tamamo_upload_release(id *C.char) { native.UploadRelease(C.GoString(id)) }

// tamamo_ws_connect: native.WsConnect.
//
//export tamamo_ws_connect
func tamamo_ws_connect(input *C.char) *C.char {
	return jsonOut(native.WsConnect([]byte(C.GoString(input))))
}

// tamamo_ws_read: native.WsRead into the caller's buffer.
//
//export tamamo_ws_read
func tamamo_ws_read(wsId *C.char, buf unsafe.Pointer, size C.int, timeoutMs C.int) *C.char {
	return jsonOut(native.WsRead(C.GoString(wsId), bytesOf(buf, int(size)), int(timeoutMs)))
}

// tamamo_ws_write: native.WsWrite of a copy of the n bytes at buf.
//
//export tamamo_ws_write
func tamamo_ws_write(wsId *C.char, buf unsafe.Pointer, n C.int, timeoutMs C.int) *C.char {
	id := C.GoString(wsId)
	return jsonOut(native.SafeCall(func() map[string]any {
		return native.WsWrite(id, C.GoBytes(buf, n), int(timeoutMs))
	}))
}

// tamamo_ws_close: native.WsClose.
//
//export tamamo_ws_close
func tamamo_ws_close(wsId *C.char) { native.WsClose(C.GoString(wsId)) }

func main() {}
