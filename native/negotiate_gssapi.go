//go:build !windows && cgo

package native

// Negotiate through GSSAPI, as Chrome's HttpAuthGSSAPI: the library loaded at
// run time, under the names Chrome tries (MIT Kerberos, then Heimdal; GSS.framework
// on macOS), the SPNEGO mechanism, the host-based service HTTP@host, no request
// flags (Chrome asks for none without delegation), and the credentials of the
// ticket cache (kinit): like Chrome's, GSSAPI here takes no password.

/*
#cgo linux LDFLAGS: -ldl
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>

typedef uint32_t tg_OM_uint32;

// macOS on Intel packs the GSSAPI structures to 2 bytes (GSS.framework's
// gssapi.h, Chrome's gssapi_library)
#if defined(__APPLE__) && (defined(__i386__) || defined(__x86_64__))
#pragma pack(push, 2)
#endif
typedef struct { tg_OM_uint32 length; void *elements; } tg_oid_desc;
typedef struct { size_t length; void *value; } tg_buffer_desc;
#if defined(__APPLE__) && (defined(__i386__) || defined(__x86_64__))
#pragma pack(pop)
#endif

typedef tg_OM_uint32 (*tg_import_name_fn)(tg_OM_uint32 *, tg_buffer_desc *, tg_oid_desc *, void **);
typedef tg_OM_uint32 (*tg_release_name_fn)(tg_OM_uint32 *, void **);
typedef tg_OM_uint32 (*tg_init_sec_context_fn)(tg_OM_uint32 *, void *, void **, void *, tg_oid_desc *,
	tg_OM_uint32, tg_OM_uint32, void *, tg_buffer_desc *, tg_oid_desc **, tg_buffer_desc *, tg_OM_uint32 *,
	tg_OM_uint32 *);
typedef tg_OM_uint32 (*tg_delete_sec_context_fn)(tg_OM_uint32 *, void **, tg_buffer_desc *);
typedef tg_OM_uint32 (*tg_release_buffer_fn)(tg_OM_uint32 *, tg_buffer_desc *);
typedef tg_OM_uint32 (*tg_display_status_fn)(tg_OM_uint32 *, tg_OM_uint32, int, tg_oid_desc *, tg_OM_uint32 *,
	tg_buffer_desc *);

static tg_import_name_fn tg_import_name;
static tg_release_name_fn tg_release_name;
static tg_init_sec_context_fn tg_init_sec_context;
static tg_delete_sec_context_fn tg_delete_sec_context;
static tg_release_buffer_fn tg_release_buffer;
static tg_display_status_fn tg_display_status;

static tg_oid_desc tg_spnego = {6, "\x2b\x06\x01\x05\x05\x02"};                       // 1.3.6.1.5.5.2
static tg_oid_desc tg_hostbased = {10, "\x2a\x86\x48\x86\xf7\x12\x01\x02\x01\x04"}; // 1.2.840.113554.1.2.1.4

static const char *tg_names[] = {
#if defined(__APPLE__)
	"/System/Library/Frameworks/GSS.framework/GSS",
#elif defined(__OpenBSD__)
	"libgssapi.so",
#else
	"libgssapi_krb5.so.2", // MIT Kerberos
	"libgssapi.so.4",      // Heimdal
	"libgssapi.so.2",
	"libgssapi.so.1",
#endif
	NULL,
};

// tg_load: 0 when the library and its functions are there (gssLoaded, once).
static int tg_load(void) {
	for (const char **name = tg_names; *name != NULL; name++) {
		void *lib = dlopen(*name, RTLD_NOW | RTLD_LOCAL);
		if (lib == NULL) {
			continue;
		}
		tg_import_name = (tg_import_name_fn)dlsym(lib, "gss_import_name");
		tg_release_name = (tg_release_name_fn)dlsym(lib, "gss_release_name");
		tg_init_sec_context = (tg_init_sec_context_fn)dlsym(lib, "gss_init_sec_context");
		tg_delete_sec_context = (tg_delete_sec_context_fn)dlsym(lib, "gss_delete_sec_context");
		tg_release_buffer = (tg_release_buffer_fn)dlsym(lib, "gss_release_buffer");
		tg_display_status = (tg_display_status_fn)dlsym(lib, "gss_display_status");
		if (tg_import_name && tg_release_name && tg_init_sec_context && tg_delete_sec_context && tg_release_buffer &&
			tg_display_status) {
			return 0;
		}
		dlclose(lib);
	}
	return 1;
}

static tg_OM_uint32 tg_import(tg_OM_uint32 *minor, const char *service, void **name) {
	tg_buffer_desc buf = {strlen(service), (void *)service};
	return tg_import_name(minor, &buf, &tg_hostbased, name);
}

static void tg_release(void **name) {
	tg_OM_uint32 minor;
	tg_release_name(&minor, name);
}

// tg_init: one step; out is the library's buffer, copied and released by the caller.
static tg_OM_uint32 tg_init(tg_OM_uint32 *minor, void **ctx, void *name, const void *in, size_t inLen,
	tg_buffer_desc *out) {
	tg_buffer_desc input = {inLen, (void *)in};
	out->length = 0;
	out->value = NULL;
	return tg_init_sec_context(minor, NULL, ctx, name, &tg_spnego, 0, 0, NULL, inLen > 0 ? &input : NULL, NULL,
		out, NULL, NULL);
}

static void tg_free(tg_buffer_desc *buf) {
	tg_OM_uint32 minor;
	if (buf->value != NULL) {
		tg_release_buffer(&minor, buf);
	}
}

static void tg_delete(void **ctx) {
	tg_OM_uint32 minor;
	if (*ctx != NULL) {
		tg_delete_sec_context(&minor, ctx, NULL);
	}
}

// tg_status: the text of one status (type 1 GSS, 2 the mechanism's), its parts
// joined by "; " into buf.
static void tg_status(tg_OM_uint32 status, int type, char *buf, size_t size) {
	tg_OM_uint32 minor, more = 0;
	size_t used = 0;
	int i = 0;
	buf[0] = 0;
	do {
		tg_buffer_desc text = {0, NULL};
		if (tg_display_status(&minor, status, type, NULL, &more, &text) != 0) {
			break;
		}
		if (text.length > 0 && used + text.length + 3 < size) {
			if (used > 0) {
				memcpy(buf + used, "; ", 2);
				used += 2;
			}
			memcpy(buf + used, text.value, text.length);
			used += text.length;
			buf[used] = 0;
		}
		tg_free(&text);
	} while (more != 0 && ++i < 8); // as Chrome's kMaxDisplayIterations
}
*/
import "C"

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"unsafe"
)

// gssLoaded: the library is loaded and has its functions (once).
var gssLoaded = sync.OnceValue(func() bool { return C.tg_load() == 0 })

// negotiateTakesCredentials: GSSAPI uses the ticket cache, not the proxy URL's
// credentials.
const negotiateTakesCredentials = false

const (
	gssContinueNeeded = 1          // GSS_S_CONTINUE_NEEDED
	gssErrorMask      = 0xffff0000 // GSS_ERROR: the calling and routine error fields
)

// gssError: the major and minor statuses as text, as Chrome logs them.
func gssError(call string, major, minor C.tg_OM_uint32) error {
	var buf [512]C.char
	C.tg_status(major, 1, &buf[0], C.size_t(len(buf)))
	text := C.GoString(&buf[0])
	if minor != 0 {
		C.tg_status(minor, 2, &buf[0], C.size_t(len(buf)))
		if m := C.GoString(&buf[0]); m != "" {
			text += ": " + m
		}
	}
	return fmt.Errorf("Negotiate: %s: %s (major 0x%08X, minor 0x%08X)", call, text, uint32(major), uint32(minor))
}

type gssContext struct {
	name unsafe.Pointer // gss_name_t
	ctx  unsafe.Pointer // gss_ctx_id_t
	done bool
}

func newNegotiateContext(host, user, pass string, explicit bool) (negotiateContext, error) {
	if explicit {
		return nil, errors.New("proxy_auth='negotiate' takes the credentials of the Kerberos ticket cache (kinit) on this platform, as Chrome does: leave them out of the proxy URL")
	}
	if !gssLoaded() {
		return nil, errors.New("proxy_auth='negotiate' needs a GSSAPI library (MIT Kerberos's libgssapi_krb5.so.2, or Heimdal's libgssapi.so); none could be loaded")
	}
	// the library keeps the minor status's text per thread
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	service := C.CString("HTTP@" + host)
	defer C.free(unsafe.Pointer(service))
	c := &gssContext{}
	var minor C.tg_OM_uint32
	if major := C.tg_import(&minor, service, &c.name); major&gssErrorMask != 0 {
		return nil, gssError("gss_import_name", major, minor)
	}
	return c, nil
}

func (c *gssContext) step(in []byte) ([]byte, bool, error) {
	if c.done {
		return nil, false, errors.New("Negotiate: the proxy sent a token after the context was complete")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var input unsafe.Pointer
	if len(in) > 0 {
		input = C.CBytes(in)
		defer C.free(input)
	}
	var out C.tg_buffer_desc
	var minor C.tg_OM_uint32
	major := C.tg_init(&minor, &c.ctx, c.name, input, C.size_t(len(in)), &out)
	defer C.tg_free(&out)
	if major&gssErrorMask != 0 {
		return nil, false, gssError("gss_init_sec_context", major, minor)
	}
	var token []byte
	if out.value != nil && out.length > 0 {
		token = C.GoBytes(out.value, C.int(out.length))
	}
	c.done = major&gssContinueNeeded == 0
	return token, c.done, nil
}

func (c *gssContext) close() {
	C.tg_delete(&c.ctx)
	if c.name != nil {
		C.tg_release(&c.name)
	}
}
