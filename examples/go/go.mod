module github.com/yokai7482/tamamo/examples/go

go 1.26.0

require github.com/yokai7482/tamamo v0.0.0

require (
	github.com/andybalholm/brotli v1.3.0 // indirect
	github.com/bdandy/go-errors v1.2.2 // indirect
	github.com/bdandy/go-socks4 v1.2.3 // indirect
	github.com/cloudflare/circl v1.6.5 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/klauspost/compress v1.20.5 // indirect
	github.com/tam7t/hpkp v0.0.0-20160821193359-2b70b4024ed5 // indirect
	golang.org/x/crypto v0.60.0 // indirect
	golang.org/x/net v0.64.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect
)

// the examples build against this checkout; a module of your own requires a
// version of github.com/yokai7482/tamamo instead (go get github.com/yokai7482/tamamo)
replace github.com/yokai7482/tamamo => ../..
