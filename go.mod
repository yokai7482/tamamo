module github.com/yokai7482/tamamo

go 1.26.0

require (
	golang.org/x/crypto v0.60.0
	golang.org/x/net v0.64.0
	golang.org/x/sys v0.50.0
)

require (
	github.com/andybalholm/brotli v1.3.0
	github.com/bdandy/go-errors v1.2.2 // indirect
	github.com/bdandy/go-socks4 v1.2.3
	github.com/cloudflare/circl v1.6.5
	github.com/google/uuid v1.6.0
	github.com/klauspost/compress v1.20.5
	github.com/tam7t/hpkp v0.0.0-20160821193359-2b70b4024ed5
	golang.org/x/text v0.44.0
)

retract [v0.1.0, v0.5.0] // Python-only releases
