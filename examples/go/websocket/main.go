// Command websocket opens a WebSocket with the handshake of a browser profile,
// sends a text and a binary message, reads the echoes, pings, and closes.
//
// Run it from examples/go:
//
//	go run ./websocket
//
// By default the example talks to the public echo server wss://echo.websocket.org.
// To use another echo server, set the WS_URL environment variable, for example
// WS_URL=ws://127.0.0.1:8765/.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/yokai7482/tamamo"
)

func main() {
	target := os.Getenv("WS_URL")
	if target == "" {
		target = "wss://echo.websocket.org"
	}

	s, err := tamamo.NewSession(tamamo.WithProfile("chrome_160"))
	if err != nil {
		log.Fatal(err)
	}
	defer s.Close()

	// The handshake carries Chrome's headers in Chrome's order and offers
	// permessage-deflate as Chrome does. The context bounds the handshake only.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	ws, err := s.DialWebSocket(ctx, target, nil)
	if err != nil {
		var e *tamamo.Error
		if errors.As(err, &e) && e.Response != nil {
			log.Fatalf("the server refused the handshake: %s", e.Response.Status)
		}
		log.Fatal(err)
	}
	defer ws.Close(1000, "")
	fmt.Println("connected:", ws.Response().Status)
	fmt.Println("extensions:", ws.Extensions())

	send(ws, tamamo.TextMessage, []byte("hello from tamamo"))
	send(ws, tamamo.BinaryMessage, []byte{0, 1, 2, 3})

	// a ping is answered by the server; Read does not return the pong
	if err := ws.Ping(context.Background(), []byte("are you there")); err != nil {
		log.Fatal(err)
	}

	if err := ws.Close(1000, "done"); err != nil {
		log.Fatal(err)
	}
	// the first close frame decides the status: the server's answer to ours here
	code, reason := ws.CloseStatus()
	fmt.Printf("closed: %d %q\n", code, reason)
}

// send writes a message and reads until its echo arrives: some echo servers send a
// greeting first.
func send(ws *tamamo.WebSocket, typ tamamo.MessageType, data []byte) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := ws.Write(ctx, typ, data); err != nil {
		log.Fatal(err)
	}
	for {
		got, message, err := ws.Read(ctx)
		if err != nil {
			log.Fatal(err)
		}
		if got == typ && bytes.Equal(message, data) {
			if typ == tamamo.TextMessage {
				fmt.Printf("echo: %q\n", message)
			} else {
				fmt.Printf("echo: % x\n", message)
			}
			return
		}
	}
}
