package sensors

import (
	"context"
	"fmt"
	"log"
	"net"
	"strconv"
	"sync"
	"time"
)

// serveTCPSensor is the shared listener harness for banner/handshake
// honeypots: it listens on port and serves the connections through
// serveListener.
// It blocks until ctx is cancelled or the listener fails, so the caller can
// wait for the port to be released before starting another sensor on it.
func serveTCPSensor(
	ctx context.Context,
	name string,
	port int,
	tokenID string,
	handle func(conn net.Conn, tokenID string, report Reporter),
	report Reporter,
) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return err
	}
	log.Printf("[%s] listening on :%d", name, port)
	return serveListener(ctx, name, ln, tokenID, handle, report)
}

// serveListener accepts connections on ln and hands each one to a protocol
// handler, under the limits every TCP sensor shares: at most maxSensorConns
// connections at once, connTotal per connection, and a panic in the
// handler closes that connection only. It closes ln before returning.
func serveListener(
	ctx context.Context,
	name string,
	ln net.Listener,
	tokenID string,
	handle func(conn net.Conn, tokenID string, report Reporter),
	report Reporter,
) error {
	return serveListenerFor(ctx, name, ln, tokenID, connTotal, handle, report)
}

// serveListenerFor is serveListener with total in place of connTotal: how
// long one connection may last, however active it is. It keeps the
// connections it has accepted and closes them all when it returns, so a
// new sensor set does not leave an intruder in a session with the old
// configuration.
func serveListenerFor(
	ctx context.Context,
	name string,
	ln net.Listener,
	tokenID string,
	total time.Duration,
	handle func(conn net.Conn, tokenID string, report Reporter),
	report Reporter,
) error {
	limited := limitListener(ln, maxSensorConns)
	defer limited.Close()

	var (
		connsMu sync.Mutex
		conns   = map[net.Conn]struct{}{}
	)
	defer func() {
		connsMu.Lock()
		defer connsMu.Unlock()
		for c := range conns {
			_ = c.Close()
		}
	}()

	// Unblock Accept on cancellation, including one waiting for a slot.
	go func() {
		<-ctx.Done()
		_ = limited.Close()
	}()

	for {
		conn, err := limited.Accept()
		if err != nil {
			if ctx.Err() != nil {
				log.Printf("[%s] stopped", name)
				return nil
			}
			return fmt.Errorf("accept: %w", err)
		}
		conn = capConn(conn, time.Now().Add(total))
		connsMu.Lock()
		conns[conn] = struct{}{}
		connsMu.Unlock()
		go func() {
			defer func() {
				connsMu.Lock()
				delete(conns, conn)
				connsMu.Unlock()
				conn.Close()
			}()
			guardConn(ctx, name, func() { handle(conn, tokenID, report) })
		}()
	}
}

func remoteIP(conn net.Conn) string {
	host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return conn.RemoteAddr().String()
	}
	return host
}

// addrIP strips the port from a net.Addr. The ssh sensor used to record
// RemoteAddr().String() verbatim, so its incidents carried "1.2.3.4:53422".
// That broke the console's exact-match source_ip filter and gave every
// connection its own alert-throttle bucket, letting a brute-force flood the
// alert channels instead of collapsing into one alert.
func addrIP(a net.Addr) string {
	if a == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(a.String())
	if err != nil {
		return a.String()
	}
	return host
}

// addrPort is the port of a net.Addr; 0 when it has none.
func addrPort(a net.Addr) int {
	if a == nil {
		return 0
	}
	_, port, err := net.SplitHostPort(a.String())
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		return 0
	}
	return n
}
