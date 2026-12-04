// orbit-load: a load test for an Orbit broker.
//
//	orbit-load -broker tcp://127.0.0.1:1884 -creds creds.txt -clients 500 -msgs 50
//
// creds.txt has one "username password" per line; client i logs in as line i % lines, with its own
// client id (load-<i>), and publishes to <prefix>/<username>/<i>. One subscriber per username listens
// on <prefix>/<username>/#. It reports:
//
// A production shape, where one shared login carries everything: -topics 15 (each client rotates
// over 15 topics of its own), -fanout 25 (25 subscribers per username, each receiving every
// message) and -keepalive 15. go-auth's cache is per client id and topic, so the broker then has
// clients x topics x (1 + fanout) ACL questions to answer, not one per client. It also reports
// connections the broker dropped, which is how an overloaded broker shows first.
//
//   - connect: all clients at once (or over -ramp), latency p50/p95/p99/max, failures
//   - messages: sent, received, lost, end-to-end latency (the payload carries the send time)
//   - dropped: connections lost while the test ran (0 expected)
//   - takeover: a second client with the same client id; MQTT says the first is disconnected
package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"
)

type cred struct{ user, pass string }

func main() {
	broker := flag.String("broker", "tcp://127.0.0.1:1884", "MQTT URL (tcp:// or ws://host:port/mqtt)")
	credsFile := flag.String("creds", "creds.txt", `lines of "username password"`)
	clients := flag.Int("clients", 200, "publishing clients, each with its own client id")
	msgs := flag.Int("msgs", 50, "messages per client")
	rate := flag.Float64("rate", 10, "messages per second per client (0 = as fast as possible)")
	qos := flag.Int("qos", 1, "QoS for publish and subscribe")
	ramp := flag.Duration("ramp", 0, "spread the connects over this long (0 = all at once)")
	prefix := flag.String("prefix", "acme", "topic prefix; topics are <prefix>/<username>/<i>, or <prefix>/<username>/<i>/<k> with -topics")
	topics := flag.Int("topics", 1, "topics each client rotates over")
	fanout := flag.Int("fanout", 1, "subscribers per username, each receiving every message")
	keepalive := flag.Int("keepalive", 30, "MQTT keepalive in seconds")
	refused := flag.Int("refused", 0, "with each message, also publish this many (QoS 0) on <refused-prefix>/<username>/..., a new topic every time: publishes the broker must refuse, as devices announcing on a denied topic do")
	refusedPrefix := flag.String("refused-prefix", "refused", "topic prefix for -refused: one the logins may not write")
	flag.Parse()

	creds, err := readCreds(*credsFile)
	if err != nil || len(creds) == 0 {
		fmt.Fprintln(os.Stderr, "creds:", err)
		os.Exit(2)
	}
	q := byte(*qos)
	var dropped atomic.Int64
	opts := func(id string, c cred) *mqtt.ClientOptions {
		return mqtt.NewClientOptions().AddBroker(*broker).SetClientID(id).
			SetUsername(c.user).SetPassword(c.pass).SetCleanSession(true).
			SetAutoReconnect(false).SetConnectTimeout(20 * time.Second).SetWriteTimeout(20 * time.Second).
			SetKeepAlive(time.Duration(*keepalive) * time.Second).SetPingTimeout(10 * time.Second).
			SetConnectionLostHandler(func(_ mqtt.Client, _ error) { dropped.Add(1) })
	}

	// subscribers, one per username
	var recv atomic.Int64
	var latMu sync.Mutex
	var lat []time.Duration
	seen := map[string]bool{}
	var subs []mqtt.Client
	for _, c := range creds {
		if seen[c.user] {
			continue
		}
		seen[c.user] = true
		for f := 0; f < *fanout; f++ {
			s := mqtt.NewClient(opts(fmt.Sprintf("load-sub-%s-%d", c.user, f), c))
			if t := s.Connect(); !t.WaitTimeout(20*time.Second) || t.Error() != nil {
				fmt.Fprintf(os.Stderr, "subscriber %s: %v\n", c.user, t.Error())
				os.Exit(1)
			}
			t := s.Subscribe(*prefix+"/"+c.user+"/#", q, func(_ mqtt.Client, m mqtt.Message) {
				recv.Add(1)
				if ns, err := strconv.ParseInt(strings.SplitN(string(m.Payload()), " ", 2)[0], 10, 64); err == nil {
					d := time.Since(time.Unix(0, ns))
					latMu.Lock()
					lat = append(lat, d)
					latMu.Unlock()
				}
			})
			t.Wait()
			if t.Error() != nil {
				fmt.Fprintf(os.Stderr, "subscribe %s: %v\n", c.user, t.Error())
				os.Exit(1)
			}
			subs = append(subs, s)
		}
	}

	// connect every publisher concurrently
	pubs := make([]mqtt.Client, *clients)
	conLat := make([]time.Duration, *clients)
	var conFail atomic.Int64
	var wg sync.WaitGroup
	t0 := time.Now()
	for i := 0; i < *clients; i++ {
		if *ramp > 0 {
			time.Sleep(*ramp / time.Duration(*clients))
		}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c := creds[i%len(creds)]
			cl := mqtt.NewClient(opts(fmt.Sprintf("load-%d", i), c))
			st := time.Now()
			t := cl.Connect()
			if !t.WaitTimeout(30*time.Second) || t.Error() != nil {
				conFail.Add(1)
				return
			}
			conLat[i] = time.Since(st)
			pubs[i] = cl
		}(i)
	}
	wg.Wait()
	conWall := time.Since(t0)

	// publish
	var sent, pubFail atomic.Int64
	t1 := time.Now()
	for i, cl := range pubs {
		if cl == nil {
			continue
		}
		wg.Add(1)
		go func(i int, cl mqtt.Client) {
			defer wg.Done()
			c := creds[i%len(creds)]
			base := fmt.Sprintf("%s/%s/%d", *prefix, c.user, i)
			var tick <-chan time.Time
			if *rate > 0 {
				tk := time.NewTicker(time.Duration(float64(time.Second) / *rate))
				defer tk.Stop()
				tick = tk.C
			}
			for n := 0; n < *msgs; n++ {
				if tick != nil {
					<-tick
				}
				topic := base
				if *topics > 1 {
					topic = fmt.Sprintf("%s/%d", base, n%*topics)
				}
				t := cl.Publish(topic, q, false, fmt.Sprintf("%d %d", time.Now().UnixNano(), n))
				if q > 0 {
					t.WaitTimeout(20 * time.Second)
				}
				if t.Error() != nil {
					pubFail.Add(1)
					continue
				}
				sent.Add(1)
				for j := 0; j < *refused; j++ {
					cl.Publish(fmt.Sprintf("%s/%s/%d/%d/%d", *refusedPrefix, c.user, i, n, j), 0, false, "x")
				}
			}
		}(i, cl)
	}
	wg.Wait()
	pubWall := time.Since(t1)
	// let the last messages arrive
	sentN := sent.Load()
	want := sentN * int64(*fanout)
	for deadline := time.Now().Add(15 * time.Second); recv.Load() < want && time.Now().Before(deadline); {
		time.Sleep(100 * time.Millisecond)
	}

	// client id takeover: a second login with load-0's client id
	takeover := "skipped"
	if pubs[0] != nil {
		second := mqtt.NewClient(opts("load-0", creds[0]))
		if t := second.Connect(); t.WaitTimeout(20*time.Second) && t.Error() == nil {
			time.Sleep(500 * time.Millisecond)
			if !pubs[0].IsConnectionOpen() {
				takeover = "second login with the same client id took over; the first was disconnected"
			} else {
				takeover = "BOTH connected with one client id (unexpected)"
			}
			second.Disconnect(100)
		} else {
			takeover = fmt.Sprintf("second login refused: %v", t.Error())
		}
	}

	lost := dropped.Load() // before our own disconnects and the takeover's
	if takeover != "skipped" && !strings.HasPrefix(takeover, "second login refused") && !strings.HasPrefix(takeover, "BOTH") {
		lost-- // the takeover drops load-0 on purpose
	}
	for _, cl := range pubs {
		if cl != nil && cl.IsConnectionOpen() {
			cl.Disconnect(100)
		}
	}
	for _, s := range subs {
		s.Disconnect(100)
	}

	ok := *clients - int(conFail.Load())
	var good []time.Duration
	for _, d := range conLat {
		if d > 0 {
			good = append(good, d)
		}
	}
	fmt.Printf("broker      %s   users %d   qos %d   topics/client %d   subscribers/user %d   keepalive %d s\n", *broker, len(seen), *qos, *topics, *fanout, *keepalive)
	fmt.Printf("connect     %d/%d ok in %s   latency %s\n", ok, *clients, conWall.Round(time.Millisecond), pct(good))
	fmt.Printf("publish     %d sent (%d failed) in %s = %.0f msg/s\n", sentN, pubFail.Load(), pubWall.Round(time.Millisecond), float64(sentN)/pubWall.Seconds())
	fmt.Printf("receive     %d of %d (lost %d)   latency %s\n", recv.Load(), want, want-recv.Load(), pct(lat))
	fmt.Printf("dropped     %d connections lost during the test\n", lost)
	fmt.Printf("client id   %s\n", takeover)
	if conFail.Load() > 0 || recv.Load() < want || lost > 0 {
		os.Exit(1)
	}
}

func pct(d []time.Duration) string {
	if len(d) == 0 {
		return "-"
	}
	sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
	at := func(p float64) time.Duration { return d[int(p*float64(len(d)-1))].Round(100 * time.Microsecond) }
	return fmt.Sprintf("p50 %s  p95 %s  p99 %s  max %s", at(.5), at(.95), at(.99), d[len(d)-1].Round(100*time.Microsecond))
}

func readCreds(path string) ([]cred, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []cred
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if p := strings.Fields(sc.Text()); len(p) == 2 {
			out = append(out, cred{p[0], p[1]})
		}
	}
	return out, sc.Err()
}
