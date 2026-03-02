package main

import (
"bufio"
"context"
"crypto/tls"
"flag"
"fmt"
"math/rand"
"net"
"os"
"strings"
"sync"
"sync/atomic"
"time"
)

type result struct {
source  string
domains []string
skipped bool
ignored bool
}

type portResult struct {
domains []string
err     error
}

func main() {
concurrency := flag.Int("concurrency", 200, "Number of concurrent goroutines")
timeout := flag.Duration("timeout", 5*time.Second, "TLS dial timeout per port attempt")
resolversFile := flag.String("resolvers", "", "File containing custom DNS resolvers (one per line)")
noWildcards := flag.Bool("no-wildcards", false, "Strip wildcard prefix (*.example.com → example.com)")
failedOut := flag.String("failed-output", "", "File to write domains where both ports failed")
outFile := flag.String("o", "", "Output file to save all results (also printed to stdout)")
silent := flag.Bool("silent", false, "Suppress verbose messages (errors, resolver info) but keep progress bar")
noProgress := flag.Bool("no-progress", false, "Suppress progress bar and all stderr output")
onlyUniq := flag.Bool("unique", false, "Deduplicate output across all certs")
includeCDN := flag.Bool("include-cdn", false, "Include common CDN domains in output (filtered by default)")
flag.Parse()

// ── Resolver setup ────────────────────────────────────────────────────
baseDialer := &net.Dialer{Timeout: *timeout}

if *resolversFile != "" {
resolvers, err := loadLines(*resolversFile)
if err != nil {
fmt.Fprintf(os.Stderr, "[!] Cannot read resolvers file: %v\n", err)
os.Exit(1)
}
if len(resolvers) > 0 {
for i, r := range resolvers {
if h, _, e := net.SplitHostPort(r); e == nil {
resolvers[i] = h
}
}
var rrIdx uint64
res := &net.Resolver{
PreferGo: true,
Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
idx := atomic.AddUint64(&rrIdx, 1)
pick := resolvers[idx%uint64(len(resolvers))]
d := net.Dialer{Timeout: 3 * time.Second}
conn, e := d.DialContext(ctx, "udp", pick+":53")
if e != nil {
pick = resolvers[rand.Intn(len(resolvers))]
conn, e = d.DialContext(ctx, "udp", pick+":53")
}
return conn, e
},
}
baseDialer = &net.Dialer{Timeout: *timeout, Resolver: res}
if !*silent && !*noProgress {
fmt.Fprintf(os.Stderr, "[*] Loaded %d resolver(s), rotating\n", len(resolvers))
}
}
}

tlsCfg := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}

// ── Output files ──────────────────────────────────────────────────────
var outputFile *os.File
if *outFile != "" {
var err error
outputFile, err = os.OpenFile(*outFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
if err != nil {
fmt.Fprintf(os.Stderr, "[!] Cannot open output file: %v\n", err)
os.Exit(1)
}
defer outputFile.Close()
}

var failedFile *os.File
if *failedOut != "" {
var err error
failedFile, err = os.OpenFile(*failedOut, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
if err != nil {
fmt.Fprintf(os.Stderr, "[!] Cannot open failed-output file: %v\n", err)
os.Exit(1)
}
defer failedFile.Close()
}

// ── Read ALL stdin first so we know the total ─────────────────────────
var domains []string
sc := bufio.NewScanner(os.Stdin)
sc.Buffer(make([]byte, 1<<20), 1<<20)
for sc.Scan() {
line := strings.TrimSpace(sc.Text())
if line == "" || strings.HasPrefix(line, "#") {
continue
}
domains = append(domains, line)
}
total := int64(len(domains))

if total == 0 {
fmt.Fprintln(os.Stderr, "[!] No domains provided")
os.Exit(1)
}

// ── Atomic counters ───────────────────────────────────────────────────
var processed, found int64
startTime := time.Now()

// ── Progress goroutine (writes to stderr, updates in-place) ──────────
progressDone := make(chan struct{})
if !*noProgress {
go func() {
ticker := time.NewTicker(150 * time.Millisecond)
defer ticker.Stop()
for {
select {
case <-ticker.C:
printProgress(processed, total, found, startTime)
case <-progressDone:
printProgress(processed, total, found, startTime)
fmt.Fprintln(os.Stderr) // final newline
return
}
}
}()
}

// ── Worker pool ───────────────────────────────────────────────────────
seen := &sync.Map{}
var writerMu sync.Mutex

jobs := make(chan string, *concurrency*4)
results := make(chan result, *concurrency*4)

var wg sync.WaitGroup
for i := 0; i < *concurrency; i++ {
wg.Add(1)
go func() {
defer wg.Done()
for domain := range jobs {
results <- processDomain(domain, baseDialer, tlsCfg, *timeout)
}
}()
}

go func() {
wg.Wait()
close(results)
}()

// Feed domains → jobs
go func() {
for _, d := range domains {
jobs <- d
}
close(jobs)
}()

// ── Collect results ───────────────────────────────────────────────────
bw := bufio.NewWriter(os.Stdout)
defer bw.Flush()

for r := range results {
atomic.AddInt64(&processed, 1)

if r.skipped || r.ignored {
if r.ignored && failedFile != nil {
writerMu.Lock()
fmt.Fprintln(failedFile, r.source)
writerMu.Unlock()
}
continue
}

for _, d := range r.domains {
if strings.HasPrefix(d, "*.") && *noWildcards {
d = d[2:]
}
if !*includeCDN && isCDN(d) {
continue
}
if *onlyUniq {
if _, loaded := seen.LoadOrStore(d, struct{}{}); loaded {
continue
}
}

atomic.AddInt64(&found, 1)

writerMu.Lock()
if !*silent {
// Clear the progress line before printing so output doesn't interleave
if !*noProgress {
fmt.Fprint(os.Stderr, "\r\033[K")
}
fmt.Fprintln(bw, d)
bw.Flush()
}
if outputFile != nil {
fmt.Fprintln(outputFile, d)
}
writerMu.Unlock()
}
}

if !*noProgress {
close(progressDone)
time.Sleep(20 * time.Millisecond)
}

elapsed := time.Since(startTime).Round(time.Millisecond)
if !*silent && !*noProgress {
fmt.Fprintf(os.Stderr, "[+] Done — %d domains processed in %s | %d SANs found\n",
total, elapsed, atomic.LoadInt64(&found))
}
}

// printProgress writes a single overwriting progress line to stderr.
func printProgress(processed, total, found int64, start time.Time) {
elapsed := time.Since(start).Seconds()
pct := float64(processed) / float64(total) * 100
left := total - processed

var eta string
if processed > 0 && elapsed > 0 {
rate := float64(processed) / elapsed
secsLeft := float64(left) / rate
eta = formatDuration(time.Duration(secsLeft * float64(time.Second)))
} else {
eta = "?"
}

rate := 0.0
if elapsed > 0 {
rate = float64(processed) / elapsed
}

fmt.Fprintf(os.Stderr,
"\r\033[K[>] %d/%d (%.1f%%) | Left: %d | Rate: %.0f/s | ETA: %s | Found: %d",
processed, total, pct, left, rate, eta, found,
)
}

// formatDuration formats a duration as "1h02m03s", "02m03s", or "03s".
func formatDuration(d time.Duration) string {
d = d.Round(time.Second)
h := int(d.Hours())
m := int(d.Minutes()) % 60
s := int(d.Seconds()) % 60
if h > 0 {
return fmt.Sprintf("%dh%02dm%02ds", h, m, s)
}
if m > 0 {
return fmt.Sprintf("%dm%02ds", m, s)
}
return fmt.Sprintf("%ds", s)
}

func processDomain(domain string, dialer *net.Dialer, cfg *tls.Config, timeout time.Duration) result {
domain = strings.TrimSpace(domain)
if domain == "" {
return result{source: domain, skipped: true}
}
if i := strings.Index(domain, "://"); i != -1 {
domain = domain[i+3:]
}
if i := strings.IndexAny(domain, "/:"); i != -1 {
domain = domain[:i]
}
domain = strings.ToLower(domain)

for _, port := range []string{"443", "80"} {
pr := tryTLS(domain, port, dialer, cfg, timeout)
if pr.err == nil && len(pr.domains) > 0 {
return result{source: domain, domains: pr.domains}
}
}
return result{source: domain, ignored: true}
}

func tryTLS(domain, port string, dialer *net.Dialer, cfg *tls.Config, timeout time.Duration) portResult {
ctx, cancel := context.WithTimeout(context.Background(), timeout)
defer cancel()

rawConn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(domain, port))
if err != nil {
return portResult{err: err}
}
defer rawConn.Close()
_ = rawConn.SetDeadline(time.Now().Add(timeout))

tlsCfg := cfg.Clone()
tlsCfg.ServerName = domain

tlsConn := tls.Client(rawConn, tlsCfg)
if err := tlsConn.Handshake(); err != nil {
return portResult{err: err}
}

state := tlsConn.ConnectionState()
domainSet := make(map[string]struct{})
for _, cert := range state.PeerCertificates {
for _, san := range cert.DNSNames {
san = strings.ToLower(strings.TrimSpace(san))
if san != "" {
domainSet[san] = struct{}{}
}
}
cn := strings.ToLower(strings.TrimSpace(cert.Subject.CommonName))
if cn != "" && strings.Contains(cn, ".") {
domainSet[cn] = struct{}{}
}
}

if len(domainSet) == 0 {
return portResult{err: fmt.Errorf("no SANs/CN in certificate")}
}

out := make([]string, 0, len(domainSet))
for d := range domainSet {
out = append(out, d)
}
return portResult{domains: out}
}

// isCDN returns true if the domain belongs to a known CDN or infrastructure provider.
func isCDN(domain string) bool {
	d := strings.ToLower(domain)
	// Exact matches
	exact := []string{
		"cdn.jsdelivr.net",
		"cdnjs.cloudflare.com",
		"unpkg.com",
		"esm.sh",
		"ajax.googleapis.com",
		"fonts.googleapis.com",
		"fonts.gstatic.com",
		"ajax.aspnetcdn.com",
		"code.jquery.com",
		"cdn.tailwindcss.com",
		"fbcdn.net",
		"twimg.com",
		"ytimg.com",
		"discordapp.net",
		"cloudflareinsights.com",
		"cloudflare.com",
		"fastly.com",
		"akamai.com",
		"akamaihd.net",
		"edgekey.net",
		"footprint.net",
	}
	for _, e := range exact {
		if d == e {
			return true
		}
	}
	// Suffix matches (covers wildcards like *.cloudfront.net)
	suffixes := []string{
		// AWS
		".cloudfront.net",
		".amazonaws.com",
		".awsstatic.com",
		// Azure
		".azureedge.net",
		".azurefd.net",
		".msecnd.net",
		".windows.net",
		// Google
		".googleusercontent.com",
		".firebaseapp.com",
		".googlevideo.com",
		".gstatic.com",
		".googleapis.com",
		".ggpht.com",
		// Akamai
		".akamaized.net",
		".akamaistream.net",
		".akamaitechnologies.com",
		".akamaiedge.net",
		// Fastly
		".fastly.net",
		".fastlylb.net",
		// Bunny.net
		".b-cdn.net",
		".bunnycdn.com",
		// KeyCDN
		".kxcdn.com",
		// Edgecast / Verizon
		".edgecastcdn.net",
		".systemcdn.net",
		// StackPath
		".stackpathcdn.com",
		".highwinds.com",
		// Cloudflare
		".cloudflare.net",
		".cloudflare.com",
		// jsDelivr
		".jsdelivr.net",
		// Social / Content platforms
		".fbcdn.net",
		".twimg.com",
		".ytimg.com",
		".ggpht.cn",
		".discordapp.net",
		".discord.com",
		// Shopify
		".shopifycdn.com",
		// Netlify
		".netlify.app",
		".netlify.com",
		// Vercel
		".vercel.app",
		".vercel-dns.com",
		// Render
		".onrender.com",
		// Fly.io
		".fly.dev",
		// Cloudinary
		".cloudinary.com",
		// Imgix
		".imgix.net",
		// Limelight
		".llnwd.net",
		// Level3 / CenturyLink
		".footprint.net",
		".lldns.net",
		// Sucuri
		".sucuri.net",
		// Incapsula / Imperva
		".incapdns.net",
		".imperva.com",
	}
	for _, s := range suffixes {
		if strings.HasSuffix(d, s) {
			return true
		}
	}
	return false
}

func loadLines(path string) ([]string, error) {
f, err := os.Open(path)
if err != nil {
return nil, err
}
defer f.Close()
var lines []string
sc := bufio.NewScanner(f)
for sc.Scan() {
l := strings.TrimSpace(sc.Text())
if l == "" || strings.HasPrefix(l, "#") {
continue
}
lines = append(lines, l)
}
return lines, sc.Err()
}
