# ssl-domainsv2

Fast TLS certificate SAN (Subject Alternative Name) extractor. Reads domains from stdin, connects via TLS on port 443 (fallback to port 80), and extracts all DNS names from the certificate chain.

## Install

```bash
go install github.com/gdattacker/ssl-domainsv2@latest
```

Or build from source:

```bash
git clone https://github.com/gdattacker/ssl-domainsv2
cd ssl-domainsv2
go build -o ssl-domainsv2 .
```

## Usage

```bash
cat domains.txt | ./ssl-domainsv2 [flags]
```

## Flags

| Flag | Default | Description |
|---|---|---|
| `-concurrency` | 200 | Number of concurrent goroutines |
| `-timeout` | 5s | TLS dial timeout per port attempt |
| `-resolvers` | - | File of custom DNS resolvers (one per line) |
| `-o` | - | Output file (results still printed to stdout) |
| `-unique` | false | Deduplicate SANs across all certs |
| `-no-wildcards` | false | Strip wildcard prefix (`*.example.com` → `example.com`) |
| `-include-cdn` | false | Include CDN domains (filtered by default) |
| `-silent` | false | Hide domain output, show only progress bar |
| `-no-progress` | false | Suppress progress bar and all stderr |
| `-failed-output` | - | Save domains where both ports failed |

## Examples

```bash
# Basic
echo "example.com" | ./ssl-domainsv2

# Fast recon with dedup, no wildcards, silent mode saving to file
cat domains.txt | ./ssl-domainsv2 -concurrency 500 -timeout 3s -unique -no-wildcards -silent -o results.txt

# With custom resolvers
cat domains.txt | ./ssl-domainsv2 -resolvers resolvers.txt -o results.txt

# Pipeline
subfinder -d example.com -silent | ./ssl-domainsv2 -unique -silent -o subs.txt
```

## How it works

1. Reads domains from stdin (one per line)
2. Tries **TLS on port 443** → extracts SANs + CN from certificate
3. If 443 fails → falls back to **port 80**
4. If both fail → domain is silently skipped
5. Common CDN domains are filtered by default (`-include-cdn` to keep them)

## Progress bar

```
[>] 1247/5000 (24.9%) | Left: 3753 | Rate: 312/s | ETA: 12s | Found: 8432
```
