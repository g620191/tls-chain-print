# tls-chain-print

Fetches the TLS certificate chain for a host and prints each link with subject,
issuer, and expiry. The fetch skips verification because it reports what the
server sends; it does not decide whether the chain is trusted.

go run . example.org:443

Use -json for a JSON array and -timeout to set the dial and handshake deadline.
The target defaults to port 443 when omitted.
