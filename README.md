# Inference Provider Desync Lab

When a proxy loses track of which response belongs to which request, it can deliver a valid stream to the wrong tenant. This Go lab models two cases of response desynchronization (desync) on reused backend connections. Each mock token carries a tenant-specific marker so the tests can detect a misrouted response.

The clients, proxies, and mock backend run on `127.0.0.1` using ephemeral ports. All prompts and tokens are synthetic. You don't need a model, cloud account, or API key.

## Run the regression tests

Use Go 1.27 or later. From the repository root, download the dependencies and check both fixed proxies.

```sh
go mod download
go vet ./...
go test -count=1 -v -run '^TestFixed' ./...
```

The two simulated tenants are named `VICTIM` and `ATTACKER`. Both tests check that each tenant receives its own marker and that the response to `ATTACKER` contains no `VICTIM` marker.

The [Go module](go.mod) uses `golang.org/x/net` for HTTP/2 framing and HPACK. The first download may need network access. The [verification script](run.sh) sets `GOPROXY=off` and `GOTOOLCHAIN=local`, so it needs the toolchain installed and the modules cached before it starts.

## How the fixed proxies keep responses in order

Both scenarios use the same [mock backend](internal/backend.go) implementation. It serves requests in order over HTTP/1.1 keep-alive connections. Each successful response contains five server-sent events with synthetic tokens, followed by `[DONE]`.

### HTTP/1.1 with `Expect: 100-continue`

The [HTTP/1.1 proxy](internal/proxy.go) forwards the `Expect` header and relays the backend's `100 Continue` response. If the request body stalls or the transfer fails, the proxy closes the backend connection. This keeps any pending response on that connection from reaching the next client.

### HTTP/2 to HTTP/1.1 translation

The [HTTP/2 proxy](internal/h2downgrade.go) receives cleartext HTTP/2 (h2c) and buffers the request body. If the declared `Content-Length` differs from the number of bytes received, the proxy returns HTTP 400 before it acquires a backend connection. For accepted requests, it calculates the outgoing `Content-Length` from the body.

The proxy reads the entire backend response before sending it over HTTP/2. This buffering means the test can verify the recipient but cannot measure the latency of individual tokens.

## Read the results

The [runner](cmd/poc/main.go) compares a deliberately faulty proxy with its fixed counterpart in each scenario. The [sample output](results/poc-output.log) shows all four cases. Each summary line reports three checks.

| Field            | Meaning when true                                     |
| ---------------- | ----------------------------------------------------- |
| `leak`           | The `ATTACKER` response contains the `VICTIM` marker. |
| `victimGotOwn`   | The `VICTIM` response contains its own marker.        |
| `attackerGotOwn` | The `ATTACKER` response contains its own marker.      |

Both fixed proxies should report the same result.

```text
leak=false victimGotOwn=true attackerGotOwn=true
```

The faulty proxies serve as controls. A passing control test means the test detected a misrouted response. The runner expects `leak=true` for both controls and `leak=false` for both fixed proxies. It exits with a nonzero status if any of those checks fail. The [HTTP/1.1 tests](internal/scenario_test.go) and [HTTP/2 tests](internal/h2downgrade_test.go) also check the tenants' own markers.

The `run` target in the [Makefile](Makefile) calls `run.sh`, which runs `go vet`, the four tests, and the runner in sequence. It overwrites [the test log](results/test-output.log) and [the runner log](results/poc-output.log). The [combined log](results/full-run.log) is a separate snapshot.

## Scope

[Google Cloud bulletin GCP-2025-059](https://docs.cloud.google.com/support/bulletins#gcp-2025-059) (CVE-2025-11915) describes a resolved issue with streaming responses in Vertex AI. It inspired the HTTP/1.1 scenario. The lab makes its own assumptions about how the proxy manages connections. The HTTP/2 scenario is an independent example. The results apply only to the local implementations in this repository.

## License

[MIT](LICENSE)
