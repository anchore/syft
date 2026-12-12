FROM --platform=linux/amd64 golang:1.23.2 AS builder

ENV CGO_ENABLED=0

RUN mkdir /app
WORKDIR /app

COPY main.go main.go

# compile and link directly instead of using "go build" (as Bazel's rules_go does), so the buildinfo
# section records the Go version but no path, main module or dependencies
RUN go list -export -f '{{if .Export}}packagefile {{.ImportPath}}={{.Export}}{{end}}' std > importcfg && \
    go tool compile -importcfg importcfg -p main -o main.a main.go && \
    go tool link -importcfg importcfg -o run-me main.a


FROM scratch

COPY --from=builder /app/run-me /run-me
ENTRYPOINT ["/run-me"]
