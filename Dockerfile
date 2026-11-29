FROM golang:1.24-alpine AS builder

WORKDIR /src
COPY go.mod ./
COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/residency-server ./cmd/residency-server

FROM alpine:3.21

RUN apk add --no-cache ca-certificates \
	&& addgroup -S residency \
	&& adduser -S -G residency residency

COPY --from=builder /out/residency-server /usr/local/bin/residency-server

USER residency
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/residency-server"]
