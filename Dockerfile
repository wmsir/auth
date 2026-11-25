FROM golang:1.22-alpine AS builder
WORKDIR /src
ENV GOPROXY=https://goproxy.cn,direct
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN go mod tidy && CGO_ENABLED=0 GOOS=linux go test ./... && CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /fwpt-auth ./cmd/fwpt-auth

FROM alpine:3.20
RUN sed -i 's/dl-cdn.alpinelinux.org/mirrors.aliyun.com/g' /etc/apk/repositories \
    && apk add --no-cache ca-certificates tzdata \
    && addgroup -S fwptauth && adduser -S -G fwptauth fwptauth \
    && mkdir -p /data/keys && chown -R fwptauth:fwptauth /data
ENV TZ=Asia/Shanghai
USER fwptauth
COPY --from=builder /fwpt-auth /usr/local/bin/fwpt-auth
EXPOSE 8092
ENTRYPOINT ["/usr/local/bin/fwpt-auth"]
