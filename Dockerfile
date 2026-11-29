FROM golang:1.22.0 AS builder

WORKDIR /app

COPY go.mod go.sum ./

RUN go mod download && go mod verify

COPY . .

RUN CGO_ENABLED=0 go build -o fnos-qb-bridge
RUN chmod +x fnos-qb-bridge

FROM alpine:latest

ENV LANG=C.UTF-8 \
    PORT=8086 \
    BIND=0.0.0.0

WORKDIR /app
COPY --from=builder /app/fnos-qb-bridge /usr/local/bin/fnos-qb-bridge

ENTRYPOINT ["sh", "-c", "exec fnos-qb-bridge --bind \"$BIND\" --port \"$PORT\" \"$@\"", "--"]
