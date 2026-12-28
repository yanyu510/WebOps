# Stage 1: Build React Frontend
FROM node:22-alpine AS web-builder
WORKDIR /app/web
COPY web/package.json web/package-lock.json* ./
RUN npm ci || npm install
COPY web/ ./
RUN npm run build

# Stage 2: Build Go Single Binary with Embedded Frontend
FROM golang:1.27.5-alpine AS go-builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN rm -rf internal/embed/dist && mkdir -p internal/embed/dist internal/netdebug/helperbin/assets
COPY --from=web-builder /app/web/dist/ internal/embed/dist/
RUN gzip -9 -f internal/embed/dist/assets/*.js internal/embed/dist/assets/*.css \
 && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o internal/netdebug/helperbin/assets/webops-nethelper-linux-amd64 ./cmd/webops-nethelper \
 && gzip -9 -f internal/netdebug/helperbin/assets/webops-nethelper-linux-amd64 \
 && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o internal/netdebug/helperbin/assets/webops-nethelper-linux-arm64 ./cmd/webops-nethelper \
 && gzip -9 -f internal/netdebug/helperbin/assets/webops-nethelper-linux-arm64
RUN CGO_ENABLED=0 go build -trimpath -tags=nomsgpack -ldflags="-s -w" -o /webops ./cmd/webops

# Stage 3: Minimal Runtime Image
FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata
WORKDIR /app
COPY --from=go-builder /webops /usr/local/bin/webops
VOLUME ["/data"]
EXPOSE 8080
ENV WEBOPS_LISTEN=":8080"
ENV WEBOPS_DATA_DIR="/data"
ENTRYPOINT ["/usr/local/bin/webops"]
