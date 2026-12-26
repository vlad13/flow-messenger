# Build stage
FROM golang:1.27.5-alpine AS builder

WORKDIR /app

# Copy Go module
COPY go.mod ./

# Download dependencies
RUN go mod download

# Copy source code
COPY . .

# Build application
RUN CGO_ENABLED=0 GOOS=linux go build \
    -ldflags="-s -w" \
    -o /app/server ./cmd/api

# Runtime stage
FROM alpine:3.22

WORKDIR /app

# Install CA certificates
RUN apk --no-cache add ca-certificates

# Copy compiled binary
COPY --from=builder /app/server .

EXPOSE 1302

CMD ["./server"]