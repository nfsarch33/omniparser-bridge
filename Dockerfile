FROM golang:1.24-alpine AS builder
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-w -s" -o /out/omniparser-bridge ./cmd/omniparser-bridge

FROM gcr.io/distroless/static:nonroot
COPY --from=builder /out/omniparser-bridge /omniparser-bridge
USER nonroot:nonroot
EXPOSE 8090
ENTRYPOINT ["/omniparser-bridge"]
