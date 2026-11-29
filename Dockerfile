FROM golang:1.25-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /out/vulnscout ./cmd/server

FROM build AS dev
CMD ["go", "test", "-race", "./..."]

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/vulnscout /usr/local/bin/vulnscout
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/vulnscout"]
