FROM golang:1.23.4-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -o /simulator ./cmd/simulator

FROM alpine:3.22
COPY --from=build /simulator /usr/local/bin/simulator
RUN mkdir -p /var/lib/simulator && chown 65532:65532 /var/lib/simulator
USER 65532:65532
ENTRYPOINT ["simulator"]
