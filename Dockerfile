# syntax=docker/dockerfile:1
FROM golang:1.27-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=0.0.0+unknown
ARG COMMIT=unknown
ARG DATE=unknown
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false \
  -ldflags "-s -w -X github.com/davidgroves/portknockd/internal/version.Version=${VERSION} -X github.com/davidgroves/portknockd/internal/version.Commit=${COMMIT} -X github.com/davidgroves/portknockd/internal/version.Date=${DATE}" \
  -o /out/portknockd ./cmd/portknockd \
 && CGO_ENABLED=0 go build -trimpath -buildvcs=false \
  -ldflags "-s -w -X github.com/davidgroves/portknockd/internal/version.Version=${VERSION} -X github.com/davidgroves/portknockd/internal/version.Commit=${COMMIT} -X github.com/davidgroves/portknockd/internal/version.Date=${DATE}" \
  -o /out/portknock ./cmd/portknock

FROM gcr.io/distroless/static:nonroot
COPY --from=build /out/portknockd /usr/local/bin/portknockd
COPY --from=build /out/portknock /usr/local/bin/portknock
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/portknockd"]
