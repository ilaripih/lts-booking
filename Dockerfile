FROM node:26-alpine AS frontend-builder

WORKDIR /app

COPY app/package.json app/package-lock.json ./
RUN npm ci

COPY app/ ./
RUN npx vite build --base=/app/

FROM golang:1.27.5-trixie AS backend-builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY *.go ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -buildvcs=false -o /out/lts-booking .

FROM debian:trixie-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates tzdata \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --home /srv/lts-booking --shell /usr/sbin/nologin lts

WORKDIR /srv/lts-booking

COPY --from=backend-builder /out/lts-booking /usr/local/bin/lts-booking
COPY --from=frontend-builder /app/dist /srv/lts-booking/app

ENV LTS_BOOKING_APP_DIR=/srv/lts-booking/app
ENV LTS_BOOKING_PORT=8080
ENV TZ=Europe/Helsinki

USER lts

EXPOSE 8080

CMD ["/usr/local/bin/lts-booking"]
