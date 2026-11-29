FROM golang:1.27.4-trixie

WORKDIR /app

CMD ["go", "build", "-o", "lts-booking", "."]
