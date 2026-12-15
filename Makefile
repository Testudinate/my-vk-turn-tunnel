# Короткие имена для команд из README. Ничего, кроме них, здесь нет.
# `make help` — список целей.

GO       ?= go
BIN      := bin
VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS  := -s -w -X github.com/Testudinate/my-vk-turn-tunnel/server/internal/relay.Version=$(VERSION)
SH_FILES := scripts/docker_smoke.sh scripts/bootstrap_vps.sh

.DEFAULT_GOAL := help
.PHONY: help build test vet fmt lint check docker smoke up down logs clean

help: ## список целей
	@awk -F':.*## ' '/^[a-z-]+:.*## /{printf "  make %-7s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

build: ## собрать vkturn-server, mkconfig и loopcheck в bin/
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN)/vkturn-server ./server/cmd/vkturn-server
	$(GO) build -trimpath -o $(BIN)/mkconfig ./tools/mkconfig
	$(GO) build -trimpath -o $(BIN)/loopcheck ./tools/loopcheck

test: ## go test -race по всему модулю
	$(GO) test -race -count=1 ./...

vet: ## go vet
	$(GO) vet ./...

fmt: ## проверить gofmt (ничего не переписывает)
	@out="$$(gofmt -l core server tools)"; \
	if [ -n "$$out" ]; then echo "gofmt: неотформатированы:"; echo "$$out"; exit 1; fi

lint: fmt vet ## gofmt + vet + shellcheck (если установлен)
	@if command -v shellcheck >/dev/null 2>&1; then \
	  shellcheck -x -S warning $(SH_FILES) && echo "shellcheck: ok"; \
	else echo "shellcheck не установлен — скрипты не проверены"; fi

check: lint test ## всё, что гонять перед коммитом (без Docker)

docker: ## собрать образ сервера
	docker compose build

smoke: ## смоук-тест образа (отдельный compose-проект, порты 56090/56091)
	bash scripts/docker_smoke.sh

up: ## поднять сервер (боевой compose; нужен .env)
	docker compose up -d --build

down: ## остановить сервер
	docker compose down

logs: ## журнал сервера
	docker compose logs -f --tail=100 vkturn-server

clean: ## удалить bin/
	rm -rf $(BIN)
