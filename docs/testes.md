# Testes

## Sem banco

```sh
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

Cobrem o Query Guard, o Output Engine, o cofre (em memória), a CLI e o servidor MCP.

## Contra MySQL real

As suítes `tools_live`, `write_live`, `admin_live`, `mcp_server` e `mysql_live` têm testes marcados com `#[ignore]` que precisam de um MySQL 8.0 com `tests/fixtures/live_seed.sql` aplicado. O `compose.yaml` da raiz sobe esse banco, e o script cuida de tudo:

```sh
scripts/live-tests.sh
```

O script sobe o container, espera o MySQL aceitar conexão TCP, exporta as variáveis `DBGATE_LIVE_*` e roda as suítes com `--ignored`. A suíte roda de novo sem `--fresh`. Se uma execução com o código quebrado gravar onde não devia, `--fresh` restaura o seed.

- `--fresh` apaga o banco antes, para o seed ser aplicado de novo.
- `--down` só derruba o container e apaga o banco.
- Argumentos a mais vão para o `cargo test`, como o nome de um teste: `scripts/live-tests.sh explain_shows_only_the_traditional_plan`.
- A porta padrão é `33306`, só no loopback. `DBGATE_LIVE_PORT=43306 scripts/live-tests.sh` troca a porta.

Requer Docker com Compose. Na primeira execução o Docker baixa a imagem `mysql:8.0`, e o script baixa o [shkit](https://github.com/renatoadorno/shkit), a lib de bash que ele usa.

O seed cria os bancos `app` (leitura) e `app_write` (escrita e manutenção) e três usuários:

- `ro`: só `SELECT` em `app`. É o usuário da maioria dos testes.
- `ops`: `SELECT`, `SHOW VIEW`, `PROCESS` e leitura de `performance_schema` e `sys`, para os testes de monitoramento.
- `rw`: `SELECT` e `UPDATE` em `app`, para segurar uma trava nos testes de espera por lock; `SELECT`, `INSERT`, `UPDATE` e `DELETE` em `app_write`, `TRIGGER` numa tabela e `EXECUTE` numa função que grava fora da tabela alvo, para os testes de escrita, `kill` e `optimize`.

Mudanças no seed só valem com `--fresh`.

Para rodar sem o script, suba o banco com `docker compose up --detach --wait` e exporte:

```sh
export DBGATE_LIVE_HOST=127.0.0.1 DBGATE_LIVE_PORT=33306 DBGATE_LIVE_DATABASE=app
export DBGATE_LIVE_USER=ro DBGATE_LIVE_PASSWORD=ro-live-pass
export DBGATE_LIVE_OPS_USER=ops DBGATE_LIVE_OPS_PASSWORD=ops-live-pass
export DBGATE_LIVE_RW_USER=rw DBGATE_LIVE_RW_PASSWORD=rw-live-pass
cargo test --test tools_live --test write_live --test admin_live --test mcp_server --test mysql_live -- --ignored
```

## CI

O GitHub Actions (`.github/workflows/ci.yml`) roda a cada push na `main` e em cada pull request:

- `cargo fmt --check` e `cargo clippy --all-targets -- -D warnings`;
- `cargo test` no Linux, no macOS e no Windows;
- build em release com a `rust-version` do `Cargo.toml`, porque o rustc antigo já falhou só em release;
- `scripts/live-tests.sh`, com o MySQL em container.
