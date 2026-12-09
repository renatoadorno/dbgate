# CLI

Todo comando que consulta o banco aceita `-c`; os de leitura aceitam também `-f`:

- `-c, --connection <apelido>`: escolhe a conexão. Omitida, vale a conexão padrão.
- `-f, --format <formato>`: escolhe o formato da saída, descrito em [Formatos](#formatos).

A opção global `--json` pede saída estruturada, inclusive nos erros. `dbgate <comando> --help` mostra todas as opções de cada comando.

## Comandos

**Consulta**
- `query <sql>`: executa uma consulta de leitura. `--limit <n>` baixa o teto de linhas. `--dry-run` só valida no Query Guard, sem executar.
- `explain <sql>`: mostra o plano da consulta que o dbgate de fato enviaria e alerta full table scan e junção sem índice. Passe só o `SELECT`, sem `EXPLAIN` na frente.
- `results read <result_id>`: lê outra página de um resultado grande. Aceita `--offset <n>`, `--limit <n>` e `--columns a,b`.
- `results clean`: apaga todos os resultados do cache.

**Inspeção**
- `tables`: lista tabelas e views. `--filter 'order*'` aceita glob ou trecho do nome. `--details` acrescenta engine, linhas estimadas, tamanho e comentário. `--verbose` mostra todos os campos úteis.
- `schema <tabela>...`: colunas de até 20 tabelas. `--verbose` traz todos os campos de `information_schema.COLUMNS`.
- `indexes <tabela>`: índices com as colunas na ordem, unicidade, tipo e cardinalidade.
- `relations <tabela>`: chaves estrangeiras que saem da tabela e que apontam para ela.

**Dados**
- `summary`: total de tabelas e views, tamanho de dados e índices e linhas estimadas.
- `count <tabela>`: `COUNT(*)` exato. `--estimate` usa as estatísticas do InnoDB e não varre a tabela.
- `json-schema <tabela>`: JSON Schema (draft 2020-12) das linhas, com amostras mascaradas. `--samples <n>` muda a quantidade (padrão 3; 0 desliga).

**Monitoramento**
- `processlist`: processos do servidor, do mais antigo ao mais novo, com os literais do SQL trocados por `?`. `--all` inclui as conexões ociosas.
- `locks`: transações esperando por trava, a tabela e quem bloqueia.
- `slow-queries`: formatos de consulta com a maior latência média. `--limit <n>` muda a quantidade (padrão 10).

**Manutenção**
- `fragmented`: tabelas com espaço livre reaproveitável.
- `unused-indexes`: índices sem nenhuma leitura desde o último restart do servidor.
- `redundant-indexes`: índices cobertos por outro índice.
- `kill <id>`: interrompe a consulta de um processo do `processlist` (`KILL QUERY`). `--connection-kill` derruba a sessão inteira. Perfil `maintenance`.
- `optimize <tabela>`: roda `OPTIMIZE TABLE` para recuperar o espaço que `fragmented` aponta. Perfil `maintenance`.

**Escrita**
- `mutate <sql>`: executa um `INSERT`, `UPDATE` ou `DELETE` numa tabela só, com teto de linhas afetadas. `--dry-run` executa e desfaz, mostrando quantas linhas mudariam. Perfil `safe-write`.

Escrita e manutenção só rodam onde o perfil da conexão as libera ([Conexões](conexoes.md#perfis-de-escrita-e-manutenção)). As regras estão em [Segurança](seguranca.md#escrita-controlada).

```sh
dbgate mutate -c local-dev --dry-run "UPDATE pedidos SET status = 'pago' WHERE id = 42"
dbgate mutate -c local-dev "UPDATE pedidos SET status = 'pago' WHERE id = 42"
```

**Auditoria**
- `audit`: últimas operações da trilha local, descrita em [Trilha de auditoria](#trilha-de-auditoria).

Os números de tamanho e linhas estimadas (`summary`, `tables --details`, `count --estimate`, `fragmented`) vêm do cache de estatísticas do MySQL 8.0 e podem estar até 24 h atrasados. `ANALYZE TABLE` atualiza esse cache.

## Formatos

- `table`: tabela legível. É o padrão no terminal.
- `compact`: colunas uma vez e linhas como arrays, o formato que gasta menos tokens. É o padrão em pipe.
- `json`: envelope indentado. É o padrão com `--json`.
- `jsonl`, `csv` e `tsv`: para scripts e exportação.

`--format` vence as outras regras. Nos formatos sem metadados (`table`, `csv`, `tsv` e `jsonl`), os avisos saem no stderr, prefixados por `!`, e o stdout fica limpo para o pipe. Quando o resultado é truncado, um desses avisos traz o comando pronto para ler a próxima página. `NO_COLOR` desliga as cores.

## Resultados grandes

Por padrão, uma resposta traz até 25 linhas e 16 KB, e cada célula de texto é cortada em 500 caracteres.

Quando o resultado passa disso, a resposta traz `truncated: true`, `next_offset` e um `result_id`. O resultado completo, já mascarado, fica no cache por 30 minutos.

```sh
dbgate query "SELECT id, total FROM orders" --format compact
dbgate results read 3f6c...e1 --offset 25 --limit 25 --columns id,total
```

O cache fica em `$XDG_CACHE_HOME/dbgate/results`. Sem essa variável, usa o diretório de cache do sistema, como `~/Library/Caches/dbgate/results` no macOS. O diretório tem permissão `0700` e teto de 128 MB. O dbgate apaga os resultados vencidos a cada execução.

## Envelope de resposta

Os formatos `compact` e `json` trazem:

- `connection`, `columns` (`name` e `type`), `rows`;
- `total_rows`, `returned_rows`, `truncated`, `next_offset` e `result_id`;
- `truncated_cells`: quantas células foram cortadas;
- `execution_ms`;
- `limit_applied`: o `LIMIT` que o Query Guard injetou ou reduziu;
- `redacted_columns`: colunas mascaradas, a ação e o motivo;
- `warnings`.

Os campos opcionais sem valor ficam de fora.

## Trilha de auditoria

`dbgate audit` lê a trilha local sem abrir o cofre nem o banco. Ela junta as operações da CLI e do servidor MCP.

- `-n, --tail <n>`: quantas operações mostrar, das mais recentes (padrão 20).
- `-c, --connection <apelido>`: só as operações dessa conexão. Aqui, `-c` filtra e não escolhe conexão.
- No terminal sai uma tabela resumida. Em pipe, sai JSONL com todos os campos, um registro por linha.

```sh
dbgate audit
dbgate audit -c prod-ro -n 200 | jq 'select(.decision == "deny")'
```

Os campos e onde a trilha fica estão em [Segurança](seguranca.md#trilha-de-auditoria).

## Erros

O código de saída é `0` no sucesso e `1` em qualquer erro. O erro sai no stderr:

- **Saída humana:** linhas `Erro:` e `Dica:`.
- **Com `--json`:** `{"error": true, "code": "...", "message": "...", "hint": "..."}`.

Os códigos mais comuns:

- `BLOCKED_READONLY_MODE`, `BLOCKED_STATEMENT_TYPE`: o comando não é de leitura. Escrita vai por `mutate`.
- `BLOCKED_PROFILE`: o perfil da conexão não libera a operação, ou o servidor MCP roda com `--readonly`.
- `BLOCKED_MISSING_WHERE`, `BLOCKED_TAUTOLOGICAL_WHERE`: `UPDATE` ou `DELETE` sem filtro, ou com filtro que vale para todas as linhas.
- `BLOCKED_DELETE_DISABLED`: `DELETE` numa conexão sem `--allow-delete`.
- `BLOCKED_AFFECTED_ROWS`: a escrita passa do teto de linhas afetadas. Se já tinha executado, foi desfeita.
- `BLOCKED_MUTATION_SHAPE`: escrita em mais de uma tabela, `REPLACE`, `WITH`, chave estrangeira em cascata, função armazenada ou leitura de view.
- `BLOCKED_TABLE_ENGINE`: escrita em view ou em tabela que não é InnoDB.
- `BLOCKED_SYSTEM_PROCESS`: `kill` numa thread do próprio servidor.
- `PROD_WRITE_BLOCKED`: `conn edit` que amplia a escrita numa conexão `prod` sem `--allow-prod-write`.
- `BLOCKED_TABLE_ACCESS`: tabela fora da política da conexão.
- `BLOCKED_SENSITIVE_SCHEMA`: área de sistema (`mysql`, `performance_schema`, `sys` ou o processlist). Para processos, travas e consultas lentas, use `processlist`, `locks` e `slow-queries`.
- `BLOCKED_SENSITIVE_COLUMN`: coluna protegida pela redação fora da lista do `SELECT` principal, ou `EXPLAIN` com `FORMAT`/`ANALYZE`; veja [Colunas protegidas](seguranca.md#colunas-protegidas).
- `BLOCKED_LIMIT_EXCEEDED`: `LIMIT` ausente ou acima do teto com `auto_limit` desligado.
- `BLOCKED_EXPENSIVE_QUERY`: o preflight estimou mais linhas examinadas que o teto da conexão.
- `PREFLIGHT_FAILED`: o preflight em modo `block` não conseguiu ler o plano, como numa view sem `SHOW VIEW`.
- `NO_DEFAULT_CONNECTION`, `CONNECTION_NOT_FOUND`: passe `-c` com um apelido de `conn list`.
- `TABLE_NOT_FOUND`: a tabela não existe no banco da conexão.
- `RESULT_NOT_FOUND`: o `result_id` expirou ou não existe.
- `SOURCE_UNAVAILABLE`: nenhuma fonte de monitoramento respondeu; confira os privilégios em [Conexões](conexoes.md#usuário-mysql-recomendado).
- `DATABASE_TIMEOUT`: a consulta passou do timeout da conexão.
- `DATABASE_QUERY_ERROR`: o MySQL recusou a consulta. Se o texto do servidor pode repetir valores da tabela, sai só o número do erro e o SQLSTATE.

A lista completa está em `src/core/error.rs`.
