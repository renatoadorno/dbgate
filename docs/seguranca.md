# Segurança e limites

O dbgate protege em camadas, e cada uma cobre o que a anterior deixa passar:

1. **Cofre do sistema.** A senha não entra por flag e não aparece em log, erro ou saída.
2. **Transporte.** TLS exigido em `staging` e `prod`, com validação de CA e hostname opcional.
3. **Sessão MySQL.** Toda sessão abre com `SET SESSION TRANSACTION READ ONLY` e `max_execution_time`. Se o timeout estoura, o cliente envia `KILL QUERY`.
4. **Query Guard.** Analisa o SQL pela AST antes de enviar ao servidor.
5. **Preflight.** Antes de um `SELECT`, pergunta ao MySQL quantas linhas o plano vai examinar e, em produção, recusa o que passa do teto.
6. **Output Engine.** Limita o tamanho da resposta e mascara dados sensíveis antes de mostrar ou gravar em cache.

Cada operação, executada ou recusada, fica registrada na [trilha de auditoria](#trilha-de-auditoria) local.

## Query Guard

Aceita um único comando de leitura: `SELECT` (inclusive `WITH ... SELECT`), `SHOW`, `DESCRIBE`/`DESC` ou `EXPLAIN`.

O que ele bloqueia, com o código do erro:

- mais de um comando na mesma chamada: `BLOCKED_MULTIPLE_STATEMENTS`;
- escrita e manutenção (`INSERT`, `UPDATE`, `DELETE`, `REPLACE`, `OPTIMIZE`): `BLOCKED_READONLY_MODE`;
- DDL, permissões, transações, SQL dinâmico (`PREPARE`/`EXECUTE`), `LOCK`, `FLUSH`, `LOAD`, `HANDLER` e similares: `BLOCKED_STATEMENT_TYPE`;
- `FOR UPDATE`, `FOR SHARE` e `LOCK IN SHARE MODE`: `BLOCKED_LOCKING_READ`;
- `SELECT ... INTO OUTFILE`, `DUMPFILE` ou variável: `BLOCKED_FILE_EXPORT`;
- `SLEEP`, `BENCHMARK`, `LOAD_FILE`, as funções de lock nomeado (`GET_LOCK` e afins) e `sys_exec`/`sys_eval`: `BLOCKED_DANGEROUS_FUNCTION`;
- comentário executável `/*! ... */` e hints que mudam a sessão (`SET_VAR`, `MAX_EXECUTION_TIME`): `BLOCKED_EXECUTABLE_COMMENT`;
- o schema `mysql`: `BLOCKED_SENSITIVE_SCHEMA`;
- tabela fora de `allow_tables`/`deny_tables`, inclusive dentro de subconsulta, CTE ou view: `BLOCKED_TABLE_ACCESS`;
- consulta acima de 32 KB: `BLOCKED_QUERY_TOO_LARGE`.

**`LIMIT`.** Um `SELECT` sem `LIMIT`, ou com `LIMIT` acima do teto da conexão (500 por padrão), recebe o teto, e a resposta informa `limit_applied`. Com `auto_limit` desligado, a consulta é recusada com `BLOCKED_LIMIT_EXCEEDED`. Se pôr o `LIMIT` mudaria o sentido do SQL, a consulta é recusada com `BLOCKED_UNSAFE_REWRITE`.

## Preflight

Antes de cada `SELECT` (`query`, `count` exato e as amostras do `json-schema`), o dbgate roda `EXPLAIN FORMAT=JSON` e soma as linhas que o plano estima examinar:

- numa junção por índice, a tabela de dentro conta uma vez por linha da anterior; com buffer de junção (hash join), conta uma vez só;
- uma subconsulta dependente conta uma vez por linha examinada da consulta de fora;
- o `LIMIT` reduz a estimativa só quando o MySQL entrega linhas sem ler tudo antes. Ordenação sem índice, agrupamento, `DISTINCT`, função de janela, `UNION` e derived table leem tudo.

Também alerta full table scan acima de 10 mil linhas e junção sem condição (produto cartesiano).

O modo é da conexão (`--preflight`). O padrão `auto` segue o ambiente:

- `dev`: desligado;
- `staging`: só alerta, em `warnings`;
- `prod`: recusa acima do teto, com `BLOCKED_EXPENSIVE_QUERY`. A mensagem traz as tabelas mais caras.

`block` e `warn` valem em qualquer ambiente, e `off` desliga. O teto padrão é de 100 mil linhas examinadas (`--max-examined-rows`). Conexões cadastradas antes do preflight ficam em `auto`.

A estimativa é do otimizador e erra para os dois lados. Se uma consulta legítima for recusada, filtre por coluna indexada, use números prontos (`count --estimate`, `summary`) ou ajuste o teto da conexão.

Sem um plano legível, `block` recusa com `PREFLIGHT_FAILED` e `warn` executa com um aviso. O caso comum é view sem o privilégio `SHOW VIEW`.

## Trilha de auditoria

Cada operação de leitura da CLI e do MCP grava uma linha em `$XDG_STATE_HOME/dbgate/audit/audit.jsonl`, inclusive as recusadas. Sem essa variável, a trilha fica no diretório de dados do sistema, como `~/Library/Application Support/dbgate/audit` no macOS. Não entram `conn`, `results`, `query --dry-run`, `list_connections` e `read_result_chunk`, que não consultam o banco.

Cada linha traz:

- horário em UTC, `request_id` e origem (`cli` ou `mcp`);
- conexão, ambiente, operação (o nome da tool) e tabelas citadas;
- desfecho, código do erro, linhas lidas e duração;
- o SQL com os literais trocados por `?` e `sql_hash`, que agrupa consultas do mesmo formato.

Senha e valores de dados nunca entram. O desfecho é `allow` (executou), `deny` (recusa do Query Guard, do preflight ou da regra de produção) ou `error` (banco, rede ou entrada inválida).

O diretório tem permissão `0700`, e os arquivos, `0600`. Aos 10 MB, o arquivo vira `audit.jsonl.1`, que substitui a rotação anterior. Se a trilha não puder ser gravada, a operação segue e o motivo sai uma vez no stderr.

`dbgate audit` mostra as últimas operações ([CLI](cli.md#trilha-de-auditoria)).

## Redação

As regras olham o nome da coluna no resultado e o nome original por trás de um alias direto (`SELECT password AS p` continua mascarado).

**Por nome de coluna** (glob, sem diferenciar maiúsculas):
- `*password*`, `*passwd*`, `*secret*`, `*token*`, `*api_key*`, `*private_key*` e `*cvv*` viram `[REDACTED]`;
- `*credit_card*` e `*cpf*` são mascarados, com só as bordas visíveis.

**Por conteúdo:**
- JWT e chave privada PEM viram `[REDACTED]`;
- número de cartão é mascarado.

A resposta lista as colunas afetadas em `redacted_columns`. As regras valem também para as amostras do `json-schema` e para o cache de resultados.

O SQL de outras sessões (`processlist`, `locks`, `slow-queries`) sai com os literais trocados por `?` e sem comentários.

As regras e os limites de saída são os padrões acima. A CLI ainda não oferece flags para mudá-los; `dbgate conn show` mostra os valores em uso.

## Limites conhecidos

- **A redação protege contra exposição acidental, não contra um agente hostil.** Uma coluna dentro de uma expressão (`CONCAT(password, '')`), de uma derived table, de um `UNION` ou de uma CTE chega sem o nome de origem e só cai nas regras por conteúdo. Para dados que o agente não pode ver, use `deny_tables` e um usuário MySQL sem acesso a eles (`GRANT SELECT (id, email) ON app.customers` limita por coluna).
- **Mensagens de erro do MySQL não passam pela redação.** Funções como `EXTRACTVALUE` e `UPDATEXML` podem pôr um valor da tabela dentro do erro. O erro também pode trazer `'usuario'@'ip'` da conexão.
- **`processlist` e `slow-queries` podem mostrar o nome de tabelas negadas** dentro do SQL de outras sessões. Os literais saem mascarados.
- **Resultado vazio sai sem a lista de colunas.**
- **MySQL 5.7 tem fallbacks no código, mas não foi testado contra um servidor real.**
- **A trilha é um registro local, não uma prova.** Quem tem acesso ao usuário do sistema pode editá-la ou apagá-la.
- **Ainda não existe a flag `dbgate mcp --readonly`.** Hoje, toda conexão já é somente leitura.
