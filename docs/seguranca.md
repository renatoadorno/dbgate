# Segurança e limites

O dbgate protege em camadas, e cada uma cobre o que a anterior deixa passar:

1. **Cofre do sistema.** A senha não entra por flag e não aparece em log, erro ou saída.
2. **Transporte.** TLS exigido em `staging` e `prod`, com validação de CA e hostname opcional.
3. **Sessão MySQL.** Toda sessão abre com `SET SESSION TRANSACTION READ ONLY` e `max_execution_time`. Se o timeout estoura, o cliente envia `KILL QUERY`.
4. **Query Guard.** Analisa o SQL pela AST antes de enviar ao servidor.
5. **Output Engine.** Limita o tamanho da resposta e mascara dados sensíveis antes de mostrar ou gravar em cache.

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
- **Ainda não existem:** o preflight com `EXPLAIN FORMAT=JSON`, a trilha de auditoria (`dbgate audit`), políticas diferentes por origem (CLI ou MCP) e por ambiente e a flag `dbgate mcp --readonly`. Eles estão previstos para a próxima fase. Hoje, toda conexão já é somente leitura.
