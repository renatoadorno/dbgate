# Segurança e limites

O dbgate protege em camadas, e cada uma cobre o que a anterior deixa passar:

1. **Cofre do sistema.** A senha não entra por flag e não aparece em log, erro ou saída.
2. **Transporte.** TLS exigido em `staging` e `prod`, com validação de CA e hostname opcional.
3. **Sessão MySQL.** Toda sessão do pool abre com `SET SESSION TRANSACTION READ ONLY`, `max_execution_time` e, onde a variável existe, `explain_format = TRADITIONAL`. Se o timeout estoura, o cliente envia `KILL QUERY`. A escrita abre uma transação `READ WRITE` só para ela, e `kill` e `optimize` rodam numa conexão própria, fora do pool.
4. **Perfil.** Escrita e manutenção só rodam onde o [perfil](#perfis) da conexão as libera.
5. **Query Guard.** Analisa o SQL pela AST antes de enviar ao servidor.
6. **Preflight.** Antes de um `SELECT` ou de uma escrita, pergunta ao MySQL quantas linhas o plano vai examinar e, em produção, recusa o que passa do teto.
7. **Output Engine.** Limita o tamanho da resposta e mascara dados sensíveis antes de mostrar ou gravar em cache.

Cada operação, executada ou recusada, fica registrada na [trilha de auditoria](#trilha-de-auditoria) local.

## Query Guard

Na leitura (`query`, tool `run_query`), aceita um único comando: `SELECT` (inclusive `WITH ... SELECT`), `SHOW`, `DESCRIBE`/`DESC` ou `EXPLAIN`. A escrita tem regras próprias, em [Escrita controlada](#escrita-controlada).

O que ele bloqueia, com o código do erro:

- mais de um comando na mesma chamada: `BLOCKED_MULTIPLE_STATEMENTS`;
- escrita e manutenção (`INSERT`, `UPDATE`, `DELETE`, `REPLACE`, `OPTIMIZE`): `BLOCKED_READONLY_MODE`;
- DDL, permissões, transações, SQL dinâmico (`PREPARE`/`EXECUTE`), `LOCK`, `FLUSH`, `LOAD`, `HANDLER` e similares: `BLOCKED_STATEMENT_TYPE`;
- `FOR UPDATE`, `FOR SHARE` e `LOCK IN SHARE MODE`: `BLOCKED_LOCKING_READ`;
- `SELECT ... INTO OUTFILE`, `DUMPFILE` ou variável: `BLOCKED_FILE_EXPORT`;
- `SLEEP`, `BENCHMARK`, `LOAD_FILE`, as funções de lock nomeado (`GET_LOCK` e afins) e `sys_exec`/`sys_eval`: `BLOCKED_DANGEROUS_FUNCTION`;
- comentário executável `/*! ... */` e hints que mudam a sessão (`SET_VAR`, `MAX_EXECUTION_TIME`): `BLOCKED_EXECUTABLE_COMMENT`;
- áreas de sistema: os schemas `mysql`, `performance_schema` e `sys`, as tabelas `PROCESSLIST`, `INNODB_TRX` e `INNODB_LOCKS` do `information_schema` e `SHOW PROCESSLIST`, inclusive dentro de subconsulta, view ou função qualificada (`sys.ps_thread_stack(...)`): `BLOCKED_SENSITIVE_SCHEMA`. Essas fontes trazem o SQL de outras sessões com os literais; processos, travas e consultas lentas saem mascarados por `processlist`, `locks` e `slow-queries`;
- tabela fora de `allow_tables`/`deny_tables`, inclusive dentro de subconsulta, CTE ou view: `BLOCKED_TABLE_ACCESS`;
- coluna protegida pela redação num lugar que esconde o nome dela, e `EXPLAIN` fora do formato tradicional: `BLOCKED_SENSITIVE_COLUMN` (veja [Colunas protegidas](#colunas-protegidas));
- consulta acima de 32 KB: `BLOCKED_QUERY_TOO_LARGE`.

**`LIMIT`.** Um `SELECT` sem `LIMIT`, ou com `LIMIT` acima do teto da conexão (500 por padrão), recebe o teto, e a resposta informa `limit_applied`. Com `auto_limit` desligado, a consulta é recusada com `BLOCKED_LIMIT_EXCEEDED`. Se pôr o `LIMIT` mudaria o sentido do SQL, a consulta é recusada com `BLOCKED_UNSAFE_REWRITE`.

### Colunas protegidas

São as colunas que casam com as [regras de redação](#redação) da conexão. A redação reconhece a coluna pelo nome no resultado ou pelo nome de origem que o MySQL informa, e o Query Guard recusa o SQL que trocaria esse nome:

- **Permitido:** a coluna sozinha na lista do `SELECT` principal, com ou sem alias (`SELECT api_token AS t` chega mascarada). Também em filtros (`WHERE`, `JOIN`, `GROUP BY`, `ORDER BY`, `HAVING`, janelas e subconsultas dentro deles), em `COUNT(...)` e em `IS [NOT] NULL`, que não devolvem o valor.
- **Recusado:** a coluna dentro de expressão (`CONCAT(api_token, '')`), em ramo de `UNION`, na lista de subconsulta, derived table ou CTE e em função de tabela (`JSON_TABLE`). A atribuição `@v := api_token` é recusada em qualquer lugar, porque guarda o valor na sessão.
- **`*`:** recusado onde as colunas mudam de nome: ramo de `UNION` (inclusive `TABLE t`), subconsulta na lista do `SELECT` e derived table ou CTE com lista de colunas (`AS t(a, b)`).
- **`EXPLAIN`:** só o formato tradicional. Quando uma tabela é lida por chave única, `FORMAT=JSON`, `FORMAT=TREE` e `ANALYZE` mostram na condição o valor da linha no lugar da coluna.

Sem regras de redação na conexão, essa checagem não se aplica.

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

Na escrita, o plano é lido dentro da transação, antes de a escrita rodar, porque o MySQL recusa `EXPLAIN UPDATE` em sessão `READ ONLY`. A recusa desfaz a transação sem gravar nada.

## Perfis

Cada conexão tem um perfil para a CLI (`profile`) e outro para o MCP (`mcp_profile`). Os dois nascem `readonly`:

- `readonly`: leitura e diagnóstico.
- `safe-write`: leitura mais `INSERT` e `UPDATE` pelo `mutate` (tool `run_mutation`). `DELETE` só com `allow_delete`.
- `maintenance`: leitura mais `kill` e `optimize` (tools `kill_process` e `optimize_table`). Não grava linha.

O perfil é exato: `safe-write` não roda `kill`, e `maintenance` não grava dados. A operação fora do perfil é recusada com `BLOCKED_PROFILE` antes de abrir conexão. `dbgate mcp --readonly` trata toda conexão como `readonly` na sessão e esconde as tools de escrita e manutenção.

Só um humano muda o perfil, pela CLI ([Conexões](conexoes.md#perfis-de-escrita-e-manutenção)). Numa conexão `prod`, ampliar a escrita (perfil de escrita ou manutenção, `DELETE` ou teto maior) exige `--allow-prod-write`; sem a flag, a edição é recusada com `PROD_WRITE_BLOCKED`.

## Escrita controlada

`mutate` (tool `run_mutation`) executa um único `INSERT`, `UPDATE` ou `DELETE` numa tabela só. O teto de linhas afetadas é da conexão: 50 por padrão (`--max-affected-rows`).

**O que o guard recusa:**

- `UPDATE` ou `DELETE` sem `WHERE`: `BLOCKED_MISSING_WHERE`;
- `WHERE` que vale para todas as linhas (`1 = 1`, `TRUE`, `id = id`, `x OR TRUE`): `BLOCKED_TAUTOLOGICAL_WHERE`;
- `DELETE` numa conexão sem `allow_delete`: `BLOCKED_DELETE_DISABLED`;
- mais de uma tabela (`JOIN`, `UPDATE a, b`, `DELETE ... USING`), `REPLACE`, `WITH` antes da mutação e formas que o MySQL não usa: `BLOCKED_MUTATION_SHAPE`. Para escolher linhas por outra tabela, use subquery no `WHERE`;
- `LIMIT` acima do teto ou que não é número literal, e `INSERT ... VALUES` com mais linhas que o teto: `BLOCKED_AFFECTED_ROWS`;
- tabela fora da política, inclusive nas subqueries e nas views lidas: `BLOCKED_TABLE_ACCESS`;
- coluna protegida pela redação copiada para outra coluna (`SET nome = api_token`, ou no `SELECT` de um `INSERT ... SELECT`): `BLOCKED_SENSITIVE_COLUMN`. Gravar um valor novo nela, ou na própria coluna (`SET email = LOWER(email)`), é aceito.

**O freio.** O MySQL só informa as linhas afetadas depois de executar. Para não deixar uma escrita errada varrer a tabela inteira, o guard acrescenta `LIMIT teto+1` ao `UPDATE` e ao `DELETE` sem `LIMIT`, e ao `SELECT` de um `INSERT ... SELECT`. O servidor para na linha seguinte ao teto, e a resposta avisa o freio aplicado. `INSERT ... SELECT ... ON DUPLICATE KEY UPDATE` precisa trazer o próprio `LIMIT`.

**Antes de executar, o catálogo confere a tabela alvo.** A escrita é recusada:

- fora do banco da conexão: `BLOCKED_TABLE_ACCESS`;
- em view ou em tabela que não é InnoDB, porque o `ROLLBACK` não desfaria: `BLOCKED_TABLE_ENGINE`;
- quando uma chave estrangeira mudaria linhas de outras tabelas em cascata (`DELETE` com `ON DELETE CASCADE`/`SET NULL`, ou chave referenciada alterada com `ON UPDATE`): `BLOCKED_MUTATION_SHAPE`. Essas linhas ficam fora da contagem do MySQL;
- quando a mutação chama uma função armazenada, que gravaria fora da contagem (`WHERE id = 7 AND purge() = 0`), ou lê uma view, que pode chamar uma: `BLOCKED_MUTATION_SHAPE`. Função com schema no nome (`app.purge()`) já é recusada pelo guard. Funções nativas (`LOWER`, `NOW`) seguem aceitas.

Trigger não é recusado, porque costuma gravar auditoria, mas sai em aviso: o que ele grava fica fora da contagem e do teto.

**A execução** roda numa transação própria. Se o MySQL contar mais linhas que o teto, a transação é desfeita com `ROLLBACK` e a resposta é `BLOCKED_AFFECTED_ROWS`. Com `--dry-run` (parâmetro `dry_run`), a escrita executa e sempre é desfeita: a resposta mostra quantas linhas mudariam. O tempo limite da conexão cobre o plano e a escrita, e o estouro desfaz tudo com `DATABASE_TIMEOUT`.

## Manutenção

**`kill <id>`** (tool `kill_process`) interrompe a consulta em curso (`KILL QUERY`), e a sessão continua. `--connection-kill` derruba a sessão inteira e desfaz a transação aberta dela; esse vale só pela CLI. Antes do `KILL`, o dbgate confere o processo na lista do servidor:

- id inexistente, ou que a conta não enxerga: `INVALID_INPUT`. Sem o privilégio `PROCESS`, só aparecem as sessões do próprio usuário;
- thread do servidor (agendador de eventos, replicação, `Daemon`): `BLOCKED_SYSTEM_PROCESS`.

A resposta mostra o processo como estava, com os literais do SQL trocados por `?`, e avisa quando a sessão estava ociosa.

**`optimize <tabela>`** (tool `optimize_table`) roda `OPTIMIZE TABLE` numa tabela permitida pela política. View é recusada. Em InnoDB, o servidor recria a tabela e roda `ANALYZE`: em tabela grande, leva tempo e precisa de espaço em disco do tamanho dela, e a resposta avisa. O tempo limite da conexão interrompe o comando.

## Trilha de auditoria

Cada operação da CLI e do MCP que consulta ou altera o banco grava uma linha em `$XDG_STATE_HOME/dbgate/audit/audit.jsonl`, inclusive as recusadas. Sem essa variável, a trilha fica no diretório de dados do sistema, como `~/Library/Application Support/dbgate/audit` no macOS. Não entram `conn`, `results`, `query --dry-run`, `list_connections` e `read_result_chunk`, que não consultam o banco.

Cada linha traz:

- horário em UTC, `request_id` e origem (`cli` ou `mcp`);
- conexão, ambiente, operação (o nome da tool) e tabelas citadas;
- desfecho, código do erro, linhas lidas (na escrita, afetadas) e duração;
- o SQL com os literais trocados por `?` e `sql_hash`, que agrupa consultas do mesmo formato;
- no `kill`, o id do processo (`process_id`).

Senha e valores de dados nunca entram. O desfecho é `allow` (executou), `deny` (recusa do perfil, do Query Guard, do preflight ou da regra de produção) ou `error` (banco, rede ou entrada inválida). A escrita com `--dry-run` aparece como `dry_run_mutation`.

O diretório tem permissão `0700`, e os arquivos, `0600`. Aos 10 MB, o arquivo vira `audit.jsonl.1`, que substitui a rotação anterior. Se a trilha não puder ser gravada, a operação segue e o motivo sai uma vez no stderr.

`dbgate audit` mostra as últimas operações ([CLI](cli.md#trilha-de-auditoria)).

## Redação

As regras olham o nome da coluna no resultado e o nome original por trás de um alias direto (`SELECT password AS p` continua mascarado). O Query Guard só deixa a coluna protegida chegar por esses dois caminhos ([Colunas protegidas](#colunas-protegidas)).

**Por nome de coluna** (glob, sem diferenciar maiúsculas):
- `*password*`, `*passwd*`, `*secret*`, `*token*`, `*api_key*`, `*private_key*` e `*cvv*` viram `[REDACTED]`;
- `*credit_card*` e `*cpf*` são mascarados, com só as bordas visíveis.

**Por conteúdo:**
- JWT e chave privada PEM viram `[REDACTED]`;
- número de cartão é mascarado.

A resposta lista as colunas afetadas em `redacted_columns`. As regras valem também para as amostras do `json-schema` e para o cache de resultados.

O SQL de outras sessões só chega por `processlist`, `locks` e `slow-queries`, com os literais trocados por `?` e sem comentários. A consulta do agente não lê essas fontes direto ([Query Guard](#query-guard)).

O texto de erro do MySQL só chega quando cita o SQL enviado, o catálogo ou a sessão: coluna ou tabela inexistente, sintaxe, privilégio, timeout. Nos demais erros, como o `XPATH syntax error` do `EXTRACTVALUE`, que repete valores da tabela, a mensagem traz só o número do erro e o SQLSTATE.

As regras e os limites de saída são os padrões acima. A CLI ainda não oferece flags para mudá-los; `dbgate conn show` mostra os valores em uso.

## Limites conhecidos

- **Filtro funciona como oráculo.** `WHERE api_token LIKE 'a%'` revela o valor aos poucos pela contagem de linhas, e o mesmo vale para `ORDER BY` e `COUNT`. Cada tentativa fica na trilha de auditoria. Para dados que o agente não pode ver de jeito nenhum, use `deny_tables` e um usuário MySQL sem acesso a eles (`GRANT SELECT (id, email) ON app.customers` limita por coluna).
- **View que calcula ou renomeia uma coluna protegida** (`CREATE VIEW v AS SELECT api_token AS t ...`) entrega o valor com o nome da view, sem máscara. O guard não lê a definição da view.
- **Campo extraído de JSON não é reconhecido.** A chave `token` de um documento é mascarada quando o documento volta inteiro, mas `JSON_EXTRACT(payload, '$.token')` devolve o valor sem máscara.
- **Erro de privilégio traz `'usuario'@'ip'` da conexão** (`SELECT command denied to user ...`).
- **`processlist` e `slow-queries` podem mostrar o nome de tabelas negadas** dentro do SQL de outras sessões. Os literais saem mascarados.
- **Resultado vazio sai sem a lista de colunas.**
- **MySQL 5.7 tem fallbacks no código, mas não foi testado contra um servidor real.**
- **A trilha é um registro local, não uma prova.** Quem tem acesso ao usuário do sistema pode editá-la ou apagá-la.
- **No Windows, trilha e cache não ganham permissão própria.** Os modos `0700` e `0600` só existem no macOS e no Linux; no Windows, os arquivos herdam as permissões da pasta do perfil do usuário.
- **A contagem de linhas é a do MySQL.** No `UPDATE`, conta as linhas casadas pelo `WHERE`, mesmo as que já tinham o valor. No `INSERT ... ON DUPLICATE KEY UPDATE`, conta 2 por linha atualizada.
- **O freio limita, não impede o trabalho.** Até o teto, as linhas são escritas e travadas antes do `ROLLBACK`, e o plano ainda pode varrer muitas linhas para achá-las. Em `prod`, o preflight recusa o plano caro antes da escrita.
- **O `--dry-run` executa de verdade.** Trava as linhas até o `ROLLBACK`, dispara os triggers e consome valores de `AUTO_INCREMENT`.
- **Trigger fica fora do teto.** O aviso só aparece quando o usuário MySQL tem o privilégio `TRIGGER` na tabela; sem ele, o `information_schema` não mostra o trigger.
- **A recusa de cascata depende do que o usuário enxerga.** O `information_schema` só mostra a chave estrangeira de uma tabela filha em que o usuário tem algum privilégio, mas a cascata roda sem exigir privilégio nela. Uma conta com escrita só por tabela, sem `SELECT` no banco, apaga em cascata linhas de tabelas que não vê. Dê `SELECT` no banco inteiro à conta de escrita ([Conexões](conexoes.md#usuário-mysql-recomendado)); filha em outro banco continua fora da conferência se a conta não tiver privilégio lá.
- **Uma função nativa homônima de função armazenada também é recusada.** Se o banco tem uma função armazenada `lower`, a mutação com `LOWER(...)` é recusada, mesmo que o MySQL chame a nativa.
- **O `kill` confere o processo e depois o interrompe.** Nesse intervalo, a consulta pode terminar e a sessão começar outra, que é a interrompida.
