# dbgate — Planejamento Inicial

Ferramenta open source em **Rust**, entregue como **binário único** (`CLI` + servidor `MCP`), para conectar humanos e agentes de IA a bancos de dados MySQL com segurança na conexão, validação inteligente de consultas, controle de output voltado para contexto de agentes e armazenamento de conexões no cofre do sistema operacional.

## 1. Princípios e objetivos

- **Binário único**: o mesmo executável opera como CLI direta/interativa (`dbgate <comando>`) e como servidor MCP (`dbgate mcp`).
- **Open source e agnóstico**: zero acoplamento a schemas, domínios ou nomes de empresas; zero telemetria; apenas dependências open source; licenciado sob **MIT OR Apache-2.0** (padrão do ecossistema Rust).
- **Convenção de idioma**: código, identificadores, comandos CLI, flags, nomes de tools MCP e campos JSON em **inglês**; documentação, comentários de código, descrições da CLI/MCP e mensagens ao usuário/agente em **pt-BR**.
- **Seguro por padrão (default deny)**: novas conexões nascem em modo somente leitura (`readonly`); a v1 foca exclusivamente em operações `readonly` e diagnóstico, com `safe-write` entregue na sequência.
- **Conexão direta (sem túnel SSH)**: foco em conexões diretas com TLS; túnel SSH está fora de escopo.
- **Segurança em camadas**: proteção na camada de transporte (TLS), na sessão do banco (`READ ONLY`, timeouts), na análise sintática da consulta (AST SQL real) e na resposta devolvida ao agente (mascaramento e orçamento de contexto).
- **Zero credenciais em arquivos**: conexões e credenciais ficam guardadas no cofre nativo do sistema operacional, nunca em `.env` ou YAML em disco.
- **Eficiência para agentes**: respostas enxutas, estruturadas, previsíveis e controladas em tamanho para não estourar a janela de contexto de LLMs.
- **Pronto para evoluir**: escopo inicial 100% focado em MySQL (5.7 e 8.0+), mas estruturado atrás de traits para permitir outros drivers no futuro (MariaDB, PostgreSQL, SQLite) sem refatoração estrutural.

## 2. Paridade com `gw-mcp` e melhorias sobre o legado

Abaixo está tudo o que foi levantado em `gw-mcp`, o que migra para o `dbgate`, o que fica de fora e as falhas encontradas que o `dbgate` resolve por design.

### Módulos genéricos que migram para o `dbgate`

- **Database (execução e conexões)**
  - Execução de consultas de leitura (`runQuery` -> `query` na CLI / `run_query` no MCP).
  - Execução de mutações controladas (`runMutationQuery` -> `mutate` ou `query --write` na CLI / `run_mutation` no MCP, disponível apenas em conexões que autorizam escrita).
  - Encerramento de processos/queries (`killProcess` -> `kill` na CLI / `kill_process` no MCP, protegido por perfil e restrito por padrão a `KILL QUERY`).
  - Listagem de conexões disponíveis (`listConnections` -> `conn list` na CLI / `list_connections` no MCP, expondo apenas metadados seguros).
- **Inspection (inspeção de schema)**
  - Listagem de nomes de tabelas (`listTableNames` -> `tables` / `list_tables`), com suporte novo a filtro por padrão (`--filter`) para bancos com centenas de tabelas.
  - Detalhes das tabelas (`listTableDetails` -> `tables --details` / `list_table_details`).
  - Schema de uma tabela (`getTableSchema` -> `schema <table>` / `get_table_schema`).
  - Schema de múltiplas tabelas em lote (`getTablesSchema` -> `schema <t1> <t2>...` / `get_tables_schema`).
  - Expansões naturais úteis para agentes: consulta de índices (`get_table_indexes`), chaves estrangeiras (`get_table_relations`) e plano de execução (`explain_query`).
- **Monitoring (monitoramento em tempo real)**
  - Lista de processos ativos (`showProcessList` -> `processlist` / `show_process_list`), com fallback para `SHOW FULL PROCESSLIST` quando `performance_schema` estiver indisponível.
  - Espera por locks (`getLockWaits` -> `locks` / `get_lock_waits`), tratando compatibilidade entre MySQL 8.0 (`performance_schema.data_lock_waits`) e MySQL 5.7 (`information_schema.innodb_lock_waits`).
  - Queries mais lentas (`getSlowestQueries` -> `slow-queries` / `get_slowest_queries` via `sys.statement_analysis`, com mensagem clara caso o schema `sys` não esteja habilitado).
- **Maintenance (manutenção e saúde do banco)**
  - Otimização de tabela (`optimizeTable` -> `optimize <table>` / `optimize_table`), exigindo perfil de manutenção explícito.
  - Tabelas fragmentadas (`findFragmentedTables` -> `fragmented` / `find_fragmented_tables`).
  - Índices não utilizados (`findUnusedIndexes` -> `unused-indexes` / `find_unused_indexes`).
  - Índices redundantes (`findRedundantIndexes` -> `redundant-indexes` / `find_redundant_indexes`).
- **Data (resumo, contagem e schema JSON)**
  - Resumo do banco (`getDatabaseSummary` -> `summary` / `get_database_summary`): quantidade de tabelas e tamanho total em MB.
  - Contagem de registros (`countTableRecords` -> `count <table>` / `count_table_records`), adicionando modo estimado rápido (`--estimate` via `information_schema.tables.TABLE_ROWS`) para evitar travar tabelas enormes.
  - Geração de JSON Schema + amostra (`generateTableJsonSchema` -> `json-schema <table>` / `generate_table_json_schema`), corrigindo o mapeamento de `tinyint(1)` usando `COLUMN_TYPE` em vez de `DATA_TYPE` e passando a amostra pelo motor de mascaramento de dados sensíveis.

### O que fica de fora

- Módulo de domínio específico (`clientes`), tipos gerados de schema privado (`db.d.ts`, `domain.ts`), nomes de ambientes proprietários (`gwProd`, `gwHomolog`, `alibe`) e scripts legados (`bk/`).
- Pilha dupla de acesso a dados (Knex + Kysely) — o `dbgate` usa uma única camada de driver limpa.

### Problemas do `gw-mcp` corrigidos por design no `dbgate`

- **Regra de `WHERE` apenas no prompt**: no `gw-mcp`, `runMutationQuery` apenas pedia `WHERE` na descrição da tool, sem validar no código. No `dbgate`, a validação ocorre no parser AST SQL antes de qualquer envio ao MySQL.
- **Interpolação crua de identificadores e IDs**: `OPTIMIZE TABLE`, `SELECT COUNT(*)` e `KILL` concatenavam strings diretamente. No `dbgate`, todo identificador é validado contra o schema e escapado com segurança, e IDs são tipados (`u64`) e validados.
- **Conexão padrão apontando para produção**: `gwProd` como fallback silencioso fazia comandos sem `-c` baterem em produção. No `dbgate`, conexões marcadas como `prod` nunca são usadas por fallback silencioso (exigem nome explícito).
- **Detecção simplista de query na CLI**: `startsWith('SELECT')` quebrava com `WITH`, comentários SQL, `SHOW`, `EXPLAIN` e permitia multi-statements. No `dbgate`, tudo passa pelo parser AST.
- **Saída sem controle fora de `runQuery`**: no `gw-mcp`, apenas `runQuery` limitava resultados; `listTableDetails`, `getTableSchema`, `showProcessList` e manutenção despejavam payloads inteiros direto no contexto do agente. No `dbgate`, todas as tools passam pelo mesmo motor de output.
- **Vazamento de arquivos em `./query_results/`**: no `gw-mcp`, os resultados eram gravados no diretório de trabalho atual (`cwd`) sem política de expiração. No `dbgate`, o cache vive em diretório dedicado do usuário com permissão restrita (`0700`), TTL automático e limite de disco.
- **Abertura eager de todos os pools no boot**: o `dbgate` conecta sob demanda (lazy pool) e fecha conexões corretamente ao encerrar.

## 3. Armazenamento de conexões no cofre do sistema

### Estratégia no cofre do SO

As conexões completas (inclusive host, usuário, senha, banco, TLS e políticas) são armazenadas no cofre nativo do sistema operacional por meio de uma abstração `SecretStore` implementada sobre `keyring`:

- **macOS**: Keychain (Security.framework).
- **Linux**: Secret Service (GNOME Keyring / KWallet via D-Bus) ou Linux kernel keyutils.
- **Windows**: Windows Credential Manager.

Para evitar estourar limites de tamanho por entrada (especialmente no Windows Credential Manager) e manter listagens rápidas sem arquivos em disco:

- Uma entrada de índice no serviço `dbgate` (chave `__index__`) guarda apenas a lista de apelidos cadastrados e o apelido da conexão padrão opcional.
- Cada conexão ganha sua própria entrada no serviço `dbgate` (chave `conn:<apelido>`), armazenando o payload JSON serializado da conexão.
- Segredos em memória usam tipos protegidos com `zeroize` para limpar a RAM assim que a conexão ou operação termina.
- Nenhuma credencial é gravada em logs, mensagens de erro, stdout ou arquivos de configuração.

### Modelo de uma conexão

Cada conexão armazenada no cofre contém:

- **Identificação**: apelido único (`alias`), nome amigável (`display_name`), descrição (`description`), ambiente (`dev`, `staging`, `prod`).
- **Transporte e credenciais**: driver (`mysql`), `host`, `port` (padrão `3306`), `user`, `password`, `database`, `charset` (padrão `utf8mb4`), modo TLS (`disabled`, `preferred`, `required`, `verify_ca`, `verify_identity`) e caminho opcional de certificado CA.
- **Pool e timeouts**: `max_connections` (padrão baixo, ex: 5), `connect_timeout_ms`, `idle_timeout_ms`, `query_timeout_ms` (padrão ex: 15000 ms).
- **Política de segurança**: perfil (`readonly`, `safe-write`, `maintenance`, `custom`), política separada para `mcp` vs `cli`, limites de linhas retornadas e linhas afetadas, regras de `EXPLAIN` preflight, allowlist/denylist de tabelas e regras de redação de colunas sensíveis.

### Lógica de gestão de conexões (CLI)

A gestão de conexões existe **apenas na CLI** (o servidor MCP nunca expõe criação, edição, remoção ou leitura de senhas para agentes):

- `dbgate conn add [alias]`: assistente interativo no terminal (senha mascarada, escolha de ambiente e perfil de segurança, opção de testar a conexão antes de salvar). Também suporta modo não interativo via flags, aceitando senha exclusivamente por `--password-stdin` ou variável de ambiente explícita (nunca via flag `--password` em texto plano no histórico do shell).
- `dbgate conn import <alias>`: lê uma URI `mysql://user:pass@host:port/db` via stdin, extrai os campos, aplica perfil seguro padrão (`readonly`) e salva no cofre.
- `dbgate conn list`: exibe apelido, ambiente, perfil de segurança, database e status de default (sem exibir senhas; opção de ocultar host).
- `dbgate conn show <alias>`: mostra configuração completa da conexão com a senha sempre redatada.
- `dbgate conn test <alias>`: valida conectividade, TLS, versão do MySQL, permissões do usuário e disponibilidade de `performance_schema` e `sys`.
- `dbgate conn edit <alias>`: altera campos específicos, políticas de segurança ou rotaciona senha sem recadastrar a conexão.
- `dbgate conn remove <alias>`: remove a conexão e atualiza o índice do cofre após confirmação explícita.
- `dbgate conn default [alias | --clear]`: define ou remove a conexão padrão (bloqueia ou exige flag explícita `--allow-prod-default` se o ambiente for `prod`).

## 4. Segurança inteligente de consultas (Query Guard)

Toda consulta executada pelo `dbgate` atravessa um pipeline determinístico antes de chegar ao MySQL:

1. **Normalização e validação de tamanho**: rejeita queries vazias ou acima do limite máximo de caracteres configurável.
2. **Análise sintática via AST real (`sqlparser` com `MySqlDialect`)**: elimina brechas comuns de regex (comentários embutidos, quebras de linha, CTEs disfarçadas, strings escapadas).
3. **Regra de statement único**: bloqueia múltiplos statements separados por `;` (`SELECT 1; DROP TABLE x;`).
4. **Classificação exata da operação**: categoriza o nó raiz do AST em `Read`, `Insert`, `Update`, `Delete`, `Ddl`, `Dcl`, `Transaction`, `SessionAdmin`, `Maintenance` ou `Unknown` (sempre bloqueado por padrão).
5. **Verificação de política por conexão e origem (`cli` vs `mcp`)**:
   - `readonly` (padrão): aceita apenas `SELECT` (incluindo `WITH ... SELECT`), `SHOW`, `DESCRIBE`/`DESC` e `EXPLAIN`.
   - `safe-write`: libera `INSERT` e `UPDATE` (e `DELETE` somente se habilitado explicitamente na conexão), sujeitos às proteções de escrita abaixo.
   - `maintenance`: libera `OPTIMIZE TABLE`, `ANALYZE TABLE` e `KILL QUERY` controlado.
   - `custom`: permite combinar permissões granulares por tipo de operação e escopo de tabelas.
6. **Bloqueios inteligentes para agentes**:
   - **Proibição de comandos perigosos e bypass**: bloqueia `DROP`, `TRUNCATE`, `ALTER`, `CREATE`, `RENAME`, `GRANT`, `REVOKE`, `FLUSH`, `RESET`, `SHUTDOWN`, `LOAD DATA`, `SELECT ... INTO OUTFILE/DUMPFILE`, `PREPARE/EXECUTE/DEALLOCATE` (impede SQL dinâmico que contorna o AST) e `HANDLER`.
   - **Bloqueio de funções de risco ou DoS**: detecta no AST chamadas como `SLEEP()`, `BENCHMARK()`, `LOAD_FILE()`, `GET_LOCK()`, `RELEASE_ALL_LOCKS()` e acesso não autorizado a `mysql.*` quando fora de perfil admin.
   - **`WHERE` obrigatório e anti-tautologia em `UPDATE` e `DELETE`**: valida no AST a presença de `WHERE` e rejeita predicados sempre verdadeiros (`1 = 1`, `TRUE`, `'a' = 'a'`, `col = col`, `1 OR ...`).
   - **Proteção contra retorno descontrolado (`LIMIT`)**: se um `SELECT` (não agregador simples como `COUNT`) não tiver `LIMIT` ou exceder o teto da conexão, o `dbgate` injeta/ajusta automaticamente um `LIMIT` seguro (ou rejeita com aviso claro, conforme configuração da conexão).
   - **Preflight com `EXPLAIN` (configurável, recomendado ativo em `prod`)**: executa `EXPLAIN FORMAT=JSON` antes da query real e bloqueia ou alerta quando detectar `ALL` (full table scan) em tabela grande, estimativa de linhas examinadas acima do limiar configurado (`max_examined_rows`) ou `JOIN` cartesiano sem condição.
   - **Proteção de impacto em mutações (row-cap transacional)**: em `safe-write`, executa a mutação dentro de uma transação controlada, verifica `rows_affected <= max_affected_rows` (ex: 50 ou 100 linhas configurável) e executa `ROLLBACK` automático caso o limite seja ultrapassado, além de oferecer modo `dry_run` para estimar impacto antes de aplicar.
   - **Allowlist e denylist de tabelas e colunas**: impede consultas a tabelas proibidas (ex: `*_secrets`, `audit_*`) e impede seleção direta de colunas proibidas quando configurado.
   - **Defesa em profundidade na sessão MySQL**: conexões em modo `readonly` executam `SET SESSION TRANSACTION READ ONLY` no pool e aplicam `max_execution_time` no servidor + timeout no cliente com `KILL QUERY` em caso de estouro.
7. **Auditoria local (Audit Log)**: registra em JSONL (no diretório de dados do usuário, sem gravar senhas nem valores sensíveis) timestamp, origem (`cli`/`mcp`), conexão, hash/SQL normalizado, decisão (`allow`/`deny`), código da regra acionada, linhas afetadas/retornadas e duração.

## 5. Motor de controle de output para agentes (Output Engine)

Todo retorno de consulta ou inspeção (inclusive tools estruturadas como `list_table_details`, `get_table_schema`, `show_process_list` e manutenção) passa por um motor único de formatação e proteção de contexto.

### Controle de orçamento de contexto

- **Limite de linhas inline**: número máximo de linhas retornadas diretamente no payload (ex: padrão 25 linhas para MCP, configurável por conexão e por chamada até o teto da política).
- **Limite total de bytes/caracteres**: teto rígido para o payload inteiro devolvido ao agente (ex: 16 KB padrão). Mesmo uma query de 2 linhas com textos enormes não estoura a janela de contexto.
- **Truncamento por célula**: valores longos (`TEXT`, `LONGTEXT`, `JSON`) acima de um limite configurável (ex: 500 caracteres) são truncados com marcador explícito indicando o tamanho original. Valores binários (`BLOB`/`VARBINARY`) viram resumo (`<BLOB 42 KB>`).

### Formatos otimizados

- **`compact` (padrão no MCP)**: retorna `columns: [...]` uma única vez e `rows: [[...], [...]]`, economizando 40% a 60% de tokens em relação a arrays de objetos JSON que repetem o nome de cada coluna em todas as linhas.
- **`json` e `jsonl`**: para integrações e scripts.
- **`csv` / `tsv`**: para exportação rápida pela CLI.
- **`table` (padrão na CLI em TTY)**: exibição tabular legível e colorida para humanos, mudando automaticamente para formato limpo quando a saída está em pipe.

### Redação e mascaramento de dados sensíveis

Antes de serializar qualquer resultado (incluindo amostras do `generate_table_json_schema`):

- **Regras por nome de coluna** (configuráveis, com conjunto padrão seguro): padrões como `*password*`, `*passwd*`, `*secret*`, `*token*`, `*api_key*`, `*private_key*`, `*credit_card*`, `*cvv*`, `*cpf*`.
- **Regras por padrão de valor (opcional)**: detecção de JWTs, chaves PEM e sequências de cartão.
- **Três modos de ação por regra**:
  - `redact`: substitui por `[REDACTED]`.
  - `mask`: preserva apenas bordas seguras (ex: `***@dominio.com` ou `***1234`).
  - `hash`: substitui por hash curto determinístico na sessão (permite ao agente contar distintos e cruzar registros sem jamais ver o dado real).
- O envelope de resposta informa explicitamente quais colunas foram mascaradas (`redacted_columns`), mantendo transparência para o agente.

### Paginação e armazenamento temporário controlado (substituindo `query_results/`)

Quando um resultado excede o orçamento inline:

- O resultado completo (já com mascaramento aplicado) é salvo em cache gerenciado em `$XDG_CACHE_HOME/dbgate/results/` (ou diretório de cache padrão do SO), com permissão `0700` e **TTL automático** (ex: 30 minutos) + teto total de disco (limpeza automática na inicialização e após execuções).
- O agente recebe um `result_id`, metadados (`total_rows`, `returned_rows`, `truncated`, `execution_ms`, `warnings`), schema inferido enxuto e a prévia dentro do orçamento.
- Em vez de obrigar o agente a abrir um JSON gigantesco no filesystem, o MCP oferece a tool `read_result_chunk(result_id, offset, limit, columns?, format?)` para navegar por páginas ou projetar colunas específicas sob demanda.

### Inspeção enxuta e erros acionáveis

- **Inspeção otimizada para tokens**: `get_table_schema` e `list_table_details` retornam por padrão apenas os campos essenciais para raciocínio SQL (`column`, `type`, `nullable`, `key`, `default`, `extra`, `comment`), com flag `verbose: true` quando todos os campos de `INFORMATION_SCHEMA` forem necessários.
- **Envelope de erro estruturado**: todo bloqueio do Query Guard devolve `error_code` (ex: `BLOCKED_MISSING_WHERE`, `BLOCKED_FULL_TABLE_SCAN`, `BLOCKED_READONLY_MODE`), descrição objetiva e `hint` indicando exatamente como o agente pode reformular a consulta com segurança.

## 6. Superfície unificada: CLI e MCP

O mesmo binário `dbgate` expõe todas as capacidades através de uma camada de serviços compartilhada:

### Comandos principais da CLI

- `dbgate mcp`: inicia o servidor MCP em transporte stdio (com flags opcionais como `--connection <alias>` para travar o MCP em uma única conexão ou `--readonly` para forçar somente leitura global na sessão).
- `dbgate conn <add|import|list|show|test|edit|remove|default>`: gerenciamento completo de conexões no cofre do sistema.
- `dbgate query <sql> [-c <alias>] [--format <fmt>] [--limit <n>] [--dry-run] [--write]`: executa consultas passando pelo Query Guard e Output Engine.
- `dbgate explain <sql> [-c <alias>]`: analisa o plano de execução e alertas de custo.
- `dbgate tables [-c <alias>] [--details] [--filter <pattern>]`: lista tabelas.
- `dbgate schema <table...> [-c <alias>] [--verbose]`: inspeciona colunas.
- `dbgate indexes <table> [-c <alias>]` e `dbgate relations <table> [-c <alias>]`: índices e FKs, separados como `get_table_indexes` e `get_table_relations` no MCP.
- `dbgate processlist [-c <alias>]`: lista processos ativos.
- `dbgate locks [-c <alias>]`: mostra bloqueios de locks ativos.
- `dbgate slow-queries [-c <alias>] [--limit <n>]`: lista queries mais lentas.
- `dbgate kill <process_id> [-c <alias>] [--connection-kill]`: encerra query (ou conexão se permitido).
- `dbgate optimize <table> [-c <alias>]`: executa `OPTIMIZE TABLE` (se permitido pela política).
- `dbgate fragmented [-c <alias>]`: lista tabelas fragmentadas.
- `dbgate unused-indexes [-c <alias>]`: lista índices não utilizados.
- `dbgate redundant-indexes [-c <alias>]`: lista índices redundantes.
- `dbgate summary [-c <alias>]`: resumo do banco (total de tabelas e tamanho).
- `dbgate count <table> [-c <alias>] [--estimate]`: contagem exata ou estimada de registros.
- `dbgate json-schema <table> [-c <alias>] [--samples <n>]`: gera JSON Schema + amostra mascarada.
- `dbgate audit [--tail <n>] [--connection <alias>]`: consulta a trilha local de auditoria.
- `dbgate results clean`: limpa imediatamente resultados temporários em cache.

### Tools expostas no servidor MCP

Todas as tools recebem `connection` opcional (obrigatório se não houver default seguro), respeitam a política MCP da conexão e passam pelo Output Engine:

- **Conexões e navegação de resultados**: `list_connections`, `read_result_chunk`.
- **Execução segura**: `run_query`, `run_mutation` (só executa se a conexão permitir escrita no MCP), `explain_query`, `kill_process` (só se permitido).
- **Inspeção**: `list_tables`, `list_table_details`, `get_table_schema`, `get_tables_schema`, `get_table_indexes`, `get_table_relations`.
- **Monitoramento**: `show_process_list`, `get_lock_waits`, `get_slowest_queries`.
- **Manutenção**: `optimize_table` (só se permitido), `find_fragmented_tables`, `find_unused_indexes`, `find_redundant_indexes`.
- **Dados**: `get_database_summary`, `count_table_records`, `generate_table_json_schema`.

## 7. Arquitetura técnica em Rust

### Estrutura de módulos proposta

```text
dbgate/
├── Cargo.toml
├── PLAN.md
├── src/
│   ├── main.rs               # Entrypoint único (despacha CLI ou `dbgate mcp`)
│   ├── lib.rs                # Exporta módulos para testes de integração
│   ├── core/
│   │   ├── context.rs        # ExecutionContext (source: Cli|Mcp, request_id, overrides)
│   │   ├── error.rs          # Erros tipados com códigos acionáveis
│   │   └── model.rs          # Modelos de conexão, política, resultado e metadados
│   ├── secrets/
│   │   ├── mod.rs            # Trait SecretStore + gerenciamento do índice
│   │   └── keyring_store.rs  # Implementação sobre o cofre nativo do SO
│   ├── security/
│   │   ├── mod.rs            # Orquestrador do Query Guard
│   │   ├── parser.rs         # Wrapper sobre sqlparser (MySqlDialect)
│   │   ├── rules.rs          # Regras AST (WHERE, anti-tautologia, DDL, funções, LIMIT)
│   │   ├── preflight.rs      # Análise de EXPLAIN e estimativa de custo
│   │   └── audit.rs          # Logger JSONL de auditoria local
│   ├── output/
│   │   ├── mod.rs            # Pipeline único de output
│   │   ├── budget.rs         # Controle de linhas, bytes e truncamento de células
│   │   ├── redaction.rs      # Mascaramento/redação/hash de dados sensíveis
│   │   ├── format.rs         # Formatadores (compact, json, jsonl, csv, table)
│   │   └── spill.rs          # Cache em disco com permissão 0700, TTL e paginação
│   ├── db/
│   │   ├── mod.rs            # Trait DatabaseDriver + pool manager lazy
│   │   ├── mysql.rs          # Implementação MySQL (sqlx + rustls + compat 5.7/8.0)
│   │   └── identifiers.rs    # Validação e escape seguro de tabelas/colunas
│   ├── modules/
│   │   ├── database.rs       # Serviços de execução de query, mutação, explain e kill
│   │   ├── inspection.rs     # Serviços de tabelas, schemas, índices e FKs
│   │   ├── monitoring.rs     # Serviços de processlist, locks e slow queries
│   │   ├── maintenance.rs    # Serviços de optimize, fragmentação e índices
│   │   └── data.rs           # Serviços de summary, count e json-schema
│   ├── cli/
│   │   ├── mod.rs            # Definição clap + dispatch de subcomandos
│   │   ├── conn.rs           # Comandos de gestão de conexões + wizard interativo
│   │   └── render.rs         # Renderização amigável para terminal/TTY
│   └── mcp/
│       ├── mod.rs            # Servidor MCP sobre stdio
│       └── tools.rs          # Registro das tools MCP conectadas aos módulos
└── tests/
    ├── query_guard.rs        # Bateria de testes unitários e tentativas de bypass SQL
    ├── output_engine.rs      # Testes de orçamento, truncamento, compact e redação
    └── mysql_integration.rs  # Testes reais contra container MySQL descartável
```

### Stack de crates open source previstas

- **CLI e interatividade**: `clap` (derive), `inquire` (prompts interativos para `conn add/edit`), `owo-colors`.
- **Runtime assíncrono**: `tokio`.
- **Banco de dados MySQL**: `sqlx` (com `mysql`, `runtime-tokio`, `tls-rustls`, `chrono`, `rust_decimal`, `json` — puro Rust, sem `libmysqlclient` externo e já preparado para outros bancos no futuro).
- **Parser SQL**: `sqlparser` (`MySqlDialect`) para validação real via AST.
- **Cofre do sistema e segredos**: `keyring` + `zeroize` (limpeza de segredos em memória).
- **Servidor MCP**: `rmcp` (SDK oficial Rust para MCP em stdio; alternativa direta JSON-RPC 2.0 caso algum detalhe de versão trave o fluxo).
- **Serialização, dados e suporte**: `serde`, `serde_json`, `chrono`, `uuid`, `thiserror`, `tracing`, `globset` (match rápido para regras de tabelas e colunas sensíveis), `dirs` (paths XDG/macOS/Windows para cache e auditoria).

### Estratégia de testes

- **Unitários (sem banco)**: cobertura pesada no `Query Guard` (incluindo tentativas de bypass com comentários, CTEs, subqueries, multi-statements, tautologias, funções proibidas), no `Output Engine` (orçamento de bytes, truncamento, formato `compact`, mascaramento e paginação) e no `SecretStore` (usando store em memória para CI).
- **Integração (MySQL real via Docker)**: container MySQL 8.0 (e opcionalmente 5.7) com schema de teste versionado, validando sessões `READ ONLY`, `EXPLAIN` preflight, `ROLLBACK` automático em row-cap, locks, monitoramento e geração de JSON Schema.

## 8. Roadmap por fases

### Fase 0 — Fundação e cofre de conexões
- Inicializar o projeto Rust (`Cargo.toml` com licença `MIT OR Apache-2.0`, estrutura modular e tratamento de erros).
- Implementar `SecretStore` com `keyring` + índice de conexões + limpeza de segredos com `zeroize` (100% no cofre do sistema, sem arquivos de conexão).
- Implementar `dbgate conn add`, `import`, `list`, `show`, `test`, `edit`, `remove` e `default` com wizard interativo e suporte a TLS.
- Validar conexão real com MySQL e detecção automática da versão do servidor.

### Fase 1 — Núcleo `readonly` e Query Guard
- Implementar pool lazy em `db/mysql.rs` com `SET SESSION TRANSACTION READ ONLY` na sessão e `max_execution_time`.
- Implementar `Query Guard` baseado em AST (`sqlparser` com `MySqlDialect`): statement único, classificação exata, liberação apenas de leitura (`SELECT`/`WITH`, `SHOW`, `DESCRIBE`, `EXPLAIN`), bloqueio de escrita/DDL/DCL/arquivos/SQL dinâmico/funções perigosas, injeção/teto de `LIMIT` e allowlist/denylist de tabelas.
- Criar suíte abrangente de testes de segurança e tentativas de bypass SQL.

### Fase 2 — Output Engine voltado para agentes
- Implementar orçamento de linhas, bytes totais e truncamento por célula/blob.
- Implementar formatos `compact`, `json`, `jsonl`, `csv` e `table` com detecção de TTY.
- Implementar redação/mascaramento/hash por coluna e padrão de valor.
- Implementar cache paginado em disco com permissão `0700`, TTL automático, limite de disco e leitura por blocos (`read_result_chunk`).

### Fase 3 — Paridade `readonly` com `gw-mcp` (CLI + MCP)
- Implementar os 5 módulos de serviço para operações de leitura e diagnóstico (`database` leitura/explain, `inspection` completo, `monitoring` completo, `maintenance` diagnóstico de fragmentação e índices, `data` summary/count/json-schema) com validação estrita de identificadores e compatibilidade MySQL 5.7/8.0.
- Expor todos os subcomandos na CLI e todas as tools no servidor MCP (`dbgate mcp` em stdio), com nomes em inglês e descrições/mensagens em pt-BR.
- Garantir que todas as tools passem pelo `Query Guard` (quando aplicável) e pelo `Output Engine`.

### Fase 4 — Segurança avançada `readonly` e observabilidade (marco v1)
- Implementar preflight automático com `EXPLAIN FORMAT=JSON` (detecção de full table scan e limite de linhas examinadas).
- Implementar políticas diferenciadas por origem (`cli` vs `mcp`) e ambiente (`dev`/`staging`/`prod`), bloqueando fallback silencioso para `prod`.
  - Entregue: perfil separado por origem (`profile` na CLI, `mcp_profile` no MCP), preflight por ambiente e recusa de `prod` implícita no MCP. Na v1 os dois perfis só aceitam `readonly`.
- Implementar trilha de auditoria local em JSONL e subcomando `dbgate audit`.
- Validar suíte de integração contra MySQL em container Docker -> **entrega da v1 (`readonly`)**.
  - Entregue: `compose.yaml` e `scripts/live-tests.sh` sobem o MySQL 8.0 com `tests/fixtures/live_seed.sql` e rodam as suítes live.

### Fase 5 — Escrita controlada e ações ativas (marco v1.1)
- Habilitar perfil `safe-write` no `Query Guard`: `INSERT` e `UPDATE` (e `DELETE` apenas por opt-in explícito) com validação AST de `WHERE` obrigatório e bloqueio de predicados tautológicos.
- Implementar proteção de row-cap em transação com `ROLLBACK` automático + modo `dry_run` para estimar linhas afetadas antes de aplicar.
- Habilitar ações ativas de manutenção (`optimize_table` e `kill_process`) sob perfil `maintenance` explícito, tanto na CLI quanto no MCP (quando autorizado na conexão).
- Implementar `dbgate mcp --readonly`, que força somente leitura na sessão MCP mesmo em conexão com escrita liberada.
  - Entregue: `mutate` (tool `run_mutation`) com freio de `LIMIT teto+1`, preflight dentro da transação, só InnoDB, recusa de cascata e `--dry-run`; `kill` e `optimize` (tools `kill_process` e `optimize_table`) em conexão própria; perfis exatos por origem no `conn edit`, com `--allow-prod-write` para ampliar a escrita em `prod`; `dbgate mcp --readonly` esconde as tools de escrita. `custom` segue sem suporte, e `ANALYZE TABLE` ficou de fora do `maintenance`.

### Fase 6 — Empacotamento e publicação open source
- Documentação completa em pt-BR (`README.md`, guia de configuração para clientes MCP, guia de segurança e políticas).
- Pipeline de CI (`clippy`, `fmt`, testes unitários e testes de integração com MySQL em container).
- Build de releases cross-platform (macOS ARM/Intel, Linux x86_64/ARM64, Windows) com arquivos `LICENSE-MIT` e `LICENSE-APACHE`.
  - Entregue: `ci.yml` (fmt, clippy, testes em Linux/macOS/Windows, build release na `rust-version` e suítes live) e `release.yml` (tag `v*`, cinco alvos, Linux estático com musl, `SHA256SUMS`); instalação pelos releases e guia por cliente MCP na documentação; versão 1.1.0.

## 9. Decisões definidas

- **Idioma**: código, identificadores, nomes de comandos CLI, flags, nomes de tools MCP e chaves JSON em **inglês**; documentação, comentários, descrições da CLI/MCP e mensagens ao usuário/agente em **pt-BR**.
- **Licença**: dual **MIT OR Apache-2.0** (padrão do ecossistema Rust).
- **Armazenamento de conexões**: **100% no cofre do sistema operacional** (`keyring`), sem arquivos de conexão em disco.
- **Ordem de entrega**: **v1 em modo `readonly`** (leitura, inspeção, monitoramento, diagnóstico de manutenção, dados, Query Guard, Output Engine e auditoria); **`safe-write` e ações ativas na sequência (v1.1)**.
- **Conectividade**: conexão direta com suporte a TLS; **sem túnel SSH** (fora de escopo).
