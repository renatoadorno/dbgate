# Servidor MCP

`dbgate mcp` serve 22 tools em stdio: 19 de leitura e 3 de escrita e manutenção, que só rodam onde o perfil MCP da conexão (`mcp_profile`) as libera. O agente não vê senha nem host completo e não consegue criar ou editar conexões, nem mudar o próprio perfil. Cadastre as conexões antes pela CLI ([Conexões](conexoes.md)).

## Configurar

**Claude Code:**

```sh
claude mcp add dbgate -- dbgate mcp --connection local-dev
```

**Codex CLI:**

```sh
codex mcp add dbgate -- dbgate mcp --connection local-dev
```

**Clientes com `mcpServers`:**

- Claude Desktop: `claude_desktop_config.json`, em `~/Library/Application Support/Claude/` no macOS e `%APPDATA%\Claude\` no Windows;
- Cursor: `~/.cursor/mcp.json`, ou `.cursor/mcp.json` no projeto;
- Gemini CLI: `~/.gemini/settings.json`, ou `.gemini/settings.json` no projeto;
- `.mcp.json` na raiz do projeto.

```json
{
  "mcpServers": {
    "dbgate": {
      "command": "dbgate",
      "args": ["mcp", "--connection", "local-dev"]
    }
  }
}
```

**VS Code** (`.vscode/mcp.json`): a chave raiz é `servers`, e `type` é obrigatório.

```json
{
  "servers": {
    "dbgate": {
      "type": "stdio",
      "command": "dbgate",
      "args": ["mcp", "--connection", "local-dev"]
    }
  }
}
```

Aplicativo de desktop, como o Claude Desktop, não herda o `PATH` do shell: use o caminho absoluto do binário, como `/Users/voce/.local/bin/dbgate` ou `C:\\Tools\\dbgate.exe` (no JSON, a barra invertida vai dobrada).

## Travar numa conexão

`--connection <apelido>` trava a sessão nessa conexão:

- as tools recusam qualquer outro apelido;
- `list_connections` mostra só essa conexão;
- `read_result_chunk` só lê resultados dessa conexão.

Sem a trava, o agente escolhe qualquer conexão do cofre, e uma tool sem `connection` usa a conexão padrão. A exceção é a padrão `prod`: a tool sem `connection` é recusada com `PROD_FALLBACK_BLOCKED`, e o agente precisa nomear a conexão de produção. Para expor `dev` e `prod` com travas separadas, cadastre duas entradas no cliente, como `dbgate-dev` e `dbgate-prod`. Trave sempre o acesso a produção.

## Só leitura

`--readonly` trata toda conexão como `readonly` na sessão, mesmo as que liberam escrita ou manutenção para o MCP:

- `run_mutation`, `kill_process` e `optimize_table` somem da lista de tools;
- `list_connections` mostra `mcp_profile: readonly` em todas.

```sh
claude mcp add dbgate-prod -- dbgate mcp --connection prod-ro --readonly
```

Use em todo servidor que o agente não deve usar para escrever, mesmo que a conexão de hoje seja `readonly`: a trava continua valendo se alguém liberar a escrita depois.

## Tools

As tools que consultam o banco aceitam `connection` e `format`, além dos parâmetros listados abaixo. O formato padrão é `compact`. `generate_table_json_schema` aceita só `connection` e sempre responde em JSON. `read_result_chunk` aceita só `format`, porque o `result_id` já identifica a conexão.

**Conexões e resultados**
- `list_connections`: apelido, ambiente, banco, host mascarado, perfil MCP e qual é a padrão.
- `read_result_chunk`: outra página de um resultado truncado. Parâmetros: `result_id`, `offset`, `limit` e `columns`.

**Consulta**
- `run_query`: `sql` (um único `SELECT`, `WITH`, `SHOW`, `DESCRIBE` ou `EXPLAIN`) e `limit` opcional.
- `explain_query`: `sql` sem `EXPLAIN` na frente. Mostra o plano e alerta full table scan e junção sem índice.

**Inspeção**
- `list_tables`: nomes, com `filter` opcional (glob ou trecho do nome).
- `list_table_details`: `filter` e `verbose`. Traz tipo, engine, linhas estimadas, tamanho e comentário.
- `get_table_schema`: `table` e `verbose`.
- `get_tables_schema`: `tables` (de 1 a 20) e `verbose`.
- `get_table_indexes`: `table`.
- `get_table_relations`: `table`. Traz as chaves estrangeiras de saída (`outgoing`) e de entrada (`incoming`).

**Dados**
- `get_database_summary`: sem parâmetros.
- `count_table_records`: `table` e `estimate`.
- `generate_table_json_schema`: `table` e `samples` (padrão 3; 0 desliga).

**Monitoramento**
- `show_process_list`: `include_idle`. Precisa do privilégio `PROCESS` para ver outras sessões.
- `get_lock_waits`: sem parâmetros.
- `get_slowest_queries`: `limit` (padrão 10).

**Manutenção (diagnóstico)**
- `find_fragmented_tables`, `find_unused_indexes`, `find_redundant_indexes`: sem parâmetros.

**Escrita e manutenção**

Aceitam `connection` e respondem em JSON. Só rodam onde o perfil MCP da conexão libera; fora dele, voltam `BLOCKED_PROFILE`. As regras estão em [Segurança](seguranca.md#escrita-controlada).

- `run_mutation`: `sql` (um `INSERT`, `UPDATE` ou `DELETE` numa tabela só) e `dry_run`. Perfil `safe-write`.
- `kill_process`: `process_id`, tirado de `show_process_list`. Interrompe só a consulta (`KILL QUERY`). Perfil `maintenance`.
- `optimize_table`: `table`. Perfil `maintenance`.

## Erros

Um bloqueio ou falha volta como resultado de tool marcado como erro, com o JSON `{"error": true, "code": "...", "message": "...", "hint": "..."}`. O `hint` diz como reformular o pedido. Os códigos são os mesmos da CLI ([CLI](cli.md#erros)).

Um parâmetro com tipo errado, como texto em `limit`, volta como erro do protocolo, sem `hint`.

Cada chamada, executada ou recusada, fica na trilha de auditoria local, que `dbgate audit` mostra ([Segurança](seguranca.md#trilha-de-auditoria)).

## Fluxo recomendado para o agente

1. `list_connections` para saber o apelido, se o servidor não estiver travado.
2. `list_tables` e `get_tables_schema` para conhecer as colunas.
3. `run_query` com colunas explícitas. Sem `LIMIT`, o dbgate aplica o teto da conexão e informa `limit_applied`.
4. Se a resposta vier com `truncated: true`, `read_result_chunk` com o `result_id`. O resultado expira em 30 minutos.
5. Antes de uma consulta pesada, `explain_query`. Em `prod`, o preflight recusa a consulta cujo plano estima mais de 100 mil linhas examinadas (`BLOCKED_EXPENSIVE_QUERY`).

Para escrever, onde o perfil libera:

1. `run_mutation` com `dry_run: true`, para ver quantas linhas mudam sem gravar.
2. Se o número bate com o esperado, a mesma chamada sem `dry_run`.
3. Acima do teto da conexão, a escrita é desfeita com `BLOCKED_AFFECTED_ROWS`: divida em lotes menores, filtrando por chave.

Valores sensíveis chegam mascarados e listados em `redacted_columns`. Uma coluna sensível só sai sozinha na lista do `SELECT` principal; dentro de expressão, `UNION`, subconsulta ou CTE, a consulta é recusada com `BLOCKED_SENSITIVE_COLUMN`. Os avisos em `warnings` trazem contexto que muda a leitura do resultado: um teto aplicado, uma política que escondeu tabelas, estatísticas em cache ou a falta de um privilégio.
