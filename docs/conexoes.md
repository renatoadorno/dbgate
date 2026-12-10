# Conexões

Cada conexão fica no cofre do sistema operacional: Keychain no macOS, Secret Service no Linux e Credential Manager no Windows. Nenhum arquivo em disco guarda host, usuário ou senha.

Só a CLI gerencia conexões. O servidor MCP lista os apelidos com o host mascarado e nunca cria, edita ou mostra uma conexão.

## Cadastrar

**Assistente interativo.** Pergunta cada campo, mascara a senha, oferece um teste antes de salvar e pergunta se a conexão vira padrão.

```sh
dbgate conn add local-dev
```

**Por flags, em scripts.** A senha nunca entra como argumento, porque ficaria no histórico do shell. Use `--password-stdin` ou `--password-env <VAR>`.

```sh
printf '%s' "$DB_PASSWORD" | dbgate conn add staging-ro \
  --env staging --host db.exemplo.com --user leitor --database app \
  --password-stdin --test
```

**Por URI.** `dbgate conn import <apelido>` pede a URI num prompt mascarado. Em pipe, lê do stdin. A URI aceita `?ssl-mode=` (ou `sslmode`), e `--tls` sobrescreve esse valor.

```sh
dbgate conn import local-dev
# Cole: mysql://usuario:senha@127.0.0.1:3306/app
```

**Padrões de uma conexão nova:**
- porta `3306`, charset `utf8mb4`, pool de 5 conexões, timeout de conexão de 10 s e de consulta de 15 s;
- ambiente `dev` quando `--env` é omitido;
- TLS conforme o ambiente: `preferred` em `dev`, `required` em `staging` e `prod`. Para validar o certificado, use `--tls verify-ca` ou `--tls verify-identity` com `--ca-cert <arquivo>`;
- perfil `readonly` na CLI e no MCP, teto de 500 linhas por consulta e `LIMIT` injetado automaticamente;
- para quando a escrita for liberada: teto de 50 linhas afetadas e `DELETE` desligado;
- preflight `auto`: desligado em `dev`, só alerta em `staging` e bloqueio em `prod` acima de 100 mil linhas examinadas.

## Consultar

- `dbgate conn list`: apelido, ambiente, banco, perfil e qual é a padrão. `--mask-host` esconde parte do endereço.
- `dbgate conn show <apelido>`: configuração completa, inclusive as políticas. A senha nunca aparece.
- `dbgate conn test [apelido]`: conecta e mostra o TLS negociado, a versão do servidor, o usuário efetivo, os grants e se `performance_schema` e `sys` respondem.

## Editar

`dbgate conn edit <apelido>` sem flags abre o assistente. Com flags, altera só os campos passados e mantém o resto.

- **Trocar a senha:** `--change-password` (prompt mascarado), `--password-stdin` ou `--password-env <VAR>`.
- **Teto de linhas:** `--max-rows 200`.
- **Injeção de `LIMIT`:** `--auto-limit false` faz o Query Guard recusar `SELECT` sem `LIMIT` ou acima do teto, em vez de ajustar sozinho.
- **Preflight:** `--preflight <auto|block|warn|off>` escolhe o modo, e `--max-examined-rows <n>` muda o teto. Os detalhes estão em [Segurança](seguranca.md#preflight).
- **Testar antes de salvar:** `--test`.

Uma conexão editada vale na hora, inclusive num servidor MCP já aberto: o pool antigo é fechado e um novo abre com a configuração atual.

## Perfis de escrita e manutenção

Toda conexão nasce `readonly`. Libere escrita ou manutenção só onde precisa, e de preferência só na CLI. O que cada perfil faz está em [Segurança](seguranca.md#perfis).

- `--profile <readonly|safe-write|maintenance>`: perfil da CLI.
- `--mcp-profile <readonly|safe-write|maintenance>`: perfil do MCP, ou seja, dos agentes.
- `--max-affected-rows <n>`: teto de linhas afetadas por escrita (padrão 50).
- `--allow-delete`: libera `DELETE` no `safe-write`. `--allow-delete false` volta a bloquear.

```sh
dbgate conn edit local-dev --profile safe-write --mcp-profile safe-write --max-affected-rows 20
```

**Produção.** Numa conexão `prod`, ampliar a escrita exige `--allow-prod-write`: dar um perfil de escrita ou manutenção, ligar o `DELETE` ou subir o teto. Vale também para a conexão que passa a ser `prod` (`--env prod`) com perfil de escrita, `DELETE` ou teto acima do padrão. Reduzir nunca exige a flag. Sem ela, a edição é recusada com `PROD_WRITE_BLOCKED`.

```sh
dbgate conn edit prod-ops --profile maintenance --allow-prod-write
```

`dbgate conn show` mostra o teto e o `DELETE` na linha `Escrita:`. `dbgate conn list` mostra o perfil, como `cli/mcp` quando os dois diferem.

## Política de tabelas

Esconde tabelas do dbgate inteiro: consultas, listagens, `schema`, `count`, diagnósticos de manutenção e travas.

- `--deny-table <glob>` bloqueia as tabelas que casam com o padrão.
- `--allow-table <glob>` cria uma lista permitida: só essas tabelas ficam visíveis.
- O bloqueio vence a lista permitida.
- Os padrões são glob e não diferenciam maiúsculas. Casam com o nome da tabela (`audit_*`) ou com `schema.tabela`.
- Cada flag pode se repetir e substitui a lista inteira. `--clear-deny-tables` e `--clear-allow-tables` limpam as listas.
- O schema `mysql` fica sempre bloqueado.

```sh
dbgate conn edit prod-ro --deny-table '*_secrets' --deny-table 'audit_*'
```

**Views.** Com a política ativa, o dbgate confere as tabelas que cada view lê, inclusive views de views. Para isso precisa do privilégio `SHOW VIEW` e de MySQL 8.0.13 ou mais novo. Sem esses requisitos, a view é recusada.

## Conexão padrão

Comandos sem `-c` e tools MCP sem `connection` usam a conexão padrão.

- `dbgate conn default`: mostra a conexão padrão.
- `dbgate conn default <apelido>`: define a conexão padrão.
- `dbgate conn default --clear`: remove a conexão padrão.

Uma conexão `prod` só vira padrão com `--allow-prod-default`, e mesmo assim só a CLI cai nela sozinha. Uma tool MCP sem `connection` que cairia numa padrão `prod` é recusada com `PROD_FALLBACK_BLOCKED`: o agente precisa nomear a conexão de produção ou usar um servidor travado nela (`dbgate mcp --connection`).

## Remover

`dbgate conn remove <apelido>` pede confirmação. Em scripts, passe `--yes`.

## Usuário MySQL recomendado

O dbgate abre toda sessão do pool como `READ ONLY`. A garantia mais forte, porém, é um usuário MySQL que só tenha leitura. Conceda os privilégios opcionais conforme os comandos que vai usar.

```sql
CREATE USER 'dbgate'@'%' IDENTIFIED BY '...';
GRANT SELECT ON app.* TO 'dbgate'@'%';

-- Views sob allow_tables/deny_tables
GRANT SHOW VIEW ON app.* TO 'dbgate'@'%';
-- processlist e locks de outras sessões
GRANT PROCESS ON *.* TO 'dbgate'@'%';
-- slow-queries, unused-indexes e locks
GRANT SELECT ON performance_schema.* TO 'dbgate'@'%';
-- slow-queries e redundant-indexes
GRANT SELECT, EXECUTE ON sys.* TO 'dbgate'@'%';
```

Sem `PROCESS`, o MySQL mostra só as sessões do próprio usuário. Nesse caso, o `processlist` sai com um aviso e pode vir vazio mesmo com o banco ocupado.

Para escrita e manutenção, use outra conexão, com um usuário MySQL próprio e só os privilégios do perfil:

```sql
-- safe-write: leitura do banco todo, para o dbgate enxergar as tabelas filhas das chaves
-- estrangeiras e recusar a cascata; escrita só nas tabelas que o agente pode alterar
GRANT SELECT ON app.* TO 'dbgate_rw'@'%';
GRANT INSERT, UPDATE ON app.pedidos TO 'dbgate_rw'@'%';
-- DELETE só se liberar --allow-delete
GRANT DELETE ON app.pedidos TO 'dbgate_rw'@'%';
-- avisos de trigger na escrita
GRANT TRIGGER ON app.pedidos TO 'dbgate_rw'@'%';

-- maintenance: optimize precisa de SELECT e INSERT na tabela
GRANT SELECT, INSERT ON app.* TO 'dbgate_ops'@'%';
-- kill de sessões de outros usuários (as próprias não precisam)
GRANT PROCESS, CONNECTION_ADMIN ON *.* TO 'dbgate_ops'@'%';
```
