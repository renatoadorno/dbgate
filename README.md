# dbgate

Gateway para MySQL em binário único: CLI para pessoas e servidor MCP para agentes de IA. Lê por padrão; escreve só onde a conexão libera.

- As credenciais ficam no cofre do sistema operacional, nunca em arquivo.
- Toda consulta passa pelo Query Guard, que analisa o SQL pela AST e só libera leitura.
- Antes de cada `SELECT`, o preflight estima o custo pelo plano do MySQL e, em produção, recusa consultas pesadas.
- Toda resposta passa pelo Output Engine, que limita o tamanho e mascara dados sensíveis.
- Escrita e manutenção (`mutate`, `kill`, `optimize`) exigem um perfil próprio na conexão, que só um humano libera pela CLI. A escrita tem teto de linhas afetadas, desfaz o que passa dele e tem `--dry-run`.
- Cada operação fica numa trilha de auditoria local, que `dbgate audit` mostra.

Estado atual: v1.1. Toda conexão nasce somente leitura.

## Instalação

### Binário pronto

Cada [release](https://github.com/renatoadorno/dbgate/releases) traz o binário de cada plataforma e o `SHA256SUMS` para conferir o download:

- macOS: `aarch64-apple-darwin` (Apple Silicon) e `x86_64-apple-darwin` (Intel);
- Linux: `x86_64-unknown-linux-musl` e `aarch64-unknown-linux-musl`, estáticos, rodam em qualquer distro;
- Windows: `x86_64-pc-windows-msvc`, em `.zip`.

No macOS e no Linux, troque o alvo pelo da sua máquina:

```sh
target=aarch64-apple-darwin
base=https://github.com/renatoadorno/dbgate/releases/latest/download
curl -fsSLO "$base/dbgate-$target.tar.gz"
curl -fsSLO "$base/SHA256SUMS"
shasum -a 256 --check --ignore-missing SHA256SUMS
tar -xzf "dbgate-$target.tar.gz"
mv "dbgate-$target/dbgate" ~/.local/bin/
```

Qualquer diretório do `PATH` serve no lugar de `~/.local/bin`. O binário não é assinado pela Apple: baixado pelo navegador, o macOS o bloqueia, e `xattr -d com.apple.quarantine ~/.local/bin/dbgate` libera. Pelo `curl`, o bloqueio não acontece.

No Windows, baixe `dbgate-x86_64-pc-windows-msvc.zip` e o `SHA256SUMS`, compare o hash de `Get-FileHash dbgate-x86_64-pc-windows-msvc.zip` com o da lista e ponha o `dbgate.exe` num diretório do `PATH`.

### Pelo código-fonte

Requer Rust 1.94 ou mais novo.

```sh
cargo install --locked --git https://github.com/renatoadorno/dbgate
```

O binário vai para `~/.cargo/bin/dbgate`. O `--locked` usa as versões do `Cargo.lock`, as mesmas que passaram nos testes: sem ele, o `cargo install` resolve as dependências de novo. De um clone, use `cargo install --locked --path .`.

### Cofre no Linux

No Linux, o cofre é o Secret Service, que o GNOME Keyring ou o KWallet oferecem numa sessão gráfica. Em servidor sem sessão gráfica, em geral nenhum deles roda, e o `dbgate conn add` falha ao acessar o cofre.

## Início rápido

1. Cadastre uma conexão. O assistente pede os dados, mascara a senha e oferece um teste antes de salvar.

   ```sh
   dbgate conn add local-dev
   ```

2. Confira a conexão, os privilégios do usuário e o acesso a `performance_schema` e `sys`.

   ```sh
   dbgate conn test local-dev
   ```

3. Consulte. Sem `-c`, o dbgate usa a conexão padrão.

   ```sh
   dbgate tables -c local-dev
   dbgate query -c local-dev "SELECT id, email FROM customers"
   ```

4. Ligue o servidor MCP no agente, travado nessa conexão.

   ```sh
   claude mcp add dbgate -- dbgate mcp --connection local-dev
   ```

## Documentação

- [Conexões](docs/conexoes.md): cadastro, edição, perfis de escrita e manutenção, política de tabelas, conexão padrão e privilégios do usuário MySQL.
- [CLI](docs/cli.md): comandos, formatos de saída, resultados grandes, trilha de auditoria e erros.
- [MCP](docs/mcp.md): configuração no cliente, `--readonly`, as 22 tools e o fluxo recomendado para o agente.
- [Segurança](docs/seguranca.md): o que o Query Guard aceita e bloqueia, preflight, perfis, escrita controlada, manutenção, redação, trilha de auditoria e limites conhecidos.
- [Testes](docs/testes.md): suíte sem banco, suítes contra o MySQL de teste em Docker e CI.
- [Publicação](docs/publicacao.md): como sair uma versão e os alvos dos binários.

## Licença

MIT OR Apache-2.0.
