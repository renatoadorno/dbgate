# Publicação

Uma tag `v<versão>` dispara `.github/workflows/release.yml`. O workflow compila os cinco alvos, empacota cada binário com o README e as licenças, gera o `SHA256SUMS` e publica o release com as notas que o GitHub gera.

## Publicar uma versão

1. Suba `version` no `Cargo.toml` e rode `cargo check`, que atualiza o `Cargo.lock`.
2. Atualize o "Estado atual" do README, se o marco mudou.
3. Faça o commit na `main` e espere a CI passar.
4. Crie e envie a tag:

   ```sh
   git tag v1.1.0
   git push origin v1.1.0
   ```

O release é recusado se a tag não bater com a versão do `Cargo.toml`.

## Testar o pipeline sem publicar

Em Actions > Release > Run workflow, o workflow roda à mão: compila e empacota os cinco alvos e guarda os pacotes como artefatos da execução, sem criar release.

## Alvos

- `aarch64-apple-darwin` e `x86_64-apple-darwin`, compilados no mesmo runner macOS ARM;
- `x86_64-unknown-linux-musl` e `aarch64-unknown-linux-musl`, cada um no runner da sua arquitetura, com `musl-tools`;
- `x86_64-pc-windows-msvc`.

Os binários não são assinados: o macOS bloqueia o que vem do navegador e o Windows pode mostrar o aviso do SmartScreen.
