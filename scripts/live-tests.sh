#!/usr/bin/env bash
set -euo pipefail

# shkit: carrega a lib; se ela faltar ou for antiga, instala a SHKIT_MIN da release no GitHub.
SHKIT_MIN=0.4.0
SHKIT="${SHKIT:-${SHKIT_HOME:-$HOME/.local/lib/shkit}/${SHKIT_MIN%%.*}/shkit.sh}"
# shellcheck source=/dev/null
{ [[ -r "$SHKIT" ]] && source "$SHKIT" && shkit::require_version "$SHKIT_MIN"; } 2>/dev/null || {
  shkit_installer="$(curl -fsSL "https://github.com/renatoadorno/shkit/releases/download/v$SHKIT_MIN/install.sh")" &&
    bash -c "$shkit_installer" install.sh "$SHKIT_MIN" >&2 &&
    source "$SHKIT" && shkit::require_version "$SHKIT_MIN"
} || { echo "shkit $SHKIT_MIN: não consegui instalar (https://github.com/renatoadorno/shkit)" >&2; exit 1; }
shkit::use args log require

args::description "Sobe o MySQL de teste do compose.yaml e roda as suítes live (tools_live, write_live, admin_live, mcp_server e mysql_live)."
args::flag "--fresh" "Apaga o banco de teste antes, para o seed ser aplicado de novo"
args::flag "--down"  "Só derruba o container e apaga o banco de teste"
args::rest filtro    "Repassados ao cargo test depois de --ignored (ex.: o nome de um teste)"
args::parse "$@"

require::cmd docker cargo || exit 1

cd "$(dirname "${BASH_SOURCE[0]}")/.."

# O volume só guarda o banco montado pelo seed: apagar não perde nada além do que o seed recria.
if [[ $ARG_DOWN == 1 ]]; then
  docker compose down --volumes
  log::success "MySQL de teste removido"
  exit 0
fi

# Usuários e senhas criados por tests/fixtures/live_seed.sql; o compose.yaml também lê a porta.
export DBGATE_LIVE_HOST=127.0.0.1
export DBGATE_LIVE_PORT="${DBGATE_LIVE_PORT:-33306}"
export DBGATE_LIVE_DATABASE=app
export DBGATE_LIVE_USER=ro DBGATE_LIVE_PASSWORD=ro-live-pass
export DBGATE_LIVE_OPS_USER=ops DBGATE_LIVE_OPS_PASSWORD=ops-live-pass
export DBGATE_LIVE_RW_USER=rw DBGATE_LIVE_RW_PASSWORD=rw-live-pass

if [[ $ARG_FRESH == 1 ]]; then
  log::info "apagando o banco de teste para aplicar o seed de novo"
  docker compose down --volumes
fi

log::info "subindo o MySQL de teste em 127.0.0.1:$DBGATE_LIVE_PORT"
docker compose up --detach --wait

cargo test --locked --test tools_live --test write_live --test admin_live --test mcp_server --test mysql_live -- --ignored ${ARGS_REST[@]+"${ARGS_REST[@]}"}
