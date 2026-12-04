#!/usr/bin/env bash
# Buduje provider z lokalnego source'u i podmienia binarkę w "implied local
# mirror directory" Terraform/OpenTofu (~/.terraform.d/plugins/...), żeby
# konsumujące repo (np. password-manager-terraform) od razu widziały nowy
# build przy kolejnym `tofu init`. Patrz README.md, sekcja "Build i
# instalacja lokalna (dev)".
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

version="${PROVIDER_VERSION:-0.1.0}"
os="$(go env GOOS)"
arch="$(go env GOARCH)"
os_arch="${os}_${arch}"

binary="terraform-provider-sharqey_v${version}"
# Adres zgodny z właścicielem repo na GitHubie (sharqey/terraform-provider-sharqey),
# czyli z przyszłym wpisem w rejestrze. Dopóki jakiś stack ma jeszcze w stanie
# adres moscich/sharqey (do czasu `tofu state replace-provider`), ustaw
# LEGACY_NAMESPACE=1, żeby zainstalować też pod starą nazwą.
namespaces=(sharqey)
if [ "${LEGACY_NAMESPACE:-0}" = "1" ]; then namespaces+=(moscich); fi

echo "==> go build -> ${binary}"
go build -o "${binary}" .

for ns in "${namespaces[@]}"; do
  dest="$HOME/.terraform.d/plugins/registry.terraform.io/${ns}/sharqey/${version}/${os_arch}"
  mkdir -p "${dest}"
  cp "${binary}" "${dest}/"
  echo "==> zainstalowano: ${dest}/${binary}"
done
rm -f "${binary}"
