#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export SAN_PARSER_TEST_CERT_KIND=DEFAULT_TEST
mkdir -p artifacts
results=$(mktemp -d "$PWD/artifacts/results.XXXXXX")
dotnet build -c Release -warnaserror -p:NuGetAuditMode=all
dotnet test -c Release --no-build --logger trx --collect:"XPlat Code Coverage" --results-directory "$results"
dotnet pack -c Release --no-build -o artifacts/packages
python3 eng/check.py "$results"
for pass in 1 2; do
    dotnet run --project DocsGenerator -c Release --no-build -- --check
done

# Reusing the public cache could select a previously built copy with the same version.
export NUGET_PACKAGES="$results/packages"
dotnet run --project smoke -c Release
compiler=clang
command -v clang >/dev/null || compiler=gcc
for mode in PublishTrimmed PublishAot; do
    dotnet publish smoke/Smoke.csproj -c Release -r linux-x64 --self-contained true \
        -p:"$mode"=true -p:CppCompilerAndLinker="$compiler" -warnaserror -o "artifacts/$mode"
    "artifacts/$mode/Smoke"
done
