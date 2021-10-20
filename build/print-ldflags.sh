#!/bin/bash

version=$($(dirname "${BASH_SOURCE}")/print-version.sh)

echo "-ldflags \"-X github.com/fairwindsops/audit2rbac/pkg.Version=${version}\""
