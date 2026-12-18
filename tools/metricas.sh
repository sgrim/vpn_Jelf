#!/bin/sh
# Lanzador de métricas de vpn_Jelf: el caudal de jvpn frente al WireGuard del kernel (iperf3, dos contenedores) con tools/bench_tunnel.sh. IMPRIME las cifras; METRICAS.md las recoge a mano, con su análisis.
# Uso: tools/metricas.sh [segundos]   (necesita Docker y las imágenes del proyecto)
cd "$(dirname "$0")/.." || exit 1
exec sh tools/bench_tunnel.sh "$@"
