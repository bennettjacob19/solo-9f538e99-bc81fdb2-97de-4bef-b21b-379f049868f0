#!/usr/bin/env bash
# Run the whole station on one machine without Docker:
# three samples + the web page talk over distinct loopback addresses, which
# behave as isolated UDP links (the engine never mixes routes).
# net1 has two printers (127.0.0.11 / 127.0.0.12), net2 has one (127.0.0.22).
set -euo pipefail
cd "$(dirname "$0")"

export PYTHONPATH="$(pwd):${PYTHONPATH:-}"
if ! python3 -c "import flask" >/dev/null 2>&1; then
  echo "Flask not found; install with: pip install -r requirements.txt" >&2
  exit 1
fi

# ---- network 1, printer 1: web 127.0.0.1 <-> sample 127.0.0.11 ----
ROUTE_ID=net1 BIND_ADDR=127.0.0.11 PEER_ADDR=127.0.0.1 \
  PEERS="127.0.0.1,127.0.0.12" \
  INSTANCE=Office-Printer._ipp._tcp.local \
  PRINTER_ADDR=10.10.1.20 PRINTER_PORT=631 RECORD_TTL=30 PACKET_GAP=0.8 \
  python3 -m app.sample_responder &
P1=$!

# ---- network 1, printer 2: web 127.0.0.1 <-> sample 127.0.0.12 ----
ROUTE_ID=net1 BIND_ADDR=127.0.0.12 PEER_ADDR=127.0.0.1 \
  PEERS="127.0.0.1,127.0.0.11" \
  INSTANCE=Marketing-Printer._ipp._tcp.local \
  PRINTER_ADDR=10.10.1.21 PRINTER_PORT=631 RECORD_TTL=30 PACKET_GAP=0.8 \
  python3 -m app.sample_responder &
P2=$!

# ---- network 2, printer 3: web 127.0.0.2 <-> sample 127.0.0.22 ----
ROUTE_ID=net2 BIND_ADDR=127.0.0.22 PEER_ADDR=127.0.0.2 \
  PEERS="127.0.0.2" \
  INSTANCE=Warehouse-Printer._ipp._tcp.local \
  PRINTER_ADDR=10.20.2.20 PRINTER_PORT=631 RECORD_TTL=30 PACKET_GAP=0.8 \
  python3 -m app.sample_responder &
P3=$!

cleanup() { kill "$P1" "$P2" "$P3" 2>/dev/null || true; }
trap cleanup EXIT INT TERM

sleep 1
# The web defaults match the three loopback pairs above.
python3 -m app.web
