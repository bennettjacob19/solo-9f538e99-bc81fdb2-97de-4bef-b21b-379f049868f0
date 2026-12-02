#!/bin/sh
set -eu

if [ "${MODE:-web}" = "sample" ]; then
  exec python -m app.sample_responder
fi
exec python -m app.web
