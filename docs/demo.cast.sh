#!/usr/bin/env bash
# Record: asciinema rec demo.cast -c "bash docs/demo.cast.sh"  then agg demo.cast demo.gif
set -e
echo "$ npx @omnilertlab/mcp-doctor examples/bad-config.json"
node dist/index.js scan examples/bad-config.json || true
sleep 2
echo "$ npx @omnilertlab/mcp-doctor examples/good-config.json"
node dist/index.js scan examples/good-config.json || true
