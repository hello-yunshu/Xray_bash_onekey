#!/bin/sh
if [ "${1:-}" != "status-json" ]; then exit 64; fi
cfg="${RILL_XRAY_AGENT_CONFIG:-/etc/rill-xray-agent/config.json}"
if [ ! -f "$cfg" ]; then
  mkdir -p "$(dirname "$cfg")"
  jq -n '{schemaVersion:1,mode:"normal",sentinelEnabled:false,routeStage:"observe",routeAssistEnabled:false,boundedAutoAllowed:false}' > "$cfg"
fi
jq -c '{schemaVersion:1,installed:true,mode:(.mode // "normal"),routeAssistEnabled:(.routeAssistEnabled // false),boundedAutoAllowed:(.boundedAutoAllowed // false)}' "$cfg"
