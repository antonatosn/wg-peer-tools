#!/usr/bin/env bash
set -euo pipefail

IFACE="${1:-${WG_IFACE:-wg0}}"
WG_DIR="${WG_DIR:-/etc/wireguard}"
STATE_FILE="${WG_STATE_FILE:-/run/wg-peer-logger-${IFACE}.state}"
IDLE_TIMEOUT="${WG_IDLE_TIMEOUT:-300}"   # seconds without handshake before marking disconnected
ACTIVE_WINDOW="${WG_ACTIVE_WINDOW:-180}" # seconds since handshake to consider connected

# Exit quietly if interface is not present
ip link show "$IFACE" >/dev/null 2>&1 || exit 0

now=$(date +%s)

# Build pubkey -> friendly name map from "# <name>" comments in /etc/wireguard/<iface>.conf
declare -A PEER_NAME
if [ -f "${WG_DIR}/${IFACE}.conf" ]; then
  last_comment=""
  in_peer=0
  while IFS= read -r line; do
    line="${line#"${line%%[![:space:]]*}"}"
    line="${line%"${line##*[![:space:]]}"}"
    if [[ "$line" =~ ^#[[:space:]]*(.+)$ ]]; then
      last_comment="${BASH_REMATCH[1]}"
    elif [[ "$line" == "[Peer]" ]]; then
      in_peer=1
    elif [[ "$line" =~ ^\[.*\]$ ]]; then
      in_peer=0
      last_comment=""
    elif (( in_peer )) && [[ "$line" =~ ^PublicKey[[:space:]]*=[[:space:]]*([^[:space:]]+)$ ]]; then
      if [ -n "$last_comment" ]; then
        PEER_NAME["${BASH_REMATCH[1]}"]="$last_comment"
      fi
      last_comment=""
    fi
  done < "${WG_DIR}/${IFACE}.conf"
fi

# Load previous state
declare -A PREV_STATUS PREV_IP PREV_EP PREV_RX PREV_TX
if [ -f "$STATE_FILE" ]; then
  while IFS=$'\t' read -r pk st ip ep rx tx; do
    [ -n "$pk" ] || continue
    PREV_STATUS["$pk"]="$st"
    PREV_IP["$pk"]="$ip"
    PREV_EP["$pk"]="$ep"
    PREV_RX["$pk"]="${rx:-0}"
    PREV_TX["$pk"]="${tx:-0}"
  done < "$STATE_FILE"
fi

tmp_state=$(mktemp "${STATE_FILE}.XXXXXX")
trap 'rm -f "$tmp_state"' EXIT

while IFS=$'\t' read -r pk _psk ep allowed hs rx tx _ka; do
  name="${PEER_NAME[$pk]:-${pk:0:8}}"
  # Extract IP part without UDP port (works for IPv4 and [IPv6]:port)
  if [[ "$ep" == "(none)" || -z "$ep" ]]; then
    ep_ip="(none)"
  else
    ep_ip="${ep%:*}"
  fi

  prev_st="${PREV_STATUS[$pk]:-disconnected}"
  prev_ip="${PREV_IP[$pk]:-(none)}"
  prev_ep="${PREV_EP[$pk]:-(none)}"
  prev_rx="${PREV_RX[$pk]:-0}"
  prev_tx="${PREV_TX[$pk]:-0}"

  if (( hs > 0 )); then
    age=$(( now - hs ))
  else
    age=999999
  fi

  new_st="$prev_st"
  new_ip="$ep_ip"
  new_ep="$ep"
  new_rx="$prev_rx"
  new_tx="$prev_tx"

  if (( age <= ACTIVE_WINDOW )); then
    if [[ "$prev_st" != "connected" ]]; then
      logger -t wireguard-audit -p authpriv.info "[$IFACE] peer=$name ($allowed) CONNECTED from $ep"
      new_st="connected"
      new_rx="$rx"
      new_tx="$tx"
    elif [[ "$ep_ip" != "(none)" && "$ep_ip" != "$prev_ip" ]]; then
      logger -t wireguard-audit -p authpriv.info "[$IFACE] peer=$name ($allowed) IP_CHANGED $prev_ep -> $ep"
    fi
  elif [[ "$prev_st" == "connected" ]] && (( age > IDLE_TIMEOUT )); then
    drx=$(( rx >= prev_rx ? rx - prev_rx : rx ))
    dtx=$(( tx >= prev_tx ? tx - prev_tx : tx ))
    logger -t wireguard-audit -p authpriv.info "[$IFACE] peer=$name ($allowed) DISCONNECTED (last=$prev_ep, session_rx=${drx}B, session_tx=${dtx}B)"
    new_st="disconnected"
    new_rx="$rx"
    new_tx="$tx"
  fi

  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$pk" "$new_st" "$new_ip" "$new_ep" "$new_rx" "$new_tx" >> "$tmp_state"
done < <(wg show "$IFACE" dump | tail -n +2)

mv -f "$tmp_state" "$STATE_FILE"
chmod 600 "$STATE_FILE"
