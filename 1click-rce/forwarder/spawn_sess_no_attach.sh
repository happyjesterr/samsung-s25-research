#!/usr/bin/env bash
# p2p_forward.sh
# Creates a tmux session with 3 panes and runs hardcoded commands,
# replacing 'XXX' with the first arg.

set -euo pipefail

SESSION="p2p_forward"

if ! command -v tmux >/dev/null 2>&1; then
  echo "Error: tmux is required but not installed." >&2
  exit 1
fi

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <value-to-replace-XXX>" >&2
  exit 1
fi

PARAM="$1"

LAN_REMOTE="192.168.0.102"
LAN_LOCAL="192.168.0.217"

# Should be ok, don't need modification
EMU_HOST="10.0.2.2"
EMU_WIFI="10.0.2.16" 

# ── Hardcoded commands (edit these) ────────────────────────────────────────────
# Put 'XXX' anywhere you want replaced with the first CLI argument.
RUN1="python3 mitm_udp_2.py --ip1 $EMU_HOST --ip1int $EMU_WIFI --destip1 $LAN_REMOTE --ip2 $LAN_LOCAL --ip2int $LAN_LOCAL --code=$PARAM"

if [ $# -ge 2 ] && [ "$2" = "reverse" ]; then
	RUN1="python3 mitm_udp_2.py --ip1 $EMU_HOST --ip1int $EMU_HOST --destip1 $LAN_REMOTE --ip2 $LAN_LOCAL --ip2int $LAN_REMOTE --code=$PARAM"
fi

RUN2="python3 mitm_tcp.py --inject from --listen 127.0.0.1:9400 --upstream $LAN_REMOTE:9400 --ip1 $EMU_WIFI --newip1 $LAN_LOCAL --ip2 $LAN_REMOTE --newip2 $EMU_HOST --srcip $LAN_LOCAL --code=$PARAM"
RUN3="python3 mitm_tcp.py --inject to --listen $LAN_LOCAL:9400 --upstream 127.0.0.1:9401 --ip1 $EMU_WIFI --newip1 $LAN_LOCAL --ip2 $LAN_REMOTE --newip2 $EMU_HOST --srcip $EMU_HOST --code=$PARAM"
# ───────────────────────────────────────────────────────────────────────────────

# Kill existing session if it exists
if tmux has-session -t "$SESSION" 2>/dev/null; then
  tmux kill-session -t "$SESSION"
fi

# Start new detached session with a single (top) pane
tmux new-session -d -s "$SESSION"

# Capture the initial (top) pane ID before splitting
PANE_TOP="$(tmux list-panes -t "$SESSION" -F '#{pane_id}')"

# Split screen horizontally (creates bottom pane; it becomes active)
tmux split-window -v -t "$SESSION"

# Record the bottom pane (will become bottom-left after next split)
PANE_BOTTOM_LEFT="$(tmux display-message -p -t "$SESSION" '#{pane_id}')"

# Split the current (bottom) pane vertically; new right pane becomes active
tmux split-window -h -t "$SESSION"

# Capture the bottom-right pane ID (now active)
PANE_BOTTOM_RIGHT="$(tmux display-message -p -t "$SESSION" '#{pane_id}')"

# Send commands to the panes
tmux send-keys -t "$PANE_TOP"          "$RUN1" C-m
tmux send-keys -t "$PANE_BOTTOM_LEFT"  "$RUN2" C-m
tmux send-keys -t "$PANE_BOTTOM_RIGHT" "$RUN3" C-m

# Focus the top pane (optional) and attach
tmux select-pane -t "$PANE_TOP"
# tmux attach -t "$SESSION"