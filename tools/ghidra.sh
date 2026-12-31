#!/usr/bin/env bash
# Installs and runs the Ghidra tooling the agents use: Ghidra, ghidra-mcp and ghidrasql.
# Versions are pinned together because ghidra-mcp only loads in the exact Ghidra it was built for.
set -euo pipefail

GHIDRASQL_VERSION=0.0.9
GHIDRASQL_SHA256=219810e15f995a0f1c7f0553b08ac02d3a253b9af3c3c42574c12d701ee10a5f
GHIDRA_MCP_VERSION=7.2.0
GHIDRA_MCP_SHA256=6aed5fa7fa7e1ed206cc9de92c9729253de661caf5c78f5a80a84ca49f5e2a94
BRIDGE_SHA256=f463ebba87b724a25369d9161631291c4f61e6ed07795535ac055523cfbbc4ac

# Ghidra rejects project paths with a component starting with '.', so avoid ~/.local here.
root="${GHIDRA_TOOLS_DIR:-$HOME/ghidra-tools}"
seed="$root/ghidrasql-seed-linux-x86_64"
port="${GHIDRA_MCP_PORT:-8089}"
repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"

usage() {
    cat <<'U'
Usage: tools/ghidra.sh COMMAND
  setup                     Install Ghidra 12.2, JDK 25, ghidrasql and ghidra-mcp (Linux x86_64)
  import FILE PROJECT_DIR NAME [analyzeHeadless options]
                            Import without analysis, so memory and entry points can be fixed first
  analyze PROJECT_DIR NAME PROGRAM
                            Run Ghidra's analysis on an imported program and save it
  script PROJECT_DIR NAME PROGRAM SCRIPT.java [args]
                            Run a script read-only on an imported program. A bare name comes
                            from ghidra_scripts/; a path runs any other script
  sql [--write] PROJECT_DIR NAME PROGRAM [ghidrasql options]
                            Run ghidrasql on a program, e.g. -q "SELECT ..." or --http.
                            Rows are in .rows with -q, but in .results[0].rows with --http.
                            Read-only unless --write is given. With -q, prints only JSON rows
                              C code:   SELECT text FROM pseudocode WHERE func_addr = 0x11fc4
                              Callers:  SELECT printf('%x', call_site), src_func_name FROM call_edges
                                        WHERE dst_func_name = 'recvfrom'
                              Strings:  SELECT printf('%x', ref_addr), string_value FROM string_refs
                                        WHERE string_value LIKE '%upload%'
                              Columns:  SELECT * FROM TABLE LIMIT 1, for funcs, xrefs or instructions
  mcp-start | mcp-stop | mcp-status
                            Control the headless ghidra-mcp server on 127.0.0.1
Only one process can hold a project: close it in ghidra-mcp before import, script or sql.
U
}

die() { echo "ghidra.sh: $*" >&2; exit 1; }

fetch() {  # url sha256 dest
    if ! echo "$2  $3" | sha256sum -c --status 2>/dev/null; then
        curl -fL --retry 5 -sS -o "$3" "$1"
        echo "$2  $3" | sha256sum -c --status || { rm -f "$3"; die "checksum mismatch for $1"; }
    fi
}

load_env() {
    [[ -x "$seed/bin/ghidrasql" && -d "$seed/runtime" ]] || die "not installed; run: tools/ghidra.sh setup"
    # shellcheck disable=SC1091
    source "$seed/scripts/env.sh"
    # The bundled JDK finds its own libraries; exporting them breaks other programs.
    unset LD_LIBRARY_PATH
}

project_dir() { mkdir -p "$1"; (cd -- "$1" && pwd -P); }

setup() {
    [[ "$(uname -s)-$(uname -m)" == Linux-x86_64 ]] || die "automatic setup covers Linux x86_64 only.
On other systems install Ghidra 12.2 and JDK 25, then follow the ghidra-mcp and ghidrasql READMEs."
    local c
    for c in curl unzip tar sha256sum uv; do command -v "$c" >/dev/null || die "missing command: $c"; done
    mkdir -p "$root"
    local sql="https://github.com/0xeb/ghidrasql/releases/download/v$GHIDRASQL_VERSION"
    local mcp="https://github.com/bethington/ghidra-mcp/releases/download/v$GHIDRA_MCP_VERSION"
    fetch "$sql/ghidrasql-seed-linux-x86_64.zip" "$GHIDRASQL_SHA256" "$root/ghidrasql.zip"
    fetch "$mcp/GhidraMCP-$GHIDRA_MCP_VERSION.zip" "$GHIDRA_MCP_SHA256" "$root/ghidra-mcp.zip"
    local wheel="$root/ghidra_mcp_bridge-$GHIDRA_MCP_VERSION-py3-none-any.whl"
    fetch "$mcp/${wheel##*/}" "$BRIDGE_SHA256" "$wheel"
    unzip -qo "$root/ghidrasql.zip" -d "$root"
    bash "$seed/scripts/bootstrap-runtime.sh" 2>&1 | grep -v 'JAVA_TOOL_OPTIONS'
    load_env
    unzip -qo "$root/ghidra-mcp.zip" -d "$GHIDRA_INSTALL_DIR/Ghidra/Extensions"
    uv tool install --quiet --force "$wheel"
    command -v bridge-mcp-ghidra >/dev/null || [[ -x "$HOME/.local/bin/bridge-mcp-ghidra" ]] \
        || die "bridge installed but not in ~/.local/bin; fix the path in .mcp.json"
    echo "Installed in $root. Next: tools/ghidra.sh mcp-start"
}

mcp_start() {
    load_env
    local state="$root/ghidra-mcp"
    mkdir -p "$state"
    if curl -sf "http://127.0.0.1:$port/check_connection" >/dev/null; then
        echo "already running on port $port"; return
    fi
    local cp="$GHIDRA_INSTALL_DIR/Ghidra/Extensions/GhidraMCP/lib/GhidraMCP-$GHIDRA_MCP_VERSION.jar" jar
    for jar in "$GHIDRA_INSTALL_DIR"/Ghidra/{Framework,Features,Processors}/*/lib/*.jar; do cp+=":$jar"; done
    nohup "$JAVA_HOME/bin/java" "-Xmx${GHIDRA_MCP_HEAP:-4g}" "-Dghidra.home=$GHIDRA_INSTALL_DIR" \
        -Dapplication.name=GhidraMCP -cp "$cp" com.xebyte.headless.GhidraMCPHeadlessServer \
        --bind 127.0.0.1 --port "$port" >"$state/server-$port.log" 2>&1 &
    echo $! >"$state/server-$port.pid"
    local _
    for _ in $(seq 60); do
        curl -sf "http://127.0.0.1:$port/check_connection" && { echo; return; }
        kill -0 "$(cat "$state/server-$port.pid")" 2>/dev/null || break
        sleep 1
    done
    tail -n 20 "$state/server-$port.log" >&2
    die "ghidra-mcp did not start; see $state/server-$port.log"
}

mcp_stop() {
    local pid_file="$root/ghidra-mcp/server-$port.pid" pid _
    [[ -f "$pid_file" ]] || { echo "not started by this script"; return; }
    pid="$(cat "$pid_file")"
    # The pid may have been reused since.
    if grep -qa GhidraMCPHeadlessServer "/proc/$pid/cmdline" 2>/dev/null; then
        kill "$pid"
        for _ in $(seq 30); do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
        kill -0 "$pid" 2>/dev/null && die "server $pid did not stop"
    fi
    rm -f "$pid_file"
    echo stopped
}

command="${1:-}"; shift || true
case "$command" in
    setup) setup ;;
    import)
        (( $# >= 3 )) || { usage >&2; exit 2; }
        load_env
        file="$(realpath -- "$1")"; dir="$(project_dir "$2")"; name="$3"; shift 3
        "$GHIDRA_INSTALL_DIR/support/analyzeHeadless" "$dir" "$name" -import "$file" -noanalysis "$@" ;;
    analyze)
        (( $# == 3 )) || { usage >&2; exit 2; }
        load_env
        dir="$(project_dir "$1")"; log="$(mktemp)"
        "$GHIDRA_INSTALL_DIR/support/analyzeHeadless" "$dir" "$2" -process "$3" >"$log" 2>&1 || true
        # analyzeHeadless exits 0 even when nothing was found, so judge by its output.
        if grep -q 'Save succeeded' "$log" && ! grep -q '^ERROR' "$log"; then echo "analyzed $3"; rm -f "$log"
        else grep -E '^ERROR|WARN.*(process|found)|Exception' "$log" | head -n 20 >&2; rm -f "$log"; die "analysis of $3 failed"; fi ;;
    script)
        (( $# >= 4 )) || { usage >&2; exit 2; }
        load_env
        dir="$(project_dir "$1")"; name="$2"; program="$3"; shift 3
        scripts="$repo/ghidra_scripts"
        if [[ "$1" == */* ]]; then
            [[ -f "$1" ]] || die "no such script: $1"
            scripts="$(cd -- "$(dirname -- "$1")" && pwd -P)"; set -- "$(basename -- "$1")" "${@:2}"
        fi
        log="$(mktemp)"
        "$GHIDRA_INSTALL_DIR/support/analyzeHeadless" "$dir" "$name" -process "$program" -noanalysis \
            -readOnly -scriptPath "$scripts" -postScript "$@" >"$log" 2>&1 || true
        # analyzeHeadless exits 0 even when the script fails, so judge by its output.
        if grep -q "^INFO  $1> " "$log"; then
            sed -n "s/^INFO  $1> \(.*\) (GhidraScript) *$/\1/p" "$log"
        fi
        if grep -qE '^ERROR|SCRIPT ERROR|Exception:' "$log" || ! grep -q "^INFO  $1> " "$log"; then
            grep -E '^ERROR|Exception|error:' "$log" | head -n 20 >&2; rm -f "$log"; die "$1 failed"
        fi
        rm -f "$log" ;;
    sql)
        mode=(--readonly)
        if [[ "${1:-}" == --write ]]; then mode=(); shift; fi
        (( $# >= 3 )) || { usage >&2; exit 2; }
        load_env
        dir="$(project_dir "$1")"; name="$2"; program="/${3#/}"; shift 3
        run=(ghidrasql --ghidra "$GHIDRA_INSTALL_DIR" --project "$dir" --project-name "$name"
            --program "$program" --no-analyze "${mode[@]}" "$@")
        # Ghidra runs in its own process group, so stop the whole session, or the project stays locked.
        run_session() {
            setsid "${run[@]}" "$@" <&0 & pid=$!
            trap 'pkill -TERM -s "$pid"; wait "$pid" 2>/dev/null; rm -f "${log:-}"; exit 143' TERM INT HUP
            wait "$pid"
        }
        if [[ " $* " == *" -q "* ]]; then
            # Ghidra logs to stdout too, so keep only the result.
            log="$(mktemp)"
            if run_session --format json >"$log" 2>&1 && grep -q '^{' "$log"; then
                # A reader such as head may close the pipe early; that is not a failed query.
                grep '^{' "$log" 2>/dev/null || true; rm -f "$log"
            else grep -vE '^(INFO|WARN|Picked up|openjdk|OpenJDK) ?|^ +/' "$log" | tail -n 10 >&2 || true; rm -f "$log"; die "query failed"; fi
        else
            run_session
        fi ;;
    mcp-start) mcp_start ;;
    mcp-stop) mcp_stop ;;
    mcp-status) curl -sf "http://127.0.0.1:$port/check_connection" || die "not running on port $port"; echo ;;
    *) usage; [[ -z "$command" || "$command" == help ]] || exit 2 ;;
esac
