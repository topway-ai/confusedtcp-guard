#!/usr/bin/env bash
# confusedtcp-guard: a stopgap for CVE-2026-157840 ("ConfusedTCP").
# It is a firewall rule, not a kernel fix. Update the kernel once your
# distribution ships one, then run: sudo bash guard.sh uninstall
set -euo pipefail

TABLE=confusedtcp_guard
RULES=/etc/confusedtcp-guard.nft
UNIT=confusedtcp-guard.service
UNIT_FILE=/etc/systemd/system/$UNIT

die() { echo "$*" >&2; exit 1; }

# The attack needs an ICMPv4 "destination unreachable" message quoting a packet
# from 127.0.0.6. The quoted source address sits 20 bytes into the ICMP message:
# 8 bytes of ICMP header, then 12 bytes into the quoted IPv4 header.
ruleset() {
  cat <<EOF
table ip $TABLE
delete table ip $TABLE
table ip $TABLE {
  chain input {
    type filter hook input priority -300; policy accept;
    iif != "lo" icmp type destination-unreachable @th,160,32 0x7f000006 counter drop
  }
}
EOF
}

blocked() { nft list table ip $TABLE | sed -n 's/.*counter packets \([0-9]*\).*/\1/p'; }

need_root() { [ "$(id -u)" = 0 ] || die "请用 sudo 运行 / run with sudo"; }
need_nft() {
  command -v nft >/dev/null || die "缺少 nft，请先安装 nftables / nft not found:
  sudo apt install nftables   (Debian, Ubuntu)
  sudo dnf install nftables   (RHEL, Oracle Linux, Fedora)"
}

install_guard() {
  command -v systemctl >/dev/null || die "需要 systemd / systemd is required"
  local nft; nft=$(command -v nft)
  ruleset > "$RULES"
  cat > "$UNIT_FILE" <<EOF
[Unit]
Description=Drop ICMP errors used by ConfusedTCP (CVE-2026-157840)
After=nftables.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$nft -f $RULES
ExecStop=$nft delete table ip $TABLE

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --quiet $UNIT
  systemctl restart $UNIT
  status_guard
}

status_guard() {
  echo "内核 / kernel: $(uname -r)"
  if nft list table ip $TABLE >/dev/null 2>&1; then
    echo "防护 / guard: 已开启 / on"
    echo "已拦下 / blocked: $(blocked)"
  else
    echo "防护 / guard: 未开启 / off"
  fi
  if systemctl is-enabled --quiet $UNIT 2>/dev/null; then
    echo "开机自动开启 / starts at boot: 是 / yes"
  else
    echo "开机自动开启 / starts at boot: 否 / no"
  fi
  if [ -d /sys/module/l2tp_core ]; then
    echo "注意：加载了 L2TP 模块，这条规则挡不住 L2TP 那条攻击路线，见 README"
    echo "warning: L2TP is loaded; this rule does not cover the L2TP route, see README"
  fi
}

uninstall_guard() {
  systemctl disable --now --quiet $UNIT 2>/dev/null || true
  nft delete table ip $TABLE 2>/dev/null || true
  rm -f "$RULES" "$UNIT_FILE"
  systemctl daemon-reload
  echo "已卸载 / removed"
}

# Runs in two throwaway network namespaces: the host's firewall and network are
# not touched. The packets match no connection, so they cannot trigger the bug.
test_guard() {
  command -v python3 >/dev/null || die "自检需要 python3 / the test needs python3"
  A=ctg-a-$$ B=ctg-b-$$
  trap 'ip netns del $A 2>/dev/null; ip netns del $B 2>/dev/null' EXIT
  ip netns add $A; ip netns add $B
  ip -n $A link add v0 type veth peer name v0 netns $B
  ip -n $A addr add 10.99.0.1/30 dev v0; ip -n $A link set v0 up
  ip -n $B addr add 10.99.0.2/30 dev v0; ip -n $B link set v0 up
  ruleset | ip netns exec $B nft -f -
  count() { ip netns exec $B nft list table ip $TABLE | sed -n 's/.*counter packets \([0-9]*\).*/\1/p'; }
  send() { ip netns exec $A python3 - "$1" <<'PY'
import socket, struct, sys
def checksum(b):
    s = sum(struct.unpack('!%dH' % (len(b) // 2), b))
    s = (s >> 16) + (s & 0xffff)
    return ~(s + (s >> 16)) & 0xffff
addr = socket.inet_aton(sys.argv[1])
quoted = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 40, 1, 0, 64, 6, 0, addr, addr) + struct.pack('!HHI', 9, 9, 0)
body = struct.pack('!BBHHH', 3, 1, 0, 0, 0) + quoted
body = body[:2] + struct.pack('!H', checksum(body)) + body[4:]
socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP).sendto(body, ('10.99.0.2', 0))
PY
  sleep 0.3; }
  ip netns exec $A ping -c1 -W3 10.99.0.2 >/dev/null || die "测试网络没通 / test network is down"
  send 10.99.0.2; local normal; normal=$(count)
  send 127.0.0.6; local attack=$(( $(count) - normal ))
  echo "普通报错包，拦下 / normal ICMP error, blocked: $normal"
  echo "带攻击特征的包，拦下 / attack-shaped packet, blocked: $attack"
  if [ "$normal" = 0 ] && [ "$attack" = 1 ]; then
    echo "规则有效 / PASS"
  else
    die "规则无效 / FAIL"
  fi
}

case "${1:-}" in
  install)   need_root; need_nft; install_guard ;;
  status)    need_root; need_nft; status_guard ;;
  test)      need_root; need_nft; test_guard ;;
  uninstall) need_root; need_nft; uninstall_guard ;;
  *) die "用法 / usage: sudo bash guard.sh install | status | test | uninstall" ;;
esac
