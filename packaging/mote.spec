%define _build_id_links none
%define __strip /bin/true
%global debug_package %{nil}
AutoReq: no

Name:           mote
Version:        %{mote_rpm_ver}
Release:        %{mote_rpm_rel}
Summary:        Post-quantum, ultra-low-bandwidth roaming remote shell
License:        MIT OR Apache-2.0
URL:            https://github.com/conreo/mote

%description
Mote is a pure-Rust remote shell secured by ML-KEM-768 + X25519 + Ed25519 +
ChaCha20-Poly1305 with zero C dependencies. It synchronizes terminal viewports
over roaming UDP with automatic TCP fallback, supports -L/-R/-D/Unix/ProxyJump
forwarding, SHA-256 verified file/directory copy, --privsep seccomp sandboxing,
and live Human <-> AI Agent co-pilot handoff.

%install
rm -rf %{buildroot}
install -D -m 0755 "%{mote_bin_path}" "%{buildroot}%{_bindir}/mote"
install -D -m 0644 "%{mote_repo_root}/packaging/moted.service" "%{buildroot}/usr/lib/systemd/system/moted.service"
install -D -m 0644 "%{mote_repo_root}/packaging/systemd/mote.sysusers" "%{buildroot}/usr/lib/sysusers.d/mote.conf"
install -D -m 0644 "%{mote_repo_root}/packaging/systemd/mote.tmpfiles" "%{buildroot}/usr/lib/tmpfiles.d/mote.conf"
install -d -m 0755 "%{buildroot}%{_mandir}/man1"
gzip -n -9 -c "%{mote_repo_root}/packaging/mote.1" > "%{buildroot}%{_mandir}/man1/mote.1.gz"
chmod 0644 "%{buildroot}%{_mandir}/man1/mote.1.gz"
install -d -m 0750 "%{buildroot}%{_sysconfdir}/mote"
cat > "%{buildroot}%{_sysconfdir}/mote/authorized_keys" <<'EOF'
# Add authorized Ed25519 client public keys (one per line), e.g.:
#   ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... alice@laptop
# Reload live without dropping active sessions:
#   sudo systemctl reload moted
EOF
chmod 0640 "%{buildroot}%{_sysconfdir}/mote/authorized_keys"
install -D -m 0644 "%{mote_repo_root}/LICENSE" "%{buildroot}%{_datadir}/licenses/mote/LICENSE"

%pre
getent group mote >/dev/null 2>&1 || groupadd -r mote || :
getent passwd mote >/dev/null 2>&1 || useradd -r -g mote -d /var/lib/mote -s /sbin/nologin -M -c "Mote Post-Quantum Remote Shell Daemon" mote || :

%post
install -d -m 0750 -o root -g mote /etc/mote
install -d -m 0750 -o mote -g mote /var/log/mote
install -d -m 0750 -o mote -g mote /var/lib/mote
if [ -f /etc/mote/authorized_keys ]; then
  chown root:mote /etc/mote/authorized_keys || :
  chmod 0640 /etc/mote/authorized_keys || :
fi
if [ ! -e /etc/mote/host_ed25519 ]; then
  /usr/bin/mote keygen /etc/mote/host_ed25519 >/dev/null || :
  chown mote:mote /etc/mote/host_ed25519 || :
  chmod 0600 /etc/mote/host_ed25519 || :
fi
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || :
fi

%preun
if [ "$1" -eq 0 ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl stop moted.service >/dev/null 2>&1 || :
  systemctl disable moted.service >/dev/null 2>&1 || :
fi

%postun
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || :
fi

%files
%attr(0755,root,root) %{_bindir}/mote
%attr(0644,root,root) /usr/lib/systemd/system/moted.service
%attr(0644,root,root) /usr/lib/sysusers.d/mote.conf
%attr(0644,root,root) /usr/lib/tmpfiles.d/mote.conf
%attr(0644,root,root) %{_mandir}/man1/mote.1.gz
%dir %attr(0750,root,mote) %{_sysconfdir}/mote
%config(noreplace) %attr(0640,root,mote) %{_sysconfdir}/mote/authorized_keys
%license %{_datadir}/licenses/mote/LICENSE

%changelog
* Wed Dec 30 2026 Mote Contributors <https://github.com/conreo/mote> - 0.6.3~beta.1-1
- Add mote auth list/add/revoke with atomic locking & lockout protection, mote attach --agent/--once, locked atomic known_hosts updates across Unix and Windows (LockFileEx), WAN exec stdin timeout fix, privsep SIGHUP forwarding, AI agent skill + zero-dependency stdio MCP server, Homebrew/AUR packaging, and recorded terminal demos.
* Wed Dec 30 2026 Mote Contributors <https://github.com/conreo/mote> - 0.6.2~beta.1-1
- Modern TTY-aware CLI UI (grouped help, per-command --help, --version, mote id, visual key identicons, OS CSPRNG keygen feedback animation, actionable error hints), zero-flag default key precedence (~/.mote/id_ed25519 before ssh-agent), and readable remote mote cp error frames.
* Wed Dec 30 2026 Mote Contributors <https://github.com/conreo/mote> - 0.6.1~beta.1-1
- Switch default moted.service to --sandbox for interactive roaming PTYs, encode ready-to-paste mote join command directly in QR code, auto-detect ~/.mote/id_ed25519 & propose interactive first-run keygen.
