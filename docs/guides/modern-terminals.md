# Pick a terminal mode

In Ghostty, Kitty, WezTerm or Alacritty, start with `mote -s work SERVER`. Run your editor or watch a build. Switch modes only when the application needs the full terminal byte stream.

| What you want | Command | What happens |
| --- | --- | --- |
| A shell that can roam between networks | `mote -s work SERVER` | The server tracks the visible grid. UDP carries changes and TCP is the initial fallback. |
| The same screen updates on a TCP-only network | `mote --tcp -s work SERVER` | The connection uses TCP from the start. Reattach with the same key and name after a disconnect. |
| Graphics, OSC 52 clipboard, OSC 8 links or mouse reporting | `mote --raw SERVER` | Encrypted TCP carries PTY bytes directly to your terminal. The app, emulator and any multiplexer must support the escape sequences. |

**Find a line you missed.** In roaming mode press `Ctrl+]`, page with `PgUp` and `PgDn`, then press `Esc` to return to live output. The local terminal's scrollback can only show frames it received. Save complete build logs remotely if every line matters.

**Try raw mode on a trusted machine.** Exit the roaming shell and reconnect with `--raw`. Check that the same graphics or clipboard operation works locally and review your emulator’s clipboard policy. Mote does no graphics conversion. Raw mode gives remote output direct access to your local terminal's escape parser, without viewport coalescing or UDP roaming. It requires a PTY-capable daemon.

Mote uses its own protocol with a Mote daemon on the server. Keep OpenSSH available throughout the [unaudited beta](../../SECURITY.md).
