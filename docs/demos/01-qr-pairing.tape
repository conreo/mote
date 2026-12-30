Output "./01-qr-pairing.gif"
Require mote
Require python3
Set Shell "bash"
Set Theme "Catppuccin Mocha"
Set Width 1140
Set Height 820
Set FontSize 16
Set Framerate 15
Set TypingSpeed 30ms
Set Padding 24
Set WindowBar Colorful
Set Margin 12
Set MarginFill "#11111b"
Set BorderRadius 10

Hide
Type `eval "$(python3 demo_env.py init pair)"`
Enter
Sleep 1.5s
Type `PS1='\[\e[1;36m\]❯ \[\e[0m\]' && clear`
Enter
Sleep 300ms
Show

Type `# On the server: open a 60s single-use QR pairing invite`
Enter
Sleep 350ms
Type `mote pair --host-key host.key --auth authorized_keys`
Sleep 250ms
Hide
Ctrl+U
Type `(mote pair --host-key host.key --auth authorized_keys --bind 127.0.0.1:0 --udp-port $MOTE_UDP --tcp-port $MOTE_TCP --yes 2>pair.out &)`
Enter
Sleep 700ms
Type `PAIR_URI=$(awk -F"'" '/mote join/{print $2; exit}' pair.out)`
Enter
Type `clear && printf '\033[1;36m❯ \033[0m# On the server: open a 60s single-use QR pairing invite\n\033[1;36m❯ \033[0mmote pair --host-key host.key --auth authorized_keys\n' && cat pair.out`
Enter
Sleep 250ms
Show
Sleep 2.8s

Hide
Type `clear`
Enter
Sleep 200ms
Show

Type `# On the new device: scan QR or run the printed mote join command`
Enter
Sleep 350ms
Type `mote join "$PAIR_URI" --name travel-laptop`
Enter
Sleep 3.5s

Hide
Type `python3 demo_env.py start-paired-daemon && clear`
Enter
Sleep 1.2s
Show

Type `# Verify authorized devices, then connect over PQ ML-KEM-768:`
Enter
Sleep 300ms
Type `mote auth list --auth authorized_keys`
Enter
Sleep 1.5s
Type `mote prod -- 'echo "Connected over PQ ML-KEM-768 + X25519!"'`
Enter
Sleep 2.5s

Hide
Type `python3 demo_env.py verify pair`
Enter
Sleep 400ms
Show
