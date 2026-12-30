Output "./00-hero-overview.gif"
Require mote
Require python3
Set Shell "bash"
Set Theme "Catppuccin Mocha"
Set Width 1140
Set Height 780
Set FontSize 16
Set Framerate 15
Set TypingSpeed 30ms
Set Padding 24
Set WindowBar Colorful
Set Margin 12
Set MarginFill "#11111b"
Set BorderRadius 10

Hide
Type `eval "$(python3 demo_env.py init hero)"`
Enter
Sleep 1.5s
Type `PS1='\[\e[1;36m\]❯ \[\e[0m\]' && clear`
Enter
Sleep 300ms
Show

Type `# 1. Pair a new device via single-use PQ QR invite (no ssh-copy-id)`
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
Type `clear && printf '\033[1;36m❯ \033[0m# 1. Pair a new device via single-use PQ QR invite (no ssh-copy-id)\n\033[1;36m❯ \033[0mmote pair --host-key host.key --auth authorized_keys\n' && cat pair.out`
Enter
Sleep 250ms
Show
Sleep 2.6s

Hide
Type `clear`
Enter
Sleep 200ms
Show

Type `#    On laptop or phone (Termux) — enroll & pin host key in one command:`
Enter
Sleep 350ms
Type `mote join "$PAIR_URI" --name laptop`
Enter
Sleep 3.5s

Hide
Type `python3 demo_env.py start-paired-daemon && clear`
Enter
Sleep 1.2s
Show

Type `# 2. Connect & copy files with zero flags (ML-KEM-768 + X25519 + Ed25519)`
Enter
Sleep 350ms
Type `mote prod -- 'uname -sr && whoami'`
Enter
Sleep 1.2s
Type `mote cp ./app.tar prod:/tmp/app.tar`
Enter
Sleep 2.2s

Hide
Type `clear`
Enter
Sleep 200ms
Show

Type `# 3. Benchmark: 2,000-line build log burst on 24x80 terminal`
Enter
Sleep 350ms
Type `mote bench`
Enter
Sleep 4.5s

Hide
Type `python3 demo_env.py verify hero`
Enter
Sleep 400ms
Show
