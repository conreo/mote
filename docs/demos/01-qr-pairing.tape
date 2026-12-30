Output "./01-qr-pairing.gif"
Require mote
Require python3
Set Shell "bash"
Set Theme "TokyoNight"
Set Width 960
Set Height 740
Set FontSize 14
Set Framerate 15
Set TypingSpeed 40ms
Set Padding 22
Set WindowBar Colorful

Hide
Type `eval "$(python3 demo_env.py init pair)"`
Enter
Sleep 1.2s
Type `PS1='\[\e[1;36m\]$ \[\e[0m\]' && clear`
Enter
Sleep 250ms
Show

Type `mote pair`
Sleep 200ms
Hide
Ctrl+U
Type `(mote pair --host-key host.key --auth authorized_keys --bind 127.0.0.1:0 --udp-port $MOTE_PORT --tcp-port $MOTE_PORT --yes 2>pair.out &)`
Enter
Sleep 650ms
Type `PAIR_URI=$(awk -F"'" '/mote join/{print $2; exit}' pair.out)`
Enter
Type `clear && printf '\033[1;36m$ \033[0mmote pair\n' && cat pair.out`
Enter
Sleep 200ms
Show
Sleep 2.5s

Hide
Type `clear`
Enter
Sleep 200ms
Show

Type `mote join "$PAIR_URI"`
Enter
Sleep 3.0s

Type `mote prod -- 'uname -sr'`
Enter
Sleep 2.5s

Hide
Type `python3 demo_env.py verify pair`
Enter
Sleep 300ms
Show
